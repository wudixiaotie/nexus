//! Outbound TCP dialing with Happy Eyeballs (RFC 8305) and a memory of
//! address families the host cannot reach.
//!
//! The resolved addresses are interleaved by family (RFC 8305 §4), keeping
//! the order within a family. Connection attempts start one after another:
//! the next one starts when the previous fails or after
//! [`ATTEMPT_DELAY`], whichever comes first, so a black-holed address does
//! not hold up the other family. A failure that comes back at once
//! (ENETUNREACH, EHOSTUNREACH, ECONNREFUSED, ...) therefore starts the next
//! attempt at once. The first connection to succeed wins and the others are
//! dropped. All attempts together share one deadline, the same
//! [`CONNECT_TIMEOUT`] a single connect had.
//!
//! A host with no IPv6 route fails an IPv6 connect immediately with
//! ENETUNREACH. Rather than repeat that on every connection, the family is
//! remembered as unreachable for [`UNREACHABLE_TTL`] and its addresses go to
//! the end of the list, so IPv4 is tried first. The same applies to IPv4.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::timer::CONNECT_TIMEOUT;

/// Delay before the next address is tried while earlier attempts are still
/// pending (RFC 8305 recommends 250 ms).
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
/// How long a family that failed with a "no route" error is deprioritized.
pub const UNREACHABLE_TTL: Duration = Duration::from_secs(300);

static START: OnceLock<Instant> = OnceLock::new();
/// Milliseconds since [`START`] until which the family is deprioritized; 0 = not.
static V4_DOWN_UNTIL: AtomicU64 = AtomicU64::new(0);
static V6_DOWN_UNTIL: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Errors that mean "this host cannot send to that address family (or
/// address) at all", as opposed to the destination refusing or timing out.
pub fn is_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
    ) || e.raw_os_error() == Some(97) // EAFNOSUPPORT
}

/// Remember that `ip`'s family could not be reached.
pub fn mark_unreachable(ip: IpAddr) {
    if is_link_local_or_loopback(ip) {
        return;
    }
    let until = now_ms() + UNREACHABLE_TTL.as_millis() as u64;
    let slot = if ip.is_ipv4() {
        &V4_DOWN_UNTIL
    } else {
        &V6_DOWN_UNTIL
    };
    slot.store(until, Ordering::Relaxed);
}

/// A later success on the family clears the mark.
pub fn mark_reachable(ip: IpAddr) {
    let slot = if ip.is_ipv4() {
        &V4_DOWN_UNTIL
    } else {
        &V6_DOWN_UNTIL
    };
    slot.store(0, Ordering::Relaxed);
}

pub fn family_down(v6: bool) -> bool {
    let slot = if v6 { &V6_DOWN_UNTIL } else { &V4_DOWN_UNTIL };
    let until = slot.load(Ordering::Relaxed);
    until != 0 && now_ms() < until
}

fn is_link_local_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Whether this host can reach the IPv6 internet: 0 unknown, 1 yes, 2 no.
static V6_HOST: AtomicU64 = AtomicU64::new(0);
/// Milliseconds since [`START`] of the last probe.
static V6_PROBED_AT: AtomicU64 = AtomicU64::new(0);
/// How often the host's IPv6 reachability is probed again.
pub const PROBE_EVERY: Duration = Duration::from_secs(300);

/// A UDP `connect` only looks the route up and sends nothing. `None` means
/// the probe cannot tell (IPv6 sockets cannot even be created), and the
/// caller falls back to the routing table.
fn udp_probe() -> Option<bool> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    // Cloudflare's and Google's public resolvers.
    Some(
        ["[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"]
            .iter()
            .any(|a| sock.connect(*a).is_ok()),
    )
}

/// Does `/proc/net/ipv6_route` list a usable default route (`::/0`)? The
/// kernel always has a `::/0` reject route on `lo`, which does not count.
/// Used only when the UDP probe cannot run.
fn proc_default_route() -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") else {
        return false;
    };
    const RTF_REJECT: u32 = 0x0020_0000;
    text.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 10 || f[1] != "00" || !f[0].bytes().all(|c| c == b'0') || f[9] == "lo" {
            return false;
        }
        u32::from_str_radix(f[8], 16)
            .map(|flags| flags & RTF_REJECT == 0)
            .unwrap_or(false)
    })
}

/// Whether this host can reach the IPv6 internet.
pub fn probe_ipv6_route() -> bool {
    udp_probe().unwrap_or_else(proc_default_route)
}

/// Probe now and remember the result. Returns `Some(on)` when the answer
/// changed (including the first probe), `None` when it stayed the same.
pub fn refresh_ipv6_host() -> Option<bool> {
    let on = probe_ipv6_route();
    V6_PROBED_AT.store(now_ms().max(1), Ordering::Relaxed);
    let new = if on { 1 } else { 2 };
    let old = V6_HOST.swap(new, Ordering::Relaxed);
    (old != new).then_some(on)
}

/// Does the host have usable IPv6? Until the first probe it is assumed yes.
pub fn ipv6_host_ok() -> bool {
    V6_HOST.load(Ordering::Relaxed) != 2
}

/// Probe again if [`PROBE_EVERY`] has passed. Returns `Some(on)` when the
/// answer changed.
pub fn refresh_ipv6_if_due() -> Option<bool> {
    let last = V6_PROBED_AT.load(Ordering::Relaxed);
    if last != 0 && now_ms().saturating_sub(last) < PROBE_EVERY.as_millis() as u64 {
        return None;
    }
    refresh_ipv6_host()
}

/// The startup log line.
pub fn ipv6_status_line() -> &'static str {
    if !ipv6_config_on() {
        "ipv6=disabled (config)"
    } else if ipv6_host_ok() {
        "ipv6=on"
    } else {
        "ipv6=off (no route)"
    }
}

/// The `ipv6 on|off` switch from the database (default off). While off,
/// global IPv6 addresses are never dialed, whatever the route probe says.
static V6_CONFIG_ON: AtomicBool = AtomicBool::new(false);

pub fn set_ipv6_config(on: bool) {
    V6_CONFIG_ON.store(on, Ordering::Relaxed);
}

pub fn ipv6_config_on() -> bool {
    V6_CONFIG_ON.load(Ordering::Relaxed)
}

/// May global IPv6 be dialed? Only if the switch is on and the host has a
/// route to the IPv6 internet.
pub fn ipv6_usable() -> bool {
    ipv6_config_on() && ipv6_host_ok()
}

/// The error for a target whose only allowed addresses are IPv6.
pub fn ipv6_blocked_reason() -> &'static str {
    if ipv6_config_on() {
        "ipv6 unavailable (no route)"
    } else {
        "ipv6 disabled"
    }
}

/// Interleave the two families (RFC 8305 §4), first family first, keeping
/// the resolver's order within each family. The first family is IPv6, as in
/// RFC 6724, unless IPv6 is remembered as unreachable (and IPv4 is not).
/// Addresses of a family remembered as unreachable are moved behind the
/// others.
pub fn order(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let host_v6 = ipv6_usable();
    let (mut good, mut bad): (Vec<IpAddr>, Vec<IpAddr>) = ips
        .into_iter()
        .filter(|ip| host_v6 || !ip.is_ipv6() || is_link_local_or_loopback(*ip))
        .partition(|ip| !family_down(ip.is_ipv6()) || is_link_local_or_loopback(*ip));
    let first_v6 = !family_down(true) || family_down(false);
    interleave(&mut good, first_v6);
    interleave(&mut bad, first_v6);
    good.extend(bad);
    good
}

fn interleave(ips: &mut Vec<IpAddr>, first_v6: bool) {
    let mut v6: VecDeque<IpAddr> = VecDeque::new();
    let mut v4: VecDeque<IpAddr> = VecDeque::new();
    for ip in ips.drain(..) {
        if ip.is_ipv6() {
            v6.push_back(ip);
        } else {
            v4.push_back(ip);
        }
    }
    let (mut a, mut b) = if first_v6 { (v6, v4) } else { (v4, v6) };
    // RFC 6724 rule 9 / 8305: the first address is of the preferred family.
    while !a.is_empty() || !b.is_empty() {
        if let Some(ip) = a.pop_front() {
            ips.push(ip);
        }
        if let Some(ip) = b.pop_front() {
            ips.push(ip);
        }
    }
}

/// Race connects to `addrs` (already ordered) and return the first that
/// succeeds. `Err` carries the error of the attempt that failed last.
pub async fn connect_tcp(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    connect_reported(addrs)
        .await
        .map(|(s, _)| s)
        .map_err(|(e, _)| e)
}

/// [`connect_tcp`], also reporting the address of the attempt that failed
/// last, so a failure can be logged with its address family.
pub async fn connect_reported(
    addrs: &[SocketAddr],
) -> std::result::Result<(TcpStream, SocketAddr), (io::Error, Option<SocketAddr>)> {
    connect_with(addrs, CONNECT_TIMEOUT, |a| Box::pin(TcpStream::connect(a))).await
}

async fn connect_with<T, F>(
    addrs: &[SocketAddr],
    budget: Duration,
    dial: F,
) -> std::result::Result<(T, SocketAddr), (io::Error, Option<SocketAddr>)>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<T>> + Send>>,
{
    if addrs.is_empty() {
        return Err((io::Error::other("no address"), None));
    }
    let deadline = Instant::now() + budget;
    let mut pending: Vec<Attempt2<T>> = Vec::with_capacity(2);
    let mut next = 0usize;
    let mut last_err: Option<(io::Error, Option<SocketAddr>)> = None;
    let mut next_start = Instant::now();
    loop {
        // Start the next attempt when it is due and there is one left.
        if next < addrs.len() && Instant::now() >= next_start {
            let i = next;
            next += 1;
            let fut = dial(addrs[i]);
            pending.push(Box::pin(async move { (i, fut.await) }));
            next_start = Instant::now() + ATTEMPT_DELAY;
        }
        if pending.is_empty() {
            break;
        }
        let wake_at = if next < addrs.len() {
            next_start.min(deadline)
        } else {
            deadline
        };
        let outcome = tokio::select! {
            r = poll_any(&mut pending) => Some(r),
            _ = tokio::time::sleep_until(wake_at) => None,
        };
        match outcome {
            Some((i, Ok(s))) => {
                mark_reachable(addrs[i].ip());
                return Ok((s, addrs[i]));
            }
            Some((i, Err(e))) => {
                if is_unreachable(&e) {
                    mark_unreachable(addrs[i].ip());
                }
                last_err = Some((e, Some(addrs[i])));
                // A finished attempt lets the next one start now.
                next_start = Instant::now();
            }
            None => {
                if Instant::now() >= deadline {
                    return Err(match last_err {
                        Some(e) => e,
                        None => (
                            io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
                            Some(addrs[0]),
                        ),
                    });
                }
                // The stagger delay passed: loop starts the next attempt.
            }
        }
    }
    Err(match last_err {
        Some(e) => e,
        None => (io::Error::other("no address"), Some(addrs[0])),
    })
}

type Attempt2<T> = Pin<Box<dyn Future<Output = (usize, io::Result<T>)> + Send>>;

/// Wait for the first of the pending attempts to finish and remove it.
/// Every pending attempt is polled, so each registers its waker.
///
/// Every attempt that finished in this poll is removed, not only the one
/// returned: polling a finished attempt again panics ("async fn resumed
/// after completion"), which happened when two attempts failed in the same
/// poll. A success wins over failures that finished in the same poll;
/// otherwise the last failure is returned, as before.
async fn poll_any<T>(pending: &mut Vec<Attempt2<T>>) -> (usize, io::Result<T>) {
    std::future::poll_fn(|cx: &mut Context<'_>| {
        let mut done: Vec<(usize, (usize, io::Result<T>))> = Vec::new();
        for (k, f) in pending.iter_mut().enumerate() {
            if let Poll::Ready(r) = f.as_mut().poll(cx) {
                let ok = r.1.is_ok();
                done.push((k, r));
                if ok {
                    break;
                }
            }
        }
        let Some(pick) = done
            .iter()
            .position(|(_, r)| r.1.is_ok())
            .or_else(|| done.len().checked_sub(1))
        else {
            return Poll::Pending;
        };
        let mut finished: Vec<usize> = done.iter().map(|(k, _)| *k).collect();
        finished.sort_unstable();
        for k in finished.into_iter().rev() {
            drop(pending.swap_remove(k));
        }
        Poll::Ready(done.swap_remove(pick).1)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn reset() {
        V4_DOWN_UNTIL.store(0, Ordering::Relaxed);
        V6_DOWN_UNTIL.store(0, Ordering::Relaxed);
        // The existing tests describe the automatic behavior, i.e. switch on.
        V6_CONFIG_ON.store(true, Ordering::Relaxed);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn no_host_ipv6_skips_aaaa_addresses_but_keeps_link_local() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let ips = vec![ip("2001:db8::1"), ip("192.0.2.1"), ip("fe80::1")];
        V6_HOST.store(2, Ordering::Relaxed);
        assert!(!ipv6_host_ok());
        assert_eq!(ipv6_status_line(), "ipv6=off (no route)");
        let out = order(ips.clone());
        assert!(!out.contains(&ip("2001:db8::1")), "{out:?}");
        assert!(out.contains(&ip("192.0.2.1")));
        assert!(out.contains(&ip("fe80::1")));
        // Only AAAA: nothing is left to try.
        assert!(order(vec![ip("2001:db8::1")]).is_empty());
        V6_HOST.store(1, Ordering::Relaxed);
        assert_eq!(ipv6_status_line(), "ipv6=on");
        assert!(order(ips).contains(&ip("2001:db8::1")));
        reset();
        V6_HOST.store(0, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn config_switch_off_by_default_skips_global_ipv6_even_with_a_route() {
        let _g = TEST_LOCK.lock().await;
        reset();
        V6_HOST.store(1, Ordering::Relaxed); // host has an IPv6 route
        set_ipv6_config(false);
        assert!(!ipv6_usable());
        assert_eq!(ipv6_status_line(), "ipv6=disabled (config)");
        assert_eq!(ipv6_blocked_reason(), "ipv6 disabled");
        let out = order(vec![ip("2001:db8::1"), ip("192.0.2.1")]);
        assert_eq!(out, vec![ip("192.0.2.1")]);
        assert!(order(vec![ip("2001:db8::1")]).is_empty());
        // Switch on: the route probe decides, as in 0.6.2.
        set_ipv6_config(true);
        assert!(ipv6_usable());
        assert_eq!(ipv6_status_line(), "ipv6=on");
        assert!(order(vec![ip("2001:db8::1"), ip("192.0.2.1")]).contains(&ip("2001:db8::1")));
        V6_HOST.store(2, Ordering::Relaxed);
        assert_eq!(ipv6_status_line(), "ipv6=off (no route)");
        assert_eq!(ipv6_blocked_reason(), "ipv6 unavailable (no route)");
        reset();
        V6_CONFIG_ON.store(false, Ordering::Relaxed);
        V6_HOST.store(0, Ordering::Relaxed);
    }

    #[test]
    fn probe_agrees_with_the_kernel_route_table() {
        // Whatever the box is, the UDP probe and the routing table should
        // give the same answer about a default IPv6 route.
        if let Some(p) = udp_probe() {
            assert_eq!(p, proc_default_route());
        }
    }

    #[tokio::test]
    async fn interleaves_families_and_moves_unreachable_v6_last() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let ips = vec![
            ip("192.0.2.1"),
            ip("192.0.2.2"),
            ip("2001:db8::1"),
            ip("2001:db8::2"),
        ];
        // IPv6 first by default, then alternating.
        assert_eq!(
            order(ips.clone()),
            vec![
                ip("2001:db8::1"),
                ip("192.0.2.1"),
                ip("2001:db8::2"),
                ip("192.0.2.2")
            ]
        );
        mark_unreachable(ip("2001:db8::9"));
        assert_eq!(
            order(ips.clone()),
            vec![
                ip("192.0.2.1"),
                ip("192.0.2.2"),
                ip("2001:db8::1"),
                ip("2001:db8::2")
            ]
        );
        reset();
    }

    fn unreachable() -> io::Error {
        io::Error::from(io::ErrorKind::NetworkUnreachable)
    }

    #[tokio::test]
    async fn v6_unreachable_falls_back_to_v4_at_once_and_is_remembered() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let addrs: Vec<SocketAddr> = order(vec![ip("192.0.2.1"), ip("2001:db8::1")])
            .into_iter()
            .map(|ip| SocketAddr::new(ip, 443))
            .collect();
        assert!(addrs[0].is_ipv6());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let t0 = std::time::Instant::now();
        let r = connect_with(&addrs, Duration::from_secs(10), move |a| {
            c.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                if a.is_ipv6() {
                    Err(unreachable())
                } else {
                    Ok("v4")
                }
            })
        })
        .await;
        assert_eq!(r.unwrap().0, "v4");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        // Immediate failure: no 250 ms stagger was waited.
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "{:?}",
            t0.elapsed()
        );
        assert!(family_down(true));
        assert!(!family_down(false));
        // Next time IPv4 is first.
        let again = order(vec![ip("2001:db8::1"), ip("192.0.2.1")]);
        assert!(again[0].is_ipv4());
        reset();
    }

    #[tokio::test]
    async fn slow_first_attempt_starts_the_other_family_after_the_delay() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let addrs = vec![
            SocketAddr::new(ip("2001:db8::1"), 443),
            SocketAddr::new(ip("192.0.2.1"), 443),
        ];
        let t0 = std::time::Instant::now();
        let r = connect_with(&addrs, Duration::from_secs(10), |a| {
            Box::pin(async move {
                if a.is_ipv6() {
                    // Black hole: never answers within the test.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Err(io::Error::other("late"))
                } else {
                    Ok("v4")
                }
            })
        })
        .await;
        let took = t0.elapsed();
        assert_eq!(r.unwrap().0, "v4");
        assert!(took >= ATTEMPT_DELAY, "{took:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[tokio::test]
    async fn all_fail_returns_the_last_error_once_and_respects_the_deadline() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let addrs = vec![
            SocketAddr::new(ip("192.0.2.1"), 443),
            SocketAddr::new(ip("192.0.2.2"), 443),
            SocketAddr::new(ip("2001:db8::1"), 443),
        ];
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let r: std::result::Result<((), SocketAddr), _> =
            connect_with(&addrs, Duration::from_secs(10), move |a| {
                let n = c.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    if a.is_ipv6() || n == 2 {
                        Err(unreachable())
                    } else {
                        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                    }
                })
            })
            .await;
        let (e, _) = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // Hanging attempts end at the shared deadline.
        let t0 = std::time::Instant::now();
        let r = connect_with(&addrs, Duration::from_millis(300), |_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            })
        })
        .await;
        assert_eq!(r.unwrap_err().0.kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_secs(2));
        reset();
    }

    #[tokio::test]
    async fn real_sockets_v6_unroutable_then_loopback_v4() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 2001:db8::/32 is documentation space: no route on the test box
        // either, but do not assume; check.
        let probe = std::net::UdpSocket::bind("[::]:0").and_then(|s| s.connect("[2001:db8::1]:9"));
        if probe.is_ok() {
            return; // the box has an IPv6 route; nothing to test
        }
        let addrs = vec![
            SocketAddr::new(ip("2001:db8::1"), port),
            SocketAddr::new(ip("127.0.0.1"), port),
        ];
        let s = connect_tcp(&addrs).await.unwrap();
        assert!(s.peer_addr().unwrap().is_ipv4());
        assert!(family_down(true));
        reset();
    }

    /// Two attempts that fail in the very same poll. Before the fix the
    /// second finished attempt stayed in `pending` and was polled again,
    /// which panicked.
    async fn fail_together(
        addrs: &[SocketAddr],
        gate: std::sync::Arc<tokio::sync::Notify>,
        calls: std::sync::Arc<AtomicUsize>,
    ) -> std::result::Result<(&'static str, SocketAddr), (io::Error, Option<SocketAddr>)> {
        connect_with(addrs, Duration::from_secs(10), move |a| {
            let gate = gate.clone();
            let calls = calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::Relaxed);
                if a.port() == 3 {
                    return Ok("third");
                }
                // Both of the first two wait for the same notification, so
                // they are ready together.
                gate.notified().await;
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            })
        })
        .await
    }

    #[tokio::test]
    async fn two_attempts_failing_in_the_same_poll_do_not_panic_and_the_next_is_tried() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let addrs = vec![
            SocketAddr::new(ip("192.0.2.1"), 1),
            SocketAddr::new(ip("192.0.2.2"), 2),
            SocketAddr::new(ip("192.0.2.3"), 3),
        ];
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let g = gate.clone();
        tokio::spawn(async move {
            // After the 250 ms stagger both attempts are waiting.
            tokio::time::sleep(Duration::from_millis(600)).await;
            g.notify_waiters();
        });
        let r = fail_together(&addrs, gate, calls.clone()).await;
        assert_eq!(r.unwrap().0, "third");
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        reset();
    }

    #[tokio::test]
    async fn two_attempts_failing_in_the_same_poll_return_the_error_when_none_is_left() {
        let _g = TEST_LOCK.lock().await;
        reset();
        let addrs = vec![
            SocketAddr::new(ip("192.0.2.1"), 1),
            SocketAddr::new(ip("192.0.2.2"), 2),
        ];
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let g = gate.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            g.notify_waiters();
        });
        let r = fail_together(&addrs, gate, calls.clone()).await;
        assert_eq!(r.unwrap_err().0.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        reset();
    }
}
