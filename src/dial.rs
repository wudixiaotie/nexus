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
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Interleave the two families (RFC 8305 §4), first family first, keeping
/// the resolver's order within each family. The first family is IPv6, as in
/// RFC 6724, unless IPv6 is remembered as unreachable (and IPv4 is not).
/// Addresses of a family remembered as unreachable are moved behind the
/// others.
pub fn order(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let (mut good, mut bad): (Vec<IpAddr>, Vec<IpAddr>) = ips
        .into_iter()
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
    connect_with(addrs, CONNECT_TIMEOUT, |a| Box::pin(TcpStream::connect(a))).await
}

async fn connect_with<T, F>(addrs: &[SocketAddr], budget: Duration, dial: F) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<T>> + Send>>,
{
    if addrs.is_empty() {
        return Err(io::Error::other("no address"));
    }
    let deadline = Instant::now() + budget;
    let mut pending: Vec<Attempt2<T>> = Vec::with_capacity(2);
    let mut next = 0usize;
    let mut last_err: Option<io::Error> = None;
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
                return Ok(s);
            }
            Some((i, Err(e))) => {
                if is_unreachable(&e) {
                    mark_unreachable(addrs[i].ip());
                }
                last_err = Some(e);
                // A finished attempt lets the next one start now.
                next_start = Instant::now();
            }
            None => {
                if Instant::now() >= deadline {
                    return Err(last_err.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "connect timeout")
                    }));
                }
                // The stagger delay passed: loop starts the next attempt.
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no address")))
}

type Attempt2<T> = Pin<Box<dyn Future<Output = (usize, io::Result<T>)> + Send>>;

/// Wait for the first of the pending attempts to finish and remove it.
/// Every pending attempt is polled, so each registers its waker.
async fn poll_any<T>(pending: &mut Vec<Attempt2<T>>) -> (usize, io::Result<T>) {
    std::future::poll_fn(|cx: &mut Context<'_>| {
        let mut done = None;
        for (k, f) in pending.iter_mut().enumerate() {
            if let Poll::Ready(r) = f.as_mut().poll(cx) {
                // Prefer a success over a failure that finished in the same
                // poll.
                let ok = r.1.is_ok();
                if done.is_none() || ok {
                    done = Some((k, r));
                }
                if ok {
                    break;
                }
            }
        }
        match done {
            Some((k, r)) => {
                drop(pending.swap_remove(k));
                Poll::Ready(r)
            }
            None => Poll::Pending,
        }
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
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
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
        let r: io::Result<&str> = connect_with(&addrs, Duration::from_secs(10), move |a| {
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
        assert_eq!(r.unwrap(), "v4");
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
        let r: io::Result<&str> = connect_with(&addrs, Duration::from_secs(10), |a| {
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
        assert_eq!(r.unwrap(), "v4");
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
        let r: io::Result<()> = connect_with(&addrs, Duration::from_secs(10), move |a| {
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
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // Hanging attempts end at the shared deadline.
        let t0 = std::time::Instant::now();
        let r: io::Result<()> = connect_with(&addrs, Duration::from_millis(300), |_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            })
        })
        .await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
}
