//! UDP demux. New Initials spawn a connection task. Sends run on a second
//! task so a full send buffer cannot stop the socket from being read.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, RwLock};

use crate::bw::Bandwidth;
use crate::pool::Pool;
use crate::util;
use crate::Result;

use super::conn::Conn;
use super::packet::{peek_dcid, Cid};
use super::retry::{self, HalfOpen, TokenKey};
use super::{CertSnap, Egress, QuicSession, UnauthTable};
use crate::obfs::{Salamander, SaltRng};

pub async fn endpoint(
    sock: Arc<UdpSocket>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    quic_pool: Arc<Pool>,
    bw: Arc<Bandwidth>,
    session_tx: mpsc::Sender<QuicSession>,
    obfs: Option<Arc<Salamander>>,
) -> Result<()> {
    // quic-go asks for ~7 MiB via SO_RCVBUF, then SO_RCVBUFFORCE (and the
    // send equivalents). FORCE needs CAP_NET_ADMIN. Linux reports twice the
    // stored size. Below the target the kernel cap won; the sender still
    // has to survive the drops.
    let want = 7 * 1024 * 1024;
    let (recv, send) = udpbuf::raise(sock.as_raw_fd(), want).unwrap_or((0, 0));
    ::log::info!("udp buffers recv {recv} send {send}");
    if recv < want || send < want {
        ::log::warn!(
            "udp buffer below 7 MiB (recv {recv} send {send}); SO_RCVBUFFORCE needs CAP_NET_ADMIN"
        );
    }
    let mut routes: HashMap<Cid, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut dropped: u64 = 0;
    let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(2048);
    let send_sock = Arc::clone(&sock);
    let send_obfs = obfs.clone();
    tokio::spawn(async move {
        // One failed datagram (ENOBUFS, EHOSTUNREACH, a peer address the
        // route table rejects) must not end the writer every connection
        // shares. quic-go logs send errors per packet and keeps going.
        let mut errors: u64 = 0;
        let mut rng = SaltRng::new();
        let mut wire: Vec<u8> = Vec::new();
        while let Some((peer, pkt)) = out_rx.recv().await {
            let data: &[u8] = match &send_obfs {
                Some(o) => {
                    o.obfuscate_into(&mut rng, &pkt, &mut wire);
                    &wire
                }
                None => &pkt,
            };
            if let Err(e) = send_sock.send_to(data, peer).await {
                errors = errors.saturating_add(1);
                if errors == 1 || errors % 1000 == 0 {
                    ::log::warn!("udp send to {peer}: {e} ({errors} errors)");
                }
            }
        }
    });
    // A finished connection task reports its CIDs here so the route table
    // does not grow forever (quic-go connIDManager / packetHandlerMap).
    let (gone_tx, mut gone_rx) = mpsc::unbounded_channel::<(Cid, Cid)>();
    let half = Arc::new(HalfOpen::default());
    let unauth = UnauthTable::default();
    // Connections that have not passed Hy2 /auth charge this small pool, not
    // `quic_pool`, so probes cannot take memory from authenticated clients.
    // Same window limits as `quic_pool`: what is advertised in the handshake
    // does not change when the connection moves over.
    let preauth_pool =
        Pool::with_windows(PREAUTH_POOL, quic_pool.window_cap(), quic_pool.stream_cap());
    let tokens = TokenKey::random();
    let mut recv_errors: u64 = 0;
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, peer) = tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok(v) => {
                    recv_errors = 0;
                    v
                }
                // A failed recvmsg (ICMP error queued on the socket, ENOMEM)
                // is not fatal: log and keep reading, backing off if it
                // repeats, instead of ending the endpoint for good.
                Err(e) => {
                    recv_errors = recv_errors.saturating_add(1);
                    if recv_errors == 1 || recv_errors % 1000 == 0 {
                        ::log::warn!("udp recv: {e} ({recv_errors} in a row)");
                    }
                    let wait = Duration::from_millis(recv_errors.min(1000));
                    tokio::time::sleep(wait).await;
                    continue;
                }
            },
            Some((a, b)) = gone_rx.recv() => {
                routes.remove(&a);
                routes.remove(&b);
                continue;
            }
        };
        // With salamander on every datagram is obfuscated; anything that does
        // not unwrap to a QUIC packet is dropped by the normal parsing below.
        let start = match &obfs {
            Some(o) => match o.deobfuscate(&mut buf[..n]) {
                Some(off) => off,
                None => continue,
            },
            None => 0,
        };
        let pkt = buf[start..n].to_vec();
        if pkt.is_empty() {
            continue;
        }
        let dcid = match peek_dcid(&pkt) {
            Some(c) => c,
            None => continue,
        };
        if let Some(tx) = routes.get(&dcid) {
            if tx.try_send((peer, pkt)).is_err() {
                dropped = dropped.saturating_add(1);
                if dropped == 1 || dropped % 1000 == 0 {
                    ::log::warn!("udp demux dropped {dropped} datagrams; conn queue full");
                }
            }
            continue;
        }
        // A new connection starts with a client Initial of at least 1200
        // bytes (RFC 9000 14.1) and a DCID of at least 8 bytes (7.2).
        if n < MIN_INITIAL {
            continue;
        }
        let Some(hdr) = retry::parse_initial(&pkt) else {
            continue;
        };
        if hdr.dcid.len() < 8 {
            continue;
        }
        let now = util::now_unix();
        let retried = if hdr.token.is_empty() {
            None
        } else {
            tokens
                .check(&hdr.token, peer.ip(), &hdr.dcid, now)
                .map(|odcid| (odcid, hdr.dcid.clone()))
        };
        // Under handshake load, make new clients prove their address first.
        if retried.is_none() && half.total() >= RETRY_ABOVE {
            let retry_scid = util::random::<8>();
            let token = tokens.mint(peer.ip(), &hdr.dcid, &retry_scid, now);
            if let Some(p) = retry::build_retry(&hdr.scid, &retry_scid, &hdr.dcid, &token) {
                let _ = out_tx.try_send((peer, p));
            }
            continue;
        }
        let Some(slot) = half.take(peer, HALF_OPEN_MAX, HALF_OPEN_PER_IP) else {
            continue;
        };
        // Held past the handshake until Hy2 /auth succeeds or the
        // connection ends, so finished-but-unauthenticated connections are
        // bounded per source too (the server also closes them after
        // AUTH_DEADLINE).
        let Some(unauth_slot) = unauth.take(peer, UNAUTH_MAX, UNAUTH_PER_IP) else {
            continue;
        };
        let scid = Cid::new(&util::random::<8>()).unwrap();
        let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
        let (ingress_tx, ingress_rx) = mpsc::channel(128);
        let (egress_tx, egress_rx) = mpsc::channel(64);
        let last_rx = Arc::new(std::sync::atomic::AtomicU64::new(util::mono_ms()));
        let session = QuicSession {
            ingress: ingress_rx,
            egress: egress_tx,
            peer,
            last_rx: Arc::clone(&last_rx),
            unauth: Some(unauth_slot),
        };
        // A full session queue used to leave the route installed and
        // the connection task unspawned, so every later packet for
        // that CID was discarded and the client timed out.
        if session_tx.try_send(session).is_err() {
            continue;
        }
        routes.insert(dcid.clone(), tx.clone());
        routes.insert(scid.clone(), tx.clone());
        let _ = tx.try_send((peer, pkt));
        let mut conn = Conn::new(
            peer,
            scid.clone(),
            Vec::new(),
            ingress_tx,
            Arc::clone(&preauth_pool),
            Arc::clone(&bw),
        );
        conn.auth_pool = Some(Arc::clone(&quic_pool));
        conn.half_open = Some(slot);
        conn.rx_stamp = last_rx;
        if let Some(r) = retried {
            // The client proved its address: no anti-amplification limit.
            conn.validated = true;
            conn.retry = Some(r);
        }
        let certs_c = Arc::clone(&certs);
        let out = out_tx.clone();
        let gone = gone_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = run_conn(conn, rx, egress_rx, certs_c, out).await {
                ::log::info!("quic conn: {e}");
            }
            let _ = gone.send((dcid, scid));
        });
    }
}

/// Smallest datagram that may open a connection (RFC 9000 14.1).
const MIN_INITIAL: usize = 1200;
/// Handshakes in progress at once, and from one source.
const HALF_OPEN_MAX: usize = 256;
const HALF_OPEN_PER_IP: u32 = 1;
/// Above this many open handshakes new clients get a Retry first.
const RETRY_ABOVE: usize = 32;
/// Connections not yet past Hy2 /auth (handshake included), in total and
/// from one source (IPv4 address or IPv6 /64).
///
/// One per source, fixed: a client that is not authenticated yet needs one
/// connection, and a second from the same address before /auth is a probe.
/// The total stays at the half-open limit so several sources cannot easily
/// fill it and starve a legitimate new connection.
pub(crate) const UNAUTH_MAX: usize = HALF_OPEN_MAX;
pub(crate) const UNAUTH_PER_IP: u32 = 1;
/// Memory for connections before /auth: the advertised receive window and
/// held retransmissions, 32 KiB each, plus the packet scratch.
pub(crate) const PREAUTH_POOL: usize = UNAUTH_MAX * 32 * 1024 + crate::pool::QUIC_SCRATCH;

fn take_egress(conn: &mut Conn, msg: Egress) {
    match msg {
        Egress::Stream { id, data, fin } => conn.enqueue_stream(id, data, fin),
        Egress::Datagram(d) => {
            if !conn.enqueue_datagram(d) && conn.dropped_datagrams % 1000 == 1 {
                ::log::debug!(
                    "quic {} datagram queue full; {} dropped",
                    conn.peer,
                    conn.dropped_datagrams
                );
            }
        }
        Egress::Rate(r) => conn.set_rate(r),
        Egress::Abort { id } => conn.abort_stream(id),
        Egress::Done { id } => conn.finish_stream(id),
        Egress::Authed => conn.promote(),
        Egress::Close => conn.fail(super::conn::code::NO_ERROR),
        Egress::CloseApp(code) => conn.fail_app(code),
    }
}

pub(crate) async fn run_conn(
    mut conn: Conn,
    mut pkts: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    mut egress: mpsc::Receiver<Egress>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    out: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Result<()> {
    // Loss, PTO and delayed-ACK deadlines come from the connection
    // (`next_timeout`). The interval is only a fallback and the idle check.
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut timer = std::pin::pin!(tokio::time::sleep(Duration::from_secs(3600)));
    // quic-go's pacingDeadline. Pending means "no pacer timer armed".
    let mut pace_sleep = std::pin::pin!(tokio::time::sleep(Duration::from_secs(3600)));
    // Packets already counted in flight, waiting for the UDP writer. The
    // connection loop must not await that writer: a full socket would block
    // this task, so a TCPResponse enqueued by the relay after connect()
    // would sit in the egress channel with nobody reading it.
    let mut pending: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut wakes = [0u64; 4];
    let mut wake_log = tokio::time::Instant::now();
    loop {
        tokio::select! {
            Some((from, pkt)) = pkts.recv() => {
                wakes[0] += 1;
                conn.input_from(&pkt, from, &certs).await?;
            }
            // Always drain app writes. Gating this on sendq.len() left a
            // TCPResponse unread while the client sat silent waiting for it:
            // no further input arrived to re-check the guard, and the tick
            // could not read the channel either.
            Some(msg) = egress.recv() => {
                wakes[1] += 1;
                take_egress(&mut conn, msg);
            }
            _ = tick.tick() => {
                wakes[2] += 1;
                if conn.last_rx.elapsed() > conn.idle_timeout {
                    break;
                }
            }
            _ = &mut pace_sleep => {
                wakes[3] += 1;
            }
            _ = &mut timer => {
                wakes[2] += 1;
            }
            else => break,
        }
        if crate::util::pool_log()
            && wake_log.elapsed() >= Duration::from_secs(2)
            && (!conn.sendq.is_empty() || !pending.is_empty())
        {
            wake_log = tokio::time::Instant::now();
            ::log::info!(
                "conn loop input {} app {} tick {} pace {} sendq {} pending {}",
                wakes[0],
                wakes[1],
                wakes[2],
                wakes[3],
                conn.sendq.len(),
                pending.len()
            );
        }
        // Deliver anything the application couldn't take last time, then
        // packetize. Skipping drain while a UDP send is queued is how a
        // TCPResponse stayed in sendq until the client gave up.
        conn.flush_inbound();
        // Keep packetizing while the application has bytes. Stopping at 64
        // left the TCPResponse in sendq for the whole time the UDP writer
        // was behind, and nothing woke it until the client closed.
        if pending.len() < 128 {
            for pkt in conn.drain_output() {
                pending.push_back(pkt);
                if pending.len() >= 128 {
                    break;
                }
            }
        }
        while let Some(pkt) = pending.pop_front() {
            match out.try_send((conn.peer, pkt)) {
                Ok(()) => {}
                Err(TrySendError::Full((_, pkt))) => {
                    pending.push_front(pkt);
                    break;
                }
                Err(TrySendError::Closed(_)) => return Ok(()),
            }
        }
        // Arm the pacer only after a real send attempt. A fresh Sleep is
        // pending until then, so an idle connection is woken by the loss tick.
        // A packet still queued for the UDP writer retries on a short timer
        // instead of blocking the loop.
        if !pending.is_empty() {
            pace_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_millis(1));
        } else if let Some(wait) = conn.pace_wait.take() {
            pace_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + wait);
        } else {
            pace_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(3600));
        }
        let next = conn
            .next_timeout()
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
        timer.as_mut().reset(next);
        if conn.closed {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_auth_limits_are_the_fixed_values() {
        assert_eq!(UNAUTH_PER_IP, 1);
        assert_eq!(HALF_OPEN_PER_IP, 1);
        assert_eq!(UNAUTH_MAX, 256);
        assert_eq!(UNAUTH_MAX, HALF_OPEN_MAX);
        assert_eq!(
            PREAUTH_POOL,
            256 * 32 * 1024 + crate::pool::QUIC_SCRATCH,
            "the pre-auth pool is small and separate"
        );
    }

    #[test]
    fn one_unauthenticated_connection_per_source_and_the_total_is_capped() {
        let t = UnauthTable::default();
        let a: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let a2: SocketAddr = "198.51.100.1:2000".parse().unwrap();
        let s = t.take(a, UNAUTH_MAX, UNAUTH_PER_IP).expect("first");
        assert!(t.take(a2, UNAUTH_MAX, UNAUTH_PER_IP).is_none());
        drop(s);
        assert!(t.take(a2, UNAUTH_MAX, UNAUTH_PER_IP).is_some());
        let mut held = Vec::new();
        for i in 0..UNAUTH_MAX {
            let p: SocketAddr = format!("10.1.{}.{}:1", i / 200, i % 200 + 1)
                .parse()
                .unwrap();
            held.push(
                t.take(p, UNAUTH_MAX, UNAUTH_PER_IP)
                    .expect("distinct source"),
            );
        }
        assert!(held.len() >= UNAUTH_MAX - 1);
        let extra: SocketAddr = "203.0.113.1:1".parse().unwrap();
        assert!(t.take(extra, UNAUTH_MAX, UNAUTH_PER_IP).is_none());
    }
}
