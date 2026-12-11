//! Per-user accounting: access log lines, live connection counts, hourly
//! traffic buckets, and the local control socket `nexus stat` asks.
//!
//! Hot path cost is one relaxed atomic add per read or write. Everything
//! else (connection open and close, the minute flush, a stats query) is rare.
//!
//! Persistence is a sidecar file `<db>.traffic` next to the database, same
//! style as the DB (magic, version, length, truncated SHA-256, atomic
//! write). The daemon is its only writer. Keeping it out of `nexus.db`
//! means a minute-by-minute write never rewrites the certificate and keys,
//! and `nexus config ...` can never clobber it.
//!
//! Layout, big-endian:
//! ```text
//! 0..4    magic b"NXTR"
//! 4..6    format version = 1
//! 6..10   body length
//! 10..26  first 16 bytes of SHA-256(body)
//! 26..    body: u32 users, then per user: u8 name length, name,
//!         u32 buckets, then per bucket: u32 hour (unix/3600), u64 up, u64 down
//!         version 2 only, after the users: for the decoy pages of VLESS and
//!         then Hy2, u32 buckets, then per bucket: u32 hour, u64 count,
//!         u64 up, u64 down
//! ```
//! Version 1 files (0.9.x and older) have no decoy section and still load:
//! the decoy history starts empty, and the next write is version 2.
//! Up is client → server, down is server → client, counted on the payload
//! (after Reality/QUIC framing and Vision padding).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::AcmeAttempt;

use crate::{crypto, Result};

const MAGIC: &[u8; 4] = b"NXTR";
const VERSION: u16 = 2;
const VERSION_V1: u16 = 1;
const HEADER: usize = 26;
/// 30 days of hourly buckets.
pub const KEEP_HOURS: u32 = 30 * 24;
const DAY_HOURS: u32 = 24;
/// Upper bound on a control reply, so a bad peer cannot make the CLI buffer
/// without limit.
const MAX_REPLY: u64 = 1 << 20;

pub type Pair = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Vless,
    Hy2,
    Hy2Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Vless => "vless",
            Proto::Hy2 => "hy2",
            Proto::Hy2Udp => "hy2-udp",
        }
    }
}

// ---------------------------------------------------------------------------
// History: hourly buckets, pure data.

/// The two decoy pages, as indexes into the history and the live meters.
pub const DECOY_VLESS: usize = 0;
pub const DECOY_HY2: usize = 1;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    users: BTreeMap<String, BTreeMap<u32, Pair>>,
    /// Hourly decoy buckets, VLESS then Hy2 (count, up, down).
    decoy: [BTreeMap<u32, DecoyUse>; 2],
}

impl History {
    pub fn add(&mut self, name: &str, hour: u32, up: u64, down: u64) {
        let b = self
            .users
            .entry(name.to_string())
            .or_default()
            .entry(hour)
            .or_insert((0, 0));
        b.0 = b.0.saturating_add(up);
        b.1 = b.1.saturating_add(down);
    }

    /// The decoy rows of `nexus stat`: VLESS and Hy2 over 24 hours and 30 days.
    pub fn decoy_windows(&self, now_hour: u32) -> (DecoyWin, DecoyWin) {
        let win = |k| DecoyWin {
            h24: self.decoy_sum(k, now_hour, DAY_HOURS),
            d30: self.decoy_sum(k, now_hour, KEEP_HOURS),
        };
        (win(DECOY_VLESS), win(DECOY_HY2))
    }

    pub fn add_decoy(&mut self, kind: usize, hour: u32, d: DecoyUse) {
        let b = self.decoy[kind].entry(hour).or_default();
        b.count = b.count.saturating_add(d.count);
        b.up = b.up.saturating_add(d.up);
        b.down = b.down.saturating_add(d.down);
    }

    /// Sum of the last `hours` hourly decoy buckets, the current hour included.
    pub fn decoy_sum(&self, kind: usize, now_hour: u32, hours: u32) -> DecoyUse {
        let from = now_hour.saturating_sub(hours - 1);
        let mut t = DecoyUse::default();
        for (_, d) in self.decoy[kind].range(from..) {
            t.count = t.count.saturating_add(d.count);
            t.up = t.up.saturating_add(d.up);
            t.down = t.down.saturating_add(d.down);
        }
        t
    }

    /// Every hourly decoy bucket of one page, by hour (unix/3600).
    pub fn decoy_buckets(&self, kind: usize) -> Vec<(u32, DecoyUse)> {
        self.decoy[kind].iter().map(|(h, d)| (*h, *d)).collect()
    }

    /// Drop buckets older than 30 days. True if anything was removed.
    pub fn prune(&mut self, now_hour: u32) -> bool {
        let oldest = now_hour.saturating_sub(KEEP_HOURS - 1);
        let mut changed = false;
        for kind in &mut self.decoy {
            let before = kind.len();
            kind.retain(|h, _| *h >= oldest);
            changed |= kind.len() != before;
        }
        for buckets in self.users.values_mut() {
            let before = buckets.len();
            buckets.retain(|h, _| *h >= oldest);
            changed |= buckets.len() != before;
        }
        let users = self.users.len();
        self.users.retain(|_, b| !b.is_empty());
        changed | (users != self.users.len())
    }

    /// Sum of the last `hours` hourly buckets, the current hour included.
    pub fn sum(&self, name: &str, now_hour: u32, hours: u32) -> Pair {
        let from = now_hour.saturating_sub(hours - 1);
        let mut t = (0u64, 0u64);
        if let Some(b) = self.users.get(name) {
            for (_, (u, d)) in b.range(from..) {
                t.0 = t.0.saturating_add(*u);
                t.1 = t.1.saturating_add(*d);
            }
        }
        t
    }

    /// Every hourly bucket of one user, by hour (unix/3600).
    pub fn buckets(&self, name: &str) -> Vec<(u32, Pair)> {
        self.users
            .get(name)
            .map(|b| b.iter().map(|(h, p)| (*h, *p)).collect())
            .unwrap_or_default()
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.users.keys()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(self.users.len() as u32).to_be_bytes());
        for (name, buckets) in &self.users {
            let n = name.as_bytes();
            body.push(n.len().min(255) as u8);
            body.extend_from_slice(&n[..n.len().min(255)]);
            body.extend_from_slice(&(buckets.len() as u32).to_be_bytes());
            for (h, (u, d)) in buckets {
                body.extend_from_slice(&h.to_be_bytes());
                body.extend_from_slice(&u.to_be_bytes());
                body.extend_from_slice(&d.to_be_bytes());
            }
        }
        for kind in &self.decoy {
            body.extend_from_slice(&(kind.len() as u32).to_be_bytes());
            for (h, d) in kind {
                body.extend_from_slice(&h.to_be_bytes());
                body.extend_from_slice(&d.count.to_be_bytes());
                body.extend_from_slice(&d.up.to_be_bytes());
                body.extend_from_slice(&d.down.to_be_bytes());
            }
        }
        let sum = crypto::sha256(&body);
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&sum[..16]);
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER || &bytes[0..4] != MAGIC {
            return Err(err!("traffic file: bad magic"));
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != VERSION && version != VERSION_V1 {
            return Err(err!("traffic file version {version} is not supported"));
        }
        let len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        if bytes.len() != HEADER + len {
            return Err(err!("traffic file: length mismatch"));
        }
        let body = &bytes[HEADER..];
        if crypto::sha256(body)[..16] != bytes[10..26] {
            return Err(err!("traffic file: checksum mismatch"));
        }
        let mut r = body;
        let nusers = take(&mut r, 4).map(be32)?;
        let mut h = History::default();
        for _ in 0..nusers {
            let nl = take(&mut r, 1)?[0] as usize;
            let name = std::str::from_utf8(take(&mut r, nl)?)
                .map_err(|_| err!("traffic file: name is not utf-8"))?
                .to_string();
            let nb = take(&mut r, 4).map(be32)?;
            for _ in 0..nb {
                let hour = take(&mut r, 4).map(be32)?;
                let up = be64(take(&mut r, 8)?);
                let down = be64(take(&mut r, 8)?);
                h.add(&name, hour, up, down);
            }
        }
        if version == VERSION {
            for kind in 0..2 {
                let nb = take(&mut r, 4).map(be32)?;
                for _ in 0..nb {
                    let hour = take(&mut r, 4).map(be32)?;
                    let count = be64(take(&mut r, 8)?);
                    let up = be64(take(&mut r, 8)?);
                    let down = be64(take(&mut r, 8)?);
                    h.add_decoy(kind, hour, DecoyUse { count, up, down });
                }
            }
        }
        if !r.is_empty() {
            return Err(err!("traffic file: trailing bytes"));
        }
        Ok(h)
    }
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if r.len() < n {
        return Err(err!("traffic file truncated"));
    }
    let (a, b) = r.split_at(n);
    *r = b;
    Ok(a)
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Live meters.

/// One per configured user. The byte counters hold what has not been rolled
/// into [`History`] yet.
/// Live counts of one user from one source IP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpUse {
    /// VLESS 代理 (proxied TCP connections).
    pub vless: u32,
    /// Hy2 代理 (streams plus UDP sessions).
    pub hy2: u32,
    /// Hy2 客户端 (QUIC connections).
    pub clients: u32,
}

impl IpUse {
    pub fn total(&self) -> u32 {
        self.vless + self.hy2 + self.clients
    }
}

pub struct UserMeter {
    pub name: String,
    up: AtomicU64,
    down: AtomicU64,
    vless: AtomicU32,
    /// VLESS sessions holding a per-user slot (`vless-sessions`), taken
    /// before the outbound connect so a burst cannot overshoot the cap.
    vless_slots: AtomicU32,
    hy2: AtomicU32,
    ips: Mutex<HashMap<IpAddr, IpUse>>,
    /// Hy2 QUIC client connections (devices) authenticated as this user.
    hy2_clients: AtomicU32,
    /// Monotonic payload totals (never rolled), for the real-time rate.
    total_up: AtomicU64,
    total_down: AtomicU64,
}

impl UserMeter {
    pub fn new(name: &str) -> Arc<Self> {
        Arc::new(UserMeter {
            name: name.to_string(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            vless: AtomicU32::new(0),
            vless_slots: AtomicU32::new(0),
            hy2: AtomicU32::new(0),
            ips: Mutex::new(HashMap::new()),
            hy2_clients: AtomicU32::new(0),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
        })
    }

    /// Count a proxied connection or stream and write the access log line.
    /// The returned guard keeps the counts until it is dropped.
    pub fn open(self: &Arc<Self>, proto: Proto, peer: SocketAddr, target: &str) -> Conn {
        self.open_kex(proto, peer, target, "", None)
    }

    /// [`UserMeter::open`] with the TLS key exchange group in the log line
    /// (VLESS: one TLS connection per proxied connection).
    pub fn open_kex(
        self: &Arc<Self>,
        proto: Proto,
        peer: SocketAddr,
        target: &str,
        kex: &str,
        remote: Option<IpAddr>,
    ) -> Conn {
        let counter = if proto == Proto::Vless {
            &self.vless
        } else {
            &self.hy2
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let ip = peer.ip().to_canonical();
        {
            let mut ips = self.ips.lock().unwrap_or_else(|p| p.into_inner());
            let e = ips.entry(ip).or_default();
            if proto == Proto::Vless {
                e.vless += 1;
            } else {
                e.hy2 += 1;
            }
        }
        let conn = Conn {
            meter: Arc::clone(self),
            proto,
            peer,
            target: clean(target),
            start: Instant::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            fam: fam_of(remote),
            end: AtomicU8::new(0),
        };
        if kex.is_empty() {
            ::log::info!(
                "conn open proto={} user={} src={} dst={}{}",
                proto.as_str(),
                self.name,
                peer,
                conn.target,
                conn.fam
            );
        } else {
            ::log::info!(
                "conn open proto={} user={} src={} dst={}{} kex={kex}",
                proto.as_str(),
                self.name,
                peer,
                conn.target,
                conn.fam
            );
        }
        conn
    }

    /// Reserve one of this user's `limit` VLESS sessions, or `None` when the
    /// user already holds that many. Released when the slot is dropped.
    pub fn try_vless_slot(self: &Arc<Self>, limit: u32) -> Option<VlessSlot> {
        self.vless_slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        Some(VlessSlot {
            meter: Arc::clone(self),
        })
    }

    /// Count one authenticated Hy2 client connection of this user. The
    /// returned guard lowers the count, and the IP count, when dropped.
    pub fn open_hy2_client(self: &Arc<Self>, peer: SocketAddr) -> Hy2ClientGuard {
        self.hy2_clients.fetch_add(1, Ordering::Relaxed);
        let ip = peer.ip().to_canonical();
        self.ips
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(ip)
            .or_default()
            .clients += 1;
        Hy2ClientGuard {
            meter: Arc::clone(self),
            ip,
        }
    }

    pub fn hy2_clients(&self) -> u32 {
        self.hy2_clients.load(Ordering::Relaxed)
    }

    /// An authenticated user's connection that could not be opened.
    pub fn failed(&self, proto: Proto, peer: SocketAddr, target: &str, why: &str) {
        self.failed_remote(proto, peer, target, why, None)
    }

    /// [`UserMeter::failed`] with the remote address the server tried to
    /// reach, so the line can say which address family it was.
    pub fn failed_remote(
        &self,
        proto: Proto,
        peer: SocketAddr,
        target: &str,
        why: &str,
        remote: Option<IpAddr>,
    ) {
        ::log::info!(
            "conn fail proto={} user={} src={} dst={}{} err={}",
            proto.as_str(),
            self.name,
            peer,
            clean(target),
            fam_of(remote),
            why.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        );
    }

    fn live(&self) -> (u32, u32, Vec<(IpAddr, IpUse)>) {
        let mut ips: Vec<(IpAddr, IpUse)> = self
            .ips
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(a, n)| (*a, *n))
            .collect();
        ips.sort_by_key(|(a, _)| *a);
        (
            self.vless.load(Ordering::Relaxed),
            self.hy2.load(Ordering::Relaxed),
            ips,
        )
    }
}

/// One reserved per-user VLESS session (see [`UserMeter::try_vless_slot`]).
pub struct VlessSlot {
    meter: Arc<UserMeter>,
}

impl Drop for VlessSlot {
    fn drop(&mut self) {
        self.meter.vless_slots.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Keeps one Hy2 client connection counted for a user (see
/// [`UserMeter::open_hy2_client`]).
pub struct Hy2ClientGuard {
    meter: Arc<UserMeter>,
    ip: IpAddr,
}

impl Drop for Hy2ClientGuard {
    fn drop(&mut self) {
        self.meter.hy2_clients.fetch_sub(1, Ordering::Relaxed);
        let mut ips = self.meter.ips.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = ips.get_mut(&self.ip) {
            n.clients = n.clients.saturating_sub(1);
            if n.total() == 0 {
                ips.remove(&self.ip);
            }
        }
    }
}

/// One proxied TCP connection, Hy2 stream, or Hy2 UDP session.
pub struct Conn {
    meter: Arc<UserMeter>,
    proto: Proto,
    peer: SocketAddr,
    target: String,
    start: Instant,
    up: AtomicU64,
    down: AtomicU64,
    /// ` fam=4` / ` fam=6`: the address family of the remote the server
    /// connected to (empty when unknown).
    fam: &'static str,
    /// Who ended the connection first ([`EndBy`] as u8). Written once, when
    /// the relay ends; read when the guard drops.
    end: AtomicU8,
}

/// What ended a proxied connection, for the `by=` field of `conn close`.
/// The value names the side that finished first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndBy {
    /// Nothing recorded (should not happen).
    Unknown = 0,
    /// The origin closed its side (EOF / FIN).
    Origin,
    /// The client finished sending (FIN, or TCP EOF for VLESS).
    Client,
    /// The client abandoned the stream: STOP_SENDING / RESET_STREAM, or a
    /// TCP RST from a VLESS client.
    ClientReset,
    /// The QUIC connection ended.
    QuicGone,
    /// Idle timeout.
    Idle,
    /// Reading from or writing to the origin failed.
    OriginErr,
    /// Reading from or writing to the client failed.
    ClientErr,
    /// Some other error.
    Err,
}

impl EndBy {
    fn from_u8(v: u8) -> EndBy {
        match v {
            1 => EndBy::Origin,
            2 => EndBy::Client,
            3 => EndBy::ClientReset,
            4 => EndBy::QuicGone,
            5 => EndBy::Idle,
            6 => EndBy::OriginErr,
            7 => EndBy::ClientErr,
            8 => EndBy::Err,
            _ => EndBy::Unknown,
        }
    }

    fn name(self) -> &'static str {
        match self {
            EndBy::Unknown => "unknown",
            EndBy::Origin => "origin",
            EndBy::Client => "client",
            EndBy::ClientReset => "client-reset",
            EndBy::QuicGone => "quic-gone",
            EndBy::Idle => "idle",
            EndBy::OriginErr => "origin-err",
            EndBy::ClientErr => "client-err",
            EndBy::Err => "err",
        }
    }

    /// An I/O error from the origin or the client: a reset is reported as
    /// `client-reset`, anything else as `origin-err:<kind>` / `client-err:<kind>`.
    pub fn from_io(side: EndBy, e: &std::io::Error) -> (EndBy, &'static str) {
        use std::io::ErrorKind as K;
        if side == EndBy::ClientErr && e.kind() == K::ConnectionReset {
            return (EndBy::ClientReset, "");
        }
        let kind = match e.kind() {
            K::ConnectionReset => "reset",
            K::ConnectionAborted => "aborted",
            K::BrokenPipe => "broken-pipe",
            K::TimedOut => "timeout",
            K::UnexpectedEof => "eof",
            K::ConnectionRefused => "refused",
            K::NotConnected => "not-connected",
            _ => "io",
        };
        (side, kind)
    }

    /// Like [`EndBy::from_io`] for the crate error type.
    pub fn from_error(side: EndBy, e: &crate::error::Error) -> (EndBy, &'static str) {
        // The crate error keeps only the message of the I/O error, so the
        // kind is recognised from its text (std renders the same text).
        let m = e.0.as_str();
        let has = |k: std::io::ErrorKind| {
            let t = std::io::Error::from(k).to_string();
            let t = t.split(" (os error").next().unwrap_or("");
            !t.is_empty() && m.contains(t)
        };
        use std::io::ErrorKind as K;
        if side == EndBy::ClientErr && has(K::ConnectionReset) {
            return (EndBy::ClientReset, "");
        }
        for (k, name) in [
            (K::ConnectionReset, "reset"),
            (K::ConnectionAborted, "aborted"),
            (K::BrokenPipe, "broken-pipe"),
            (K::TimedOut, "timeout"),
            (K::UnexpectedEof, "eof"),
            (K::ConnectionRefused, "refused"),
            (K::NotConnected, "not-connected"),
        ] {
            if has(k) {
                return (side, name);
            }
        }
        (side, "")
    }
}

fn kind_id(k: &str) -> u8 {
    match k {
        "reset" => 1,
        "aborted" => 2,
        "broken-pipe" => 3,
        "timeout" => 4,
        "eof" => 5,
        "refused" => 6,
        "not-connected" => 7,
        "io" => 8,
        _ => 0,
    }
}

fn kind_name(id: u8) -> &'static str {
    match id {
        1 => ":reset",
        2 => ":aborted",
        3 => ":broken-pipe",
        4 => ":timeout",
        5 => ":eof",
        6 => ":refused",
        7 => ":not-connected",
        8 => ":io",
        _ => "",
    }
}

impl Conn {
    /// Client → server payload bytes.
    pub fn add_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.up.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.total_up.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Record what ended the connection. Only the first call counts, so the
    /// log names the side that finished first. One compare-and-swap, called
    /// once per relay, never per byte.
    pub fn end(&self, by: impl Into<(EndBy, &'static str)>) {
        let (by, kind) = by.into();
        let v = by as u8 | (kind_id(kind) << 4);
        let _ = self
            .end
            .compare_exchange(0, v, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// What was recorded so far.
    pub fn end_by(&self) -> EndBy {
        EndBy::from_u8(self.end.load(Ordering::Relaxed) & 0x0f)
    }

    /// Server → client payload bytes.
    pub fn add_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.down.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.total_down.fetch_add(n as u64, Ordering::Relaxed);
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let counter = if self.proto == Proto::Vless {
            &self.meter.vless
        } else {
            &self.meter.hy2
        };
        counter.fetch_sub(1, Ordering::Relaxed);
        let ip = self.peer.ip().to_canonical();
        let mut ips = self.meter.ips.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = ips.get_mut(&ip) {
            let c = if self.proto == Proto::Vless {
                &mut n.vless
            } else {
                &mut n.hy2
            };
            *c = c.saturating_sub(1);
            if n.total() == 0 {
                ips.remove(&ip);
            }
        }
        drop(ips);
        ::log::info!(
            "conn close proto={} user={} src={} dst={}{} dur={:.1}s up={} down={} by={}{}",
            self.proto.as_str(),
            self.meter.name,
            self.peer,
            self.target,
            self.fam,
            self.start.elapsed().as_secs_f64(),
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
            EndBy::from_u8(self.end.load(Ordering::Relaxed) & 0x0f).name(),
            kind_name(self.end.load(Ordering::Relaxed) >> 4)
        );
    }
}

impl From<EndBy> for (EndBy, &'static str) {
    fn from(b: EndBy) -> Self {
        (b, "")
    }
}

/// ` fam=4` or ` fam=6` for a log line; empty when there is no address.
/// IPv4-mapped IPv6 counts as IPv4. A static string, so nothing is allocated.
pub fn fam_of(ip: Option<IpAddr>) -> &'static str {
    match ip.map(|i| i.to_canonical()) {
        Some(IpAddr::V4(_)) => " fam=4",
        Some(IpAddr::V6(_)) => " fam=6",
        None => "",
    }
}

/// `host:port` for the log. A domain stays a domain; an IPv6 literal gets
/// brackets.
pub fn target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Client-supplied text goes into one log line: no spaces, no control
/// characters, bounded length.
fn clean(s: &str) -> String {
    s.chars()
        .take(255)
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Stats: meters plus history plus the file.

/// One user as `nexus stat` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRow {
    pub name: String,
    pub vless: u32,
    pub hy2: u32,
    /// Source IPs with their own VLESS 代理, Hy2 代理 and Hy2 客户端 counts,
    /// sorted by address. An all-zero entry is an IP a daemon older than
    /// 0.6.0 reported without the split.
    pub ips: Vec<(IpAddr, IpUse)>,
    /// Hy2 client connections (QUIC connections) of this user.
    pub hy2_clients: u32,
    pub h24: Pair,
    pub d30: Pair,
    /// Still in the database. False for a deleted user with history.
    pub current: bool,
}

impl UserRow {
    pub fn online(&self) -> bool {
        self.vless + self.hy2 > 0
    }
}

pub struct Stats {
    meters: Vec<Arc<UserMeter>>,
    hist: Mutex<History>,
    path: PathBuf,
    dirty: AtomicBool,
    /// Monotonic payload totals over all users, for the real-time rate.
    rate: Mutex<RateWindow>,
    sources: Mutex<Option<ResourceSources>>,
    /// Decoy-page exchanges (`伪装 VLESS` over TCP 443, `伪装 Hy2` over
    /// UDP 443) not yet rolled into the history. Kept apart from every user.
    pub decoy_vless: DecoyMeter,
    pub decoy_hy2: DecoyMeter,
}

/// Exchanges that were answered with the decoy page instead of proxied:
/// a count and the bytes each way. Three relaxed atomic adds per exchange,
/// none on a proxy path.
#[derive(Default)]
pub struct DecoyMeter {
    n: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

/// One decoy page's count and bytes: a snapshot of a [`DecoyMeter`], an
/// hourly bucket, or a window sum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecoyUse {
    pub count: u64,
    pub up: u64,
    pub down: u64,
}

impl DecoyUse {
    fn is_zero(&self) -> bool {
        self.count | self.up | self.down == 0
    }
}

/// A decoy page over the two windows `nexus stat` shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecoyWin {
    pub h24: DecoyUse,
    pub d30: DecoyUse,
}

impl DecoyMeter {
    /// One finished exchange.
    pub fn add(&self, up: u64, down: u64) {
        self.n.fetch_add(1, Ordering::Relaxed);
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
    }

    /// Count the exchange now and its bytes when the guard drops, so an
    /// exchange cut short by a deadline or an error still shows up.
    pub fn begin(&self) -> DecoyGuard<'_> {
        self.n.fetch_add(1, Ordering::Relaxed);
        DecoyGuard {
            meter: self,
            up: 0,
            down: 0,
        }
    }

    /// What has been counted and not yet rolled into the history.
    pub fn load(&self) -> DecoyUse {
        DecoyUse {
            count: self.n.load(Ordering::Relaxed),
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
        }
    }

    /// Hand over the counts and start again from zero (the roll-up).
    fn take(&self) -> DecoyUse {
        DecoyUse {
            count: self.n.swap(0, Ordering::Relaxed),
            up: self.up.swap(0, Ordering::Relaxed),
            down: self.down.swap(0, Ordering::Relaxed),
        }
    }
}

pub struct DecoyGuard<'a> {
    meter: &'a DecoyMeter,
    pub up: u64,
    pub down: u64,
}

impl Drop for DecoyGuard<'_> {
    fn drop(&mut self) {
        self.meter.up.fetch_add(self.up, Ordering::Relaxed);
        self.meter.down.fetch_add(self.down, Ordering::Relaxed);
    }
}

/// Where the daemon's resource summary comes from.
#[derive(Clone)]
pub struct ResourceSources {
    pub pool: Arc<crate::pool::Pool>,
    pub ceiling: u64,
    /// Configured bandwidth, bytes per second.
    pub bw_up: u64,
    pub bw_down: u64,
    /// Certificate expiry (unix seconds), shared with the ACME loop.
    pub cert_not_after: Arc<Mutex<Option<u64>>>,
    /// Global session caps: VLESS TCP sessions, authenticated Hy2 QUIC
    /// connections.
    pub vless: Arc<SessionCap>,
    pub hy2: Arc<SessionCap>,
    /// The memory plan's VLESS session cap, before the per-user bound.
    pub vless_mem_cap: u32,
}

/// A global session cap (a semaphore) that also remembers the highest number
/// of permits held at once since the daemon started.
pub struct SessionCap {
    sem: Arc<tokio::sync::Semaphore>,
    max: u32,
    peak: AtomicU32,
}

impl SessionCap {
    pub fn new(max: u32) -> Self {
        SessionCap {
            sem: Arc::new(tokio::sync::Semaphore::new(max as usize)),
            max,
            peak: AtomicU32::new(0),
        }
    }

    /// One session slot, or `None` when the cap is reached.
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let p = Arc::clone(&self.sem).try_acquire_owned().ok()?;
        self.peak.fetch_max(self.in_use(), Ordering::Relaxed);
        Some(p)
    }

    pub fn in_use(&self) -> u32 {
        self.max
            .saturating_sub(self.sem.available_permits().min(u32::MAX as usize) as u32)
    }

    pub fn max(&self) -> u32 {
        self.max
    }

    pub fn peak(&self) -> u32 {
        self.peak.load(Ordering::Relaxed)
    }
}

/// Current, cap and peak of one session cap, as sent over the socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapUse {
    pub now: u64,
    pub max: u64,
    pub peak: u64,
}

impl CapUse {
    fn of(c: &SessionCap) -> Self {
        CapUse {
            now: c.in_use() as u64,
            max: c.max() as u64,
            peak: c.peak() as u64,
        }
    }
}

/// Samples of the monotonic totals, one every [`RATE_STEP`], covering
/// [`RATE_WINDOW`].
#[derive(Default)]
struct RateWindow {
    samples: std::collections::VecDeque<(Instant, u64, u64)>,
}

/// Hy2 UDP sessions one client connection may hold (server.rs HY2_UDP_MAX).
pub const HY2_UDP_PER_CLIENT: usize = 256;

pub const RATE_STEP: Duration = Duration::from_secs(1);
pub const RATE_WINDOW: Duration = Duration::from_secs(10);

impl RateWindow {
    fn push(&mut self, now: Instant, up: u64, down: u64) {
        self.samples.push_back((now, up, down));
        // Keep one sample at or before now - RATE_WINDOW.
        while self.samples.len() > 2 && now.duration_since(self.samples[1].0) >= RATE_WINDOW {
            self.samples.pop_front();
        }
    }

    fn rate(&self) -> (u64, u64) {
        let (Some(first), Some(last)) = (self.samples.front(), self.samples.back()) else {
            return (0, 0);
        };
        let dt = last.0.duration_since(first.0).as_secs_f64();
        if dt < 0.5 {
            return (0, 0);
        }
        (
            (last.1.saturating_sub(first.1) as f64 / dt).round() as u64,
            (last.2.saturating_sub(first.2) as f64 / dt).round() as u64,
        )
    }
}

impl Stats {
    pub fn new(path: PathBuf, users: &[String], hist: History) -> Self {
        Stats {
            meters: users.iter().map(|n| UserMeter::new(n)).collect(),
            hist: Mutex::new(hist),
            path,
            dirty: AtomicBool::new(false),
            rate: Mutex::new(RateWindow::default()),
            sources: Mutex::new(None),
            decoy_vless: DecoyMeter::default(),
            decoy_hy2: DecoyMeter::default(),
        }
    }

    pub fn set_sources(&self, src: ResourceSources) {
        *self.sources.lock().unwrap_or_else(|p| p.into_inner()) = Some(src);
    }

    /// The resource summary for the control socket reply.
    pub fn resources(&self) -> Resources {
        let src = self
            .sources
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let (rate_up, rate_down) = self.rate();
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|t| crate::limit::parse_vmrss(&t));
        let mut r = Resources {
            version: env!("CARGO_PKG_VERSION").to_string(),
            rss,
            heap: Some(heapcount::live_bytes() as u64),
            decoy: Some(self.decoy_windows(crate::util::now_unix())),
            rate_up,
            rate_down,
            ..Resources::default()
        };
        if let Some(src) = src {
            r.ceiling = src.ceiling;
            r.pool_used = src.pool.total_used() as u64;
            r.pool_budget = src.pool.total_limit() as u64;
            r.bw_up = src.bw_up;
            r.bw_down = src.bw_down;
            r.cert_not_after = *src.cert_not_after.lock().unwrap_or_else(|p| p.into_inner());
            r.caps = Some((CapUse::of(&src.vless), CapUse::of(&src.hy2)));
            r.vless_mem_cap = Some(src.vless_mem_cap);
        }
        r
    }

    /// Record a rate sample (called every [`RATE_STEP`]).
    pub fn sample_rate(&self, now: Instant) {
        let (mut up, mut down) = (0u64, 0u64);
        for m in &self.meters {
            up += m.total_up.load(Ordering::Relaxed);
            down += m.total_down.load(Ordering::Relaxed);
        }
        self.rate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(now, up, down);
    }

    /// Payload bytes per second (up, down) averaged over up to
    /// [`RATE_WINDOW`] before the latest sample.
    pub fn rate(&self) -> (u64, u64) {
        self.rate.lock().unwrap_or_else(|p| p.into_inner()).rate()
    }

    /// Load `path`. A missing file is an empty history; a damaged one is set
    /// aside as `<path>.bad` and the history starts empty.
    pub fn load(path: PathBuf, users: &[String]) -> Self {
        let hist = match load_history(&path) {
            Ok(h) => h,
            Err(e) => {
                ::log::warn!("{e}; starting traffic history empty");
                let mut bad = path.clone().into_os_string();
                bad.push(".bad");
                let _ = std::fs::rename(&path, bad);
                History::default()
            }
        };
        Stats::new(path, users, hist)
    }

    pub fn meter(&self, name: &str) -> Option<Arc<UserMeter>> {
        self.meters.iter().find(|m| m.name == name).cloned()
    }

    /// Move the counters into the current hour's bucket and prune. True if
    /// the history now differs from the file.
    fn roll(&self, now: u64) -> bool {
        let hour = (now / 3600) as u32;
        let mut h = self.hist.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed = false;
        for m in &self.meters {
            let up = m.up.swap(0, Ordering::Relaxed);
            let down = m.down.swap(0, Ordering::Relaxed);
            if up | down != 0 {
                h.add(&m.name, hour, up, down);
                changed = true;
            }
        }
        for (kind, meter) in [&self.decoy_vless, &self.decoy_hy2].into_iter().enumerate() {
            let d = meter.take();
            if !d.is_zero() {
                h.add_decoy(kind, hour, d);
                changed = true;
            }
        }
        changed |= h.prune(hour);
        if changed {
            self.dirty.store(true, Ordering::Release);
        }
        self.dirty.load(Ordering::Acquire)
    }

    /// The file contents to write now, or None if nothing changed since the
    /// last write. Call [`Stats::write`] with the result.
    pub fn pending(&self, now: u64) -> Option<Vec<u8>> {
        if !self.roll(now) {
            return None;
        }
        self.dirty.store(false, Ordering::Release);
        Some(self.hist.lock().unwrap_or_else(|p| p.into_inner()).encode())
    }

    pub fn write(&self, bytes: &[u8]) {
        if let Err(e) = crate::config::atomic_write(&self.path, bytes) {
            self.dirty.store(true, Ordering::Release);
            ::log::warn!("traffic file {}: {e}", self.path.display());
        }
    }

    /// A copy of the hourly history, rolled up to `now` (includes counters
    /// not yet written to the traffic file).
    pub fn history(&self, now: u64) -> History {
        self.roll(now);
        self.hist.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Roll and write synchronously (shutdown).
    pub fn flush_now(&self, now: u64) {
        if let Some(b) = self.pending(now) {
            self.write(&b);
        }
    }

    /// Decoy counts over the last 24 hours and 30 days (VLESS, Hy2), the
    /// live counters not yet flushed included.
    pub fn decoy_windows(&self, now: u64) -> (DecoyWin, DecoyWin) {
        self.roll(now);
        self.hist
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .decoy_windows((now / 3600) as u32)
    }

    pub fn snapshot(&self, now: u64) -> Vec<UserRow> {
        self.roll(now);
        let hour = (now / 3600) as u32;
        let h = self.hist.lock().unwrap_or_else(|p| p.into_inner());
        let mut rows: Vec<UserRow> = self
            .meters
            .iter()
            .map(|m| {
                let (vless, hy2, ips) = m.live();
                UserRow {
                    name: m.name.clone(),
                    vless,
                    hy2,
                    ips,
                    hy2_clients: m.hy2_clients(),
                    h24: h.sum(&m.name, hour, DAY_HOURS),
                    d30: h.sum(&m.name, hour, KEEP_HOURS),
                    current: true,
                }
            })
            .collect();
        for name in h.names() {
            if !rows.iter().any(|r| &r.name == name) {
                rows.push(UserRow {
                    name: name.clone(),
                    vless: 0,
                    hy2: 0,
                    ips: Vec::new(),
                    hy2_clients: 0,
                    h24: h.sum(name, hour, DAY_HOURS),
                    d30: h.sum(name, hour, KEEP_HOURS),
                    current: false,
                });
            }
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        rows
    }
}

pub fn load_history(path: &Path) -> Result<History> {
    match std::fs::read(path) {
        Ok(b) => History::decode(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(History::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn traffic_path(db: &Path) -> PathBuf {
    sidecar(db, ".traffic")
}

pub fn socket_path(db: &Path) -> PathBuf {
    sidecar(db, ".sock")
}

fn sidecar(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

// ---------------------------------------------------------------------------
// `nexus stat <user>` over the control socket. Request: `history\n`. Reply:
// a header, then `D\t<user>` and `B\t<hour>\t<up>\t<down>` lines. A daemon
// older than 0.4.0 answers `ERR unknown command`; the CLI then uses the file.

pub fn encode_history(h: &History) -> String {
    let mut s = String::from("NEXUS-HISTORY 1\n");
    for name in h.names() {
        s.push_str(&format!("D\t{name}\n"));
        for (hour, (up, down)) in h.buckets(name) {
            s.push_str(&format!("B\t{hour}\t{up}\t{down}\n"));
        }
    }
    s
}

pub fn parse_history(text: &str) -> Result<History> {
    let mut lines = text.lines();
    if lines.next() != Some("NEXUS-HISTORY 1") {
        return Err(err!("daemon does not support per-user history"));
    }
    let mut h = History::default();
    let mut cur: Option<String> = None;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        match (f[0], f.len()) {
            ("D", 2) => cur = Some(f[1].to_string()),
            ("B", 4) => {
                let name = cur
                    .as_deref()
                    .ok_or_else(|| err!("bucket before user in history reply"))?;
                let hour: u32 = f[1].parse().map_err(|_| err!("bad hour in history"))?;
                let num = |s: &str| s.parse::<u64>().map_err(|_| err!("bad number in history"));
                h.add(name, hour, num(f[2])?, num(f[3])?);
            }
            _ => return Err(err!("bad history line")),
        }
    }
    Ok(h)
}

/// The decoy-page buckets, a request of their own so the `history` reply an
/// older CLI parses is unchanged. An older daemon answers `ERR`.
pub fn encode_decoy_history(h: &History) -> String {
    let mut s = String::from("NEXUS-DECOY 1\n");
    for kind in [DECOY_VLESS, DECOY_HY2] {
        for (hour, d) in h.decoy_buckets(kind) {
            s.push_str(&format!(
                "B\t{kind}\t{hour}\t{}\t{}\t{}\n",
                d.count, d.up, d.down
            ));
        }
    }
    s
}

pub fn parse_decoy_history(text: &str) -> Result<History> {
    let mut lines = text.lines();
    if lines.next() != Some("NEXUS-DECOY 1") {
        return Err(err!("daemon does not support decoy history"));
    }
    let mut h = History::default();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 6 || f[0] != "B" {
            return Err(err!("bad decoy history line"));
        }
        let kind: usize = match f[1] {
            "0" => DECOY_VLESS,
            "1" => DECOY_HY2,
            _ => return Err(err!("bad decoy kind in history")),
        };
        let hour: u32 = f[2].parse().map_err(|_| err!("bad hour in history"))?;
        let num = |s: &str| s.parse::<u64>().map_err(|_| err!("bad number in history"));
        h.add_decoy(
            kind,
            hour,
            DecoyUse {
                count: num(f[3])?,
                up: num(f[4])?,
                down: num(f[5])?,
            },
        );
    }
    Ok(h)
}

/// Ask the daemon for its decoy history. `Ok(None)` when no daemon listens
/// or it predates the request.
pub fn query_decoy_history(db: &Path) -> Result<Option<History>> {
    match control_request(db, b"decoy\n")? {
        Some(text) if text.starts_with("ERR ") => Ok(None),
        Some(text) => parse_decoy_history(&text).map(Some),
        None => Ok(None),
    }
}

/// Ask the daemon for its hourly history. `Ok(None)` when no daemon is
/// listening or it predates the request.
pub fn query_history(db: &Path) -> Result<Option<History>> {
    match control_request(db, b"history\n")? {
        Some(text) if text.starts_with("ERR ") => Ok(None),
        Some(text) => parse_history(&text).map(Some),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Control socket protocol. Request: `stats\n`. Reply: a header line, then
// one tab-separated line per user. Nothing secret crosses it.

pub fn encode_reply(rows: &[UserRow], res: &Resources) -> String {
    let mut s = String::from("NEXUS-STATS 1\n");
    let opt = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
    s.push_str(&format!(
        "R\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        opt(res.rss),
        res.ceiling,
        res.pool_used,
        res.pool_budget,
        res.rate_up,
        res.rate_down,
        res.bw_up,
        res.bw_down,
        opt(res.cert_not_after),
    ));
    if let Some((v, h)) = res.caps {
        // Appended fields: older parsers read the first nine and ignore these.
        s.pop();
        s.push_str(&format!(
            "\t{}\t{}\t{}\t{}\t{}\t{}\n",
            v.now, v.max, v.peak, h.now, h.max, h.peak
        ));
        if let Some(m) = res.vless_mem_cap {
            s.pop();
            s.push_str(&format!("\t{m}\n"));
            // v0.6.0: from the 18th field on, one field per online user,
            // `name|ip=vless/hy2/clients,ip=...`. Every older reader takes
            // the first nine to seventeen fields and ignores the rest, so no
            // new line type is needed (v0.5.0 and older reject those).
            for r in rows.iter().filter(|r| !r.ips.is_empty()) {
                let list = r
                    .ips
                    .iter()
                    .map(|(a, u)| format!("{a}={}/{}/{}", u.vless, u.hy2, u.clients))
                    .collect::<Vec<_>>()
                    .join(",");
                s.pop();
                s.push_str(&format!("\t{}|{list}\n", r.name));
            }
        }
    }
    if !res.version.is_empty() {
        s.push_str(&format!("V\t{}\n", res.version));
    }
    for r in rows {
        let ips = if r.ips.is_empty() {
            "-".to_string()
        } else {
            r.ips
                .iter()
                .map(|(a, n)| format!("{a}={}", n.total()))
                .collect::<Vec<_>>()
                .join(",")
        };
        s.push_str(&format!(
            "U\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.name, r.current as u8, r.vless, r.hy2, ips, r.h24.0, r.h24.1, r.d30.0, r.d30.1
        ));
    }
    // Hy2 client connections per user, on their own lines so that a CLI
    // older than 0.4.1 (which rejects a `U` line that is not ten fields)
    // still reads the reply.
    for r in rows {
        if r.hy2_clients > 0 {
            s.push_str(&format!("C\t{}\t{}\n", r.name, r.hy2_clients));
        }
    }
    // v0.8.0: heap in use. The `R` line's trailing fields already carry the
    // per-IP detail, so this is its own line; a reader skips line types it
    // does not know, so older CLIs are unaffected.
    if let Some(h) = res.heap {
        s.push_str(&format!("M\t{h}\n"));
    }
    // v0.10.0: decoy-page windows, one `E` line per page (0 = VLESS, 1 = Hy2),
    // again lines of their own that older readers skip.
    if let Some((v, h)) = res.decoy {
        for (kind, w) in [(DECOY_VLESS, v), (DECOY_HY2, h)] {
            s.push_str(&format!(
                "E\t{kind}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                w.h24.count, w.h24.up, w.h24.down, w.d30.count, w.d30.up, w.d30.down
            ));
        }
    }
    s
}

pub fn parse_reply(text: &str) -> Result<(Vec<UserRow>, Option<Resources>)> {
    let mut lines = text.lines();
    if lines.next() != Some("NEXUS-STATS 1") {
        return Err(err!("unexpected reply from the control socket"));
    }
    let mut rows: Vec<UserRow> = Vec::new();
    let mut res = None;
    // Per-IP detail from the trailing fields of the `R` line.
    let mut detail: Vec<(String, Vec<(IpAddr, IpUse)>)> = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let num = |s: &str| s.parse::<u64>().map_err(|_| err!("bad number in stats"));
        let opt = |s: &str| -> Result<Option<u64>> {
            if s == "-" {
                Ok(None)
            } else {
                num(s).map(Some)
            }
        };
        // Extra trailing fields (a v0.2.x daemon sent two more) are ignored.
        if f.len() >= 10 && f[0] == "R" {
            res = Some(Resources {
                version: res.map(|r: Resources| r.version).unwrap_or_default(),
                rss: opt(f[1])?,
                ceiling: num(f[2])?,
                pool_used: num(f[3])?,
                pool_budget: num(f[4])?,
                rate_up: num(f[5])?,
                rate_down: num(f[6])?,
                bw_up: num(f[7])?,
                bw_down: num(f[8])?,
                cert_not_after: opt(f[9])?,
                heap: None,
                decoy: None,
                caps: if f.len() >= 16 {
                    let n = |i: usize| num(f[i]);
                    Some((
                        CapUse {
                            now: n(10)?,
                            max: n(11)?,
                            peak: n(12)?,
                        },
                        CapUse {
                            now: n(13)?,
                            max: n(14)?,
                            peak: n(15)?,
                        },
                    ))
                } else {
                    None
                },
                vless_mem_cap: if f.len() >= 17 {
                    Some(num(f[16])?.min(u32::MAX as u64) as u32)
                } else {
                    None
                },
            });
            for part in f.iter().skip(17) {
                // A malformed detail field only costs the split; the rest of
                // the reply is still good.
                if let Some(d) = parse_ip_detail(part) {
                    detail.push(d);
                }
            }
            continue;
        }
        if f.len() == 2 && f[0] == "M" {
            if let (Ok(h), Some(r)) = (num(f[1]), res.as_mut()) {
                r.heap = Some(h);
            }
            continue;
        }
        if f.len() == 8 && f[0] == "E" {
            if let Some(r) = res.as_mut() {
                let d = |i: usize| -> Result<DecoyUse> {
                    Ok(DecoyUse {
                        count: num(f[i])?,
                        up: num(f[i + 1])?,
                        down: num(f[i + 2])?,
                    })
                };
                let w = DecoyWin {
                    h24: d(2)?,
                    d30: d(5)?,
                };
                let (v, h) = r.decoy.get_or_insert_with(Default::default);
                match f[1] {
                    "0" => *v = w,
                    "1" => *h = w,
                    _ => {}
                }
            }
            continue;
        }
        if f.len() == 2 && f[0] == "V" {
            let version = f[1].to_string();
            match &mut res {
                Some(r) => r.version = version,
                None => {
                    res = Some(Resources {
                        version,
                        ..Resources::default()
                    })
                }
            }
            continue;
        }
        if f[0] == "C" && f.len() == 3 {
            let n: u32 = f[2]
                .parse()
                .map_err(|_| err!("bad client count in stats"))?;
            if let Some(r) = rows.iter_mut().find(|r| r.name == f[1]) {
                r.hy2_clients = n;
            }
            continue;
        }
        // A line type this reader does not know comes from a newer daemon and
        // is skipped, so a later release can add lines without breaking the
        // `nexus upgrade` readiness check of the version already installed.
        if !matches!(f[0], "R" | "V" | "C" | "U") {
            continue;
        }
        if f.len() != 10 || f[0] != "U" {
            return Err(err!("bad stats line"));
        }
        let num = |s: &str| s.parse::<u64>().map_err(|_| err!("bad number in stats"));
        let mut ips = Vec::new();
        if f[5] != "-" {
            for part in f[5].split(',') {
                let (a, n) = part.split_once('=').ok_or_else(|| err!("bad ip entry"))?;
                // The total only; the split comes from the `R` line below.
                n.parse::<u32>().map_err(|_| err!("bad count in stats"))?;
                let ip = a.parse::<IpAddr>().map_err(|_| err!("bad ip in stats"))?;
                ips.push((ip, IpUse::default()));
            }
        }
        rows.push(UserRow {
            name: f[1].to_string(),
            current: f[2] == "1",
            vless: num(f[3])? as u32,
            hy2: num(f[4])? as u32,
            ips,
            hy2_clients: 0,
            h24: (num(f[6])?, num(f[7])?),
            d30: (num(f[8])?, num(f[9])?),
        });
    }
    for (name, list) in detail {
        if let Some(r) = rows.iter_mut().find(|r| r.name == name) {
            r.ips = list;
        }
    }
    Ok((rows, res))
}

/// One `name|ip=vless/hy2/clients,...` field of the `R` line.
fn parse_ip_detail(part: &str) -> Option<(String, Vec<(IpAddr, IpUse)>)> {
    let (name, list) = part.rsplit_once('|')?;
    let mut ips = Vec::new();
    for item in list.split(',') {
        let (a, n) = item.split_once('=')?;
        let mut it = n.split('/');
        let mut next = || it.next()?.parse::<u32>().ok();
        let u = IpUse {
            vless: next()?,
            hy2: next()?,
            clients: next()?,
        };
        ips.push((a.parse::<IpAddr>().ok()?, u));
    }
    Some((name.to_string(), ips))
}

/// Daemon side. Binds `path` (replacing a stale socket), mode 0600, and
/// answers `stats` until the process ends.
pub async fn serve_control(stats: Arc<Stats>, path: PathBuf) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let _ = std::fs::remove_file(&path);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            ::log::warn!(
                "control socket {}: {e}; `nexus stat` cannot see live state",
                path.display()
            );
            return;
        }
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    ::log::info!("control socket {}", path.display());
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let stats = Arc::clone(&stats);
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut line = String::new();
            let mut r = BufReader::new(tokio::io::AsyncReadExt::take(r, 64));
            let got = tokio::time::timeout(Duration::from_secs(2), r.read_line(&mut line)).await;
            if !matches!(got, Ok(Ok(n)) if n > 0) {
                return;
            }
            let reply = if line.trim() == "stats" {
                encode_reply(&stats.snapshot(crate::util::now_unix()), &stats.resources())
            } else if line.trim() == "history" {
                encode_history(&stats.history(crate::util::now_unix()))
            } else if line.trim() == "decoy" {
                encode_decoy_history(&stats.history(crate::util::now_unix()))
            } else {
                "ERR unknown command\n".to_string()
            };
            let _ =
                tokio::time::timeout(Duration::from_secs(2), w.write_all(reply.as_bytes())).await;
        });
    }
}

/// CLI side. `Ok(None)` when no daemon is listening.
/// Send one request line to the control socket. `Ok(None)` when no daemon
/// is listening.
fn control_request(db: &Path, request: &[u8]) -> Result<Option<String>> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let path = socket_path(db);
    let mut s = match UnixStream::connect(&path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None)
        }
        Err(e) => {
            return Err(err!(
                "control socket {}: {e} (run as root or as the daemon's user)",
                path.display()
            ))
        }
    };
    let t = Some(Duration::from_secs(3));
    let _ = s.set_read_timeout(t);
    let _ = s.set_write_timeout(t);
    s.write_all(request)?;
    let mut text = String::new();
    s.take(MAX_REPLY).read_to_string(&mut text)?;
    Ok(Some(text))
}

/// CLI side. `Ok(None)` when no daemon is listening.
pub fn query_daemon(db: &Path) -> Result<Option<(Vec<UserRow>, Option<Resources>)>> {
    match control_request(db, b"stats\n")? {
        Some(text) => parse_reply(&text).map(Some),
        None => Ok(None),
    }
}

/// Liveness probe for `nexus upgrade`: `None` when no daemon answers,
/// otherwise the version it reports (empty from a daemon older than 0.3.0).
/// It reads only the header and the `V` line and ignores everything else, so
/// a reply format that grows later cannot make a healthy daemon look dead.
pub fn daemon_version(db: &Path) -> Result<Option<String>> {
    match control_request(db, b"stats\n")? {
        Some(text) => Ok(reply_version(&text)),
        None => Ok(None),
    }
}

fn reply_version(text: &str) -> Option<String> {
    let mut lines = text.lines();
    if lines.next() != Some("NEXUS-STATS 1") {
        return None;
    }
    Some(
        lines
            .filter_map(|l| l.strip_prefix("V\t"))
            .next()
            .unwrap_or_default()
            .to_string(),
    )
}

// ---------------------------------------------------------------------------
// `nexus stat`.

pub fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

fn total(p: Pair) -> u64 {
    p.0.saturating_add(p.1)
}

pub fn cmd_stats(db: &Path) -> Result<()> {
    let live = query_daemon(db)?;
    let cert = CertView::load(db);
    match live {
        Some((rows, res)) => print!("{}", render(&rows, true, res.as_ref(), &cert)),
        None => {
            // Without the daemon the traffic file has the decoy history too
            // (a version 1 file simply has none: zeros).
            let hist = load_history(&traffic_path(db))?;
            let decoy = hist.decoy_windows((crate::util::now_unix() / 3600) as u32);
            let rows = offline_rows(db)?;
            print!("{}", render_with(&rows, false, None, &cert, Some(&decoy)));
        }
    }
    Ok(())
}

/// Without the daemon: history from the file, users from the database.
fn offline_rows(db: &Path) -> Result<Vec<UserRow>> {
    let hist = load_history(&traffic_path(db))?;
    let hour = (crate::util::now_unix() / 3600) as u32;
    let mut names: Vec<(String, bool)> = match crate::config::Config::load(db) {
        Ok(c) => c.users.iter().map(|u| (u.name.clone(), true)).collect(),
        Err(_) => Vec::new(),
    };
    let have_config = !names.is_empty();
    for n in hist.names() {
        if !names.iter().any(|(m, _)| m == n) {
            names.push((n.clone(), !have_config));
        }
    }
    names.sort();
    Ok(names
        .into_iter()
        .map(|(name, current)| UserRow {
            h24: hist.sum(&name, hour, DAY_HOURS),
            d30: hist.sum(&name, hour, KEEP_HOURS),
            name,
            vless: 0,
            hy2: 0,
            ips: Vec::new(),
            hy2_clients: 0,
            current,
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Box-drawing tables.

const TERM_COLS: usize = 80;

#[derive(Clone, Copy, PartialEq)]
enum Align {
    Left,
    Right,
    Center,
}

fn dw(s: &str) -> usize {
    crate::config::width(s)
}

fn align(s: &str, w: usize, a: Align) -> String {
    let p = w.saturating_sub(dw(s));
    match a {
        Align::Left => format!("{s}{}", " ".repeat(p)),
        Align::Right => format!("{}{s}", " ".repeat(p)),
        Align::Center => format!("{}{s}{}", " ".repeat(p / 2), " ".repeat(p - p / 2)),
    }
}

/// Junction of a horizontal border: which of the four directions have lines.
fn junction(left: bool, right: bool, up: bool, down: bool) -> char {
    match (left, right, up, down) {
        (false, true, false, true) => '┌',
        (true, false, false, true) => '┐',
        (false, true, true, false) => '└',
        (true, false, true, false) => '┘',
        (true, true, false, true) => '┬',
        (true, true, true, false) => '┴',
        (false, true, true, true) => '├',
        (true, false, true, true) => '┤',
        (true, true, true, true) => '┼',
        (false, false, true, true) => '│',
        _ => '─',
    }
}

/// A table of `n` leaf columns. Each cell holds one line of text per visual
/// line; a row with a wrapped cell spans several visual lines.
struct Table {
    /// Content width of each leaf column (without the padding space on each side).
    w: Vec<usize>,
    /// Horizontal borders: for each border, which junctions carry a vertical
    /// line above / below it. Length n + 1 each.
    /// (vertical above, vertical below, per-segment horizontal line).
    borders: Vec<(Vec<bool>, Vec<bool>, Vec<bool>)>,
    /// Rows between the borders (len = borders - 1). A row is a list of cells;
    /// each cell spans `span` leaf columns.
    rows: Vec<Vec<Vec<Cell>>>,
}

struct Cell {
    span: usize,
    lines: Vec<String>,
    align: Align,
}

impl Cell {
    fn new(text: &str, align: Align) -> Cell {
        Cell {
            span: 1,
            lines: vec![text.to_string()],
            align,
        }
    }
    fn span(mut self, n: usize) -> Cell {
        self.span = n;
        self
    }
}

impl Table {
    fn border(&self, b: usize) -> String {
        let (up, down, seg) = &self.borders[b];
        let n = self.w.len();
        // A junction exists where a vertical meets, or where the horizontal
        // line starts or ends.
        let h = |j: usize| -> (bool, bool) { (j > 0 && seg[j - 1], j < n && seg[j]) };
        let mut s = String::new();
        for j in 0..=n {
            let (left, right) = h(j);
            if left || right || up[j] || down[j] {
                s.push(junction(left, right, up[j], down[j]));
            } else {
                s.push(' ');
            }
            if j < n {
                let fill = if seg[j] { '─' } else { ' ' };
                s.push_str(&fill.to_string().repeat(self.w[j] + 2));
            }
        }
        s
    }

    fn row(&self, cells: &[Cell]) -> Vec<String> {
        let height = cells
            .iter()
            .map(|c| c.lines.len())
            .max()
            .unwrap_or(1)
            .max(1);
        let mut out = vec![String::new(); height];
        let mut leaf = 0;
        for c in cells {
            // Inner width between the cell's two vertical bars.
            let inner: usize =
                self.w[leaf..leaf + c.span].iter().sum::<usize>() + 2 * c.span + (c.span - 1);
            for (k, line) in out.iter_mut().enumerate() {
                line.push('│');
                let text = c.lines.get(k).map(String::as_str).unwrap_or("");
                let content = inner - 2;
                line.push(' ');
                line.push_str(&align(text, content, c.align));
                line.push(' ');
            }
            leaf += c.span;
        }
        for line in &mut out {
            line.push('│');
        }
        out
    }

    fn render(&self) -> String {
        let mut out = String::new();
        for (b, rows) in self.rows.iter().enumerate() {
            out.push_str(&self.border(b));
            out.push('\n');
            for cells in rows {
                for line in self.row(cells) {
                    out.push_str(line.trim_end());
                    out.push('\n');
                }
            }
        }
        out.push_str(&self.border(self.borders.len() - 1));
        out.push('\n');
        out
    }
}

fn all(n: usize, v: bool) -> Vec<bool> {
    vec![v; n + 1]
}

/// Verticals only at the outer edges and at the given leaf boundaries.
fn outer_and(n: usize, cuts: &[usize]) -> Vec<bool> {
    let mut v = vec![false; n + 1];
    v[0] = true;
    v[n] = true;
    for &c in cuts {
        v[c] = true;
    }
    v
}
fn col_width(head: &[&str], cells: &[String]) -> usize {
    head.iter()
        .map(|h| dw(h))
        .chain(cells.iter().map(|c| dw(c)))
        .max()
        .unwrap_or(0)
}

/// Table width in columns for the given leaf widths.
fn table_width(w: &[usize]) -> usize {
    w.iter().sum::<usize>() + 3 * w.len() + 1
}

fn simple_borders(n: usize, rules: usize) -> Vec<(Vec<bool>, Vec<bool>, Vec<bool>)> {
    // rules = number of horizontal borders including top and bottom.
    let mut b = Vec::new();
    for i in 0..rules {
        b.push((all(n, i > 0), all(n, i + 1 < rules), vec![true; n]));
    }
    b
}

/// Resource summary from the daemon (control socket `R` line).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resources {
    /// Process RSS in bytes, from /proc/self/status.
    pub rss: Option<u64>,
    /// Memory ceiling (`limit ceiling`, default 200 MiB).
    pub ceiling: u64,
    /// Buffer pool ledger: used and budget, both sides together.
    pub pool_used: u64,
    pub pool_budget: u64,
    /// Payload bytes per second over the last few seconds.
    pub rate_up: u64,
    pub rate_down: u64,
    /// Configured bandwidth, bytes per second.
    pub bw_up: u64,
    pub bw_down: u64,
    pub cert_not_after: Option<u64>,
    /// The daemon's version (`V` line); empty from a daemon that predates it.
    pub version: String,
    /// VLESS sessions and Hy2 client connections against their caps;
    /// `None` from a daemon older than 0.4.0.
    pub caps: Option<(CapUse, CapUse)>,
    /// Memory-derived VLESS cap, a 17th field of the `R` line (older CLIs
    /// ignore trailing fields); `None` from a daemon older than 0.5.1.
    pub vless_mem_cap: Option<u32>,
    /// Heap bytes the program holds (live allocations), from the counting
    /// allocator. `None` from a daemon older than 0.8.0.
    pub heap: Option<u64>,
    /// Decoy-page counts (VLESS, Hy2) over 24 hours and 30 days, the `E`
    /// lines. `None` from a daemon older than 0.10.0 (0.9.x sent a since-start
    /// `D` line, which is skipped).
    pub decoy: Option<(DecoyWin, DecoyWin)>,
}

/// What `nexus stat` shows about the certificate, read from the database
/// whether or not the daemon runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertView {
    pub not_after: Option<u64>,
    /// The latest renewal attempt; `None` only when nothing was ever issued.
    pub last: Option<AcmeAttempt>,
    /// Per-user caps from the database (`vless-sessions`, `hy2-devices`),
    /// shown in the 连接 table headers; `None` leaves the headers plain.
    pub vless_per_user: Option<u32>,
    pub hy2_per_user: Option<u32>,
}

impl CertView {
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        // A database written before attempts were recorded still holds the
        // certificate of the last successful order: that order is the attempt.
        let last = cfg.acme_last.clone().or_else(|| {
            cfg.cert_not_before
                .filter(|_| !cfg.certs.is_empty())
                .map(AcmeAttempt::success)
        });
        CertView {
            not_after: cfg.cert_not_after,
            last,
            vless_per_user: Some(cfg.vless_sessions()),
            hy2_per_user: Some(cfg.hy2_devices()),
        }
    }

    pub fn load(db: &Path) -> Self {
        crate::config::Config::load(db)
            .map(|c| Self::from_config(&c))
            .unwrap_or_default()
    }
}

/// The first section: daemon state and the resource summary.
/// `live` is the daemon's resource line; `None` means the daemon is stopped.
fn status_table(
    rows: &[UserRow],
    daemon: bool,
    live: Option<&Resources>,
    cert: &CertView,
) -> String {
    let now = crate::util::now_unix();
    // Groups of (label, value) rows; a separator line goes between groups.
    let mut groups: Vec<Vec<(&str, String)>> = Vec::new();

    // The daemon's own version rides along while it runs, so the table says
    // which release is live after an upgrade.
    let state = match live
        .map(|r| r.version.as_str())
        .filter(|v| daemon && !v.is_empty())
    {
        Some(v) => format!("运行中（v{v}）"),
        None if daemon => "运行中".to_string(),
        None => "未运行".to_string(),
    };
    let mut g = vec![("状态", state)];
    if daemon {
        let online = rows.iter().filter(|r| r.online()).count();
        let total = rows.iter().filter(|r| r.current).count();
        g.push(("在线用户", format!("{online} 人（共 {total} 人）")));
    }
    groups.push(g);

    if let Some(r) = live {
        let rss = r.rss.map(size_text).unwrap_or_else(|| "未知".to_string());
        let mem = match r.heap {
            Some(h) => format!(
                "实际 {} / 占用 {rss}（上限 {}，{}）",
                size_text(h),
                size_text(r.ceiling),
                percent(r.rss, r.ceiling)
            ),
            None => format!(
                "{rss}（上限 {}，{}）",
                size_text(r.ceiling),
                percent(r.rss, r.ceiling)
            ),
        };
        groups.push(vec![
            ("内存", mem),
            (
                "缓冲池",
                format!(
                    "{}（上限 {}，{}）",
                    size_text(r.pool_used),
                    size_text(r.pool_budget),
                    percent(Some(r.pool_used), r.pool_budget)
                ),
            ),
        ]);
        if let Some((v, h)) = r.caps {
            // Caps are per user and shown in the 连接 table headers; the
            // daemon-wide caps stay internal (logged at start).
            let cap = |c: CapUse| format!("{}（峰值 {}）", c.now, c.peak);
            let streams: u64 = rows.iter().map(|r| r.hy2 as u64).sum();
            let mut group = vec![
                ("VLESS 代理", cap(v)),
                (
                    "Hy2 代理",
                    format!(
                        "{streams} 个（每客户端上限 {} TCP、{} UDP）",
                        crate::quic::MAX_BIDI,
                        HY2_UDP_PER_CLIENT
                    ),
                ),
                ("Hy2 客户端", cap(h)),
            ];
            let users = rows.iter().filter(|r| r.current).count() as u64;
            if let (Some(mem), true) = (r.vless_mem_cap, users > 0) {
                let each = mem as u64 / users;
                let mut text = format!("每用户 {each} 个 VLESS 代理");
                if let Some(set) = cert.vless_per_user.filter(|s| *s as u64 > each) {
                    text.push_str(&format!("，低于设定的 {set}"));
                }
                group.push(("内存可承载", text));
            }
            groups.push(group);
        }
        groups.push(vec![
            (
                "上行速率",
                format!("{}（上限 {}）", mbps(r.rate_up), mbps(r.bw_up)),
            ),
            (
                "下行速率",
                format!("{}（上限 {}）", mbps(r.rate_down), mbps(r.bw_down)),
            ),
        ]);
    }

    // The expiry the daemon serves wins over the database (they only differ
    // for an instant around a renewal); the attempt record is always the DB's.
    let not_after = live.map(|r| r.cert_not_after).unwrap_or(cert.not_after);
    let expiry = match not_after {
        Some(a) if a > now => format!("还剩 {} 天", (a - now) / 86400),
        Some(_) => "已过期".to_string(),
        None => "未申请".to_string(),
    };
    let mut g = vec![("证书", expiry)];
    match &cert.last {
        Some(a) if a.ok => g.push((
            "上次续期",
            format!("成功，{}", crate::config::utc_minute(a.at)),
        )),
        Some(a) => {
            g.push((
                "上次续期",
                format!("失败，{}", crate::config::utc_minute(a.at)),
            ));
            let why = if a.error.is_empty() {
                "未知"
            } else {
                a.error.as_str()
            };
            g.push(("失败原因", why.to_string()));
        }
        None => g.push(("上次续期", "从未续期".to_string())),
    }
    groups.push(g);

    let lw = groups
        .iter()
        .flatten()
        .map(|(k, _)| dw(k))
        .max()
        .unwrap_or(0);
    let vw = groups
        .iter()
        .flatten()
        .map(|(_, v)| dw(v))
        .max()
        .unwrap_or(0);
    let body = groups
        .iter()
        .map(|g| {
            g.iter()
                .map(|(k, v)| vec![Cell::new(k, Align::Left), Cell::new(v, Align::Left)])
                .collect()
        })
        .collect();
    let table = Table {
        borders: simple_borders(2, groups.len() + 1),
        w: vec![lw, vw],
        rows: body,
    }
    .render();
    format!("守护进程\n{table}")
}

/// [`human`] without a trailing `.0` (`200 MiB`, not `200.0 MiB`).
fn size_text(n: u64) -> String {
    human(n).replacen(".0 ", " ", 1)
}

/// `used` as a whole percentage of `limit`; an unknown `used` gives 未知.
fn percent(used: Option<u64>, limit: u64) -> String {
    match used {
        Some(u) if limit > 0 => format!("{}%", (u as f64 * 100.0 / limit as f64).round() as u64),
        Some(_) => "0%".to_string(),
        None => "未知".to_string(),
    }
}

/// Decimal megabits per second, written `Mbps`.
fn mbps(bytes_per_sec: u64) -> String {
    let m = bytes_per_sec as f64 * 8.0 / 1_000_000.0;
    if m > 0.0 && m < 0.1 {
        "<0.1 Mbps".to_string()
    } else if (m - m.round()).abs() < 0.05 {
        format!("{m:.0} Mbps")
    } else {
        format!("{m:.1} Mbps")
    }
}

/// Greedy wrap of `tokens` into lines no wider than `limit` (display width),
/// joined by two spaces.
fn wrap_tokens(tokens: &[String], limit: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for t in tokens {
        match lines.last_mut() {
            Some(l) if dw(l) + 2 + dw(t) <= limit => {
                l.push_str("  ");
                l.push_str(t);
            }
            _ => lines.push(t.clone()),
        }
    }
    lines
}

/// One row of the 连接 table before layout.
struct ConnRow {
    name: String,
    vless: String,
    hy2: String,
    clients: String,
    ip: String,
}

/// `3 / 512` with the left number padded to `lw` digits so the slashes of
/// every capped cell in a column line up. No cap: just the number.
fn capped(n: u32, cap: Option<u32>, lw: usize) -> String {
    match cap {
        Some(c) => format!("{n:>lw$} / {c}"),
        None => n.to_string(),
    }
}

fn conn_table(rows: &[UserRow], cert: &CertView) -> String {
    let digits = |n: u32| n.to_string().len();
    let lw_vless = rows.iter().map(|r| digits(r.vless)).max().unwrap_or(1);
    let lw_clients = rows
        .iter()
        .map(|r| digits(r.hy2_clients))
        .max()
        .unwrap_or(1);
    let (cap_v, cap_c) = (cert.vless_per_user, cert.hy2_per_user);
    // One group of display rows per user.
    let mut groups: Vec<Vec<ConnRow>> = Vec::new();
    for r in rows {
        let mut g = Vec::new();
        let name = display_name(r);
        // Deleted users have no limits to show.
        let (cv, cc) = if r.current {
            (cap_v, cap_c)
        } else {
            (None, None)
        };
        if r.ips.is_empty() {
            g.push(ConnRow {
                name,
                vless: capped(r.vless, cv, lw_vless),
                hy2: r.hy2.to_string(),
                clients: capped(r.hy2_clients, cc, lw_clients),
                ip: String::new(),
            });
        } else {
            let mut ips = r.ips.clone();
            // Busiest first; an IP the daemon reported without a split
            // (all zero) keeps address order after the others.
            ips.sort_by(|(a, x), (b, y)| y.total().cmp(&x.total()).then(a.cmp(b)));
            for (i, (addr, u)) in ips.iter().enumerate() {
                let known = u.total() > 0;
                let cell = |n: u32| {
                    if known {
                        n.to_string()
                    } else {
                        "-".to_string()
                    }
                };
                g.push(ConnRow {
                    name: if i == 0 { name.clone() } else { String::new() },
                    vless: cell(u.vless),
                    hy2: cell(u.hy2),
                    clients: cell(u.clients),
                    ip: addr.to_string(),
                });
            }
            g.push(ConnRow {
                name: "合计".to_string(),
                vless: capped(r.vless, cv, lw_vless),
                hy2: r.hy2.to_string(),
                clients: capped(r.hy2_clients, cc, lw_clients),
                ip: String::new(),
            });
        }
        groups.push(g);
    }
    let all: Vec<&ConnRow> = groups.iter().flatten().collect();
    let col = |head: &str, f: fn(&ConnRow) -> &str| {
        let cells: Vec<String> = all.iter().map(|r| f(r).to_string()).collect();
        col_width(&[head], &cells)
    };
    let w = vec![
        col("用户", |r| &r.name),
        col("VLESS 代理", |r| &r.vless),
        col("Hy2 代理", |r| &r.hy2),
        col("Hy2 客户端", |r| &r.clients),
        col("来源 IP", |r| &r.ip),
    ];
    let n = w.len();
    let mut sections = vec![vec![vec![
        Cell::new("用户", Align::Left),
        Cell::new("VLESS 代理", Align::Right),
        Cell::new("Hy2 代理", Align::Right),
        Cell::new("Hy2 客户端", Align::Right),
        Cell::new("来源 IP", Align::Left),
    ]]];
    for g in &groups {
        sections.push(
            g.iter()
                .map(|r| {
                    let total = r.name == "合计";
                    vec![
                        Cell::new(&r.name, if total { Align::Center } else { Align::Left }),
                        Cell::new(&r.vless, Align::Right),
                        Cell::new(&r.hy2, Align::Right),
                        Cell::new(&r.clients, Align::Right),
                        Cell::new(&r.ip, Align::Left),
                    ]
                })
                .collect(),
        );
    }
    if rows.is_empty() {
        sections.push(vec![vec![Cell::new("还没有用户", Align::Left).span(n)]]);
    }
    Table {
        w,
        borders: simple_borders(n, sections.len() + 1),
        rows: sections,
    }
    .render()
}

fn traffic_table(rows: &[UserRow], decoy: Option<&(DecoyWin, DecoyWin)>) -> String {
    let names: Vec<String> = rows.iter().map(display_name).collect();
    let cells: Vec<[String; 6]> = rows
        .iter()
        .map(|r| {
            [
                human(r.h24.0),
                human(r.h24.1),
                human(total(r.h24)),
                human(r.d30.0),
                human(r.d30.1),
                human(total(r.d30)),
            ]
        })
        .collect();
    // Decoy rows sit under the same columns, below a rule, and never feed a
    // user row. The count rides in the 合计 cell of each window.
    let decoy_rows: Vec<(String, [String; 6])> = decoy
        .map(|(v, h)| {
            [("伪装 VLESS", v), ("伪装 Hy2", h)]
                .into_iter()
                .map(|(label, w)| {
                    let cells = |d: &DecoyUse| {
                        [
                            human(d.up),
                            human(d.down),
                            format!("{} ({}次)", human(d.up.saturating_add(d.down)), d.count),
                        ]
                    };
                    let (a, b) = (cells(&w.h24), cells(&w.d30));
                    let [a0, a1, a2] = a;
                    let [b0, b1, b2] = b;
                    (label.to_string(), [a0, a1, a2, b0, b1, b2])
                })
                .collect()
        })
        .unwrap_or_default();
    let mut label_col = names.clone();
    label_col.extend(decoy_rows.iter().map(|(l, _)| l.clone()));
    let mut w = vec![col_width(&["用户"], &label_col)];
    for i in 0..6 {
        let mut col: Vec<String> = cells.iter().map(|c| c[i].clone()).collect();
        col.extend(decoy_rows.iter().map(|(_, c)| c[i].clone()));
        w.push(col_width(&["上行", "下行", "合计"][i % 3..i % 3 + 1], &col).max(6));
    }
    // Each group header spans three columns; its text area is the sum of
    // the three content widths plus the two inner bars and their padding (6).
    for g in 0..2 {
        let mut i = 0;
        while w[1 + 3 * g..4 + 3 * g].iter().sum::<usize>() + 6 < dw("过去 24 小时") {
            w[1 + 3 * g + i] += 1;
            i = (i + 1) % 3;
        }
    }
    let n = 7;
    let group = vec![
        Cell::new("用户", Align::Left),
        Cell::new("过去 24 小时", Align::Center).span(3),
        Cell::new("过去 30 天", Align::Center).span(3),
    ];
    let mut sub = vec![Cell::new("", Align::Left)];
    for h in ["上行", "下行", "合计", "上行", "下行", "合计"] {
        sub.push(Cell::new(h, Align::Right));
    }
    let mut body = Vec::new();
    for (i, _) in rows.iter().enumerate() {
        let mut r = vec![Cell::new(&names[i], Align::Left)];
        for c in &cells[i] {
            r.push(Cell::new(c, Align::Right));
        }
        body.push(r);
    }
    if rows.is_empty() {
        body.push(vec![Cell::new("还没有用户", Align::Left).span(n)]);
    }
    // Rows: [group header], [sub header], [body].
    // Top border: verticals below at the outer edges and between the groups.
    // Middle border: no line across the 用户 column (it spans both header
    // rows), verticals below at every column, verticals above only at the
    // outer edges and between the groups.
    // Header/body rule and bottom: all verticals.
    let mut mid_seg = vec![true; n];
    mid_seg[0] = false;
    let mut top_down = outer_and(n, &[4]);
    top_down[1] = true;
    let mid_up = outer_and(n, &[1, 4]);
    let mut borders = vec![
        (all(n, false), top_down, vec![true; n]),
        (mid_up, all(n, true), mid_seg),
        (all(n, true), all(n, true), vec![true; n]),
    ];
    let mut groups = vec![vec![group], vec![sub], body];
    if !decoy_rows.is_empty() {
        let mut d = Vec::new();
        for (label, c) in &decoy_rows {
            let mut r = vec![Cell::new(label, Align::Left)];
            for v in c {
                r.push(Cell::new(v, Align::Right));
            }
            d.push(r);
        }
        borders.push((all(n, true), all(n, true), vec![true; n]));
        groups.push(d);
    }
    borders.push((all(n, true), all(n, false), vec![true; n]));
    Table {
        w,
        borders,
        rows: groups,
    }
    .render()
}

pub fn render(rows: &[UserRow], daemon: bool, live: Option<&Resources>, cert: &CertView) -> String {
    let decoy = live.filter(|_| daemon).and_then(|r| r.decoy);
    render_with(rows, daemon, live, cert, decoy.as_ref())
}

/// [`render`] with the decoy rows given: from the daemon's reply, or from the
/// traffic file when the daemon is stopped.
pub fn render_with(
    rows: &[UserRow],
    daemon: bool,
    live: Option<&Resources>,
    cert: &CertView,
    decoy: Option<&(DecoyWin, DecoyWin)>,
) -> String {
    let mut out = status_table(rows, daemon, live, cert);
    if daemon {
        out.push_str("\n连接\n");
        out.push_str(&conn_table(rows, cert));
    }
    out.push_str("\n流量\n");
    out.push_str(&traffic_table(rows, decoy));
    out.push_str("  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端\n");
    if decoy.is_some() {
        out.push_str("  伪装 = 没通过认证、被引到伪装页的访问，不计入用户；括号里是次数\n");
    }
    out
}

fn display_name(r: &UserRow) -> String {
    if r.current {
        r.name.clone()
    } else {
        format!("{}（已删除）", r.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3600;

    fn iu(vless: u32, hy2: u32, clients: u32) -> IpUse {
        IpUse {
            vless,
            hy2,
            clients,
        }
    }

    fn peer(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn human_units() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(5 * 1024 * 1024 + 512 * 1024), "5.5 MiB");
        assert_eq!(human(3 << 30), "3.0 GiB");
        assert_eq!(human(u64::MAX), "16384.0 PiB");
    }

    #[test]
    fn buckets_sum_windows_and_prune() {
        let now_hour = 1_000_000u32;
        let mut h = History::default();
        h.add("alice", now_hour, 10, 20);
        h.add("alice", now_hour, 1, 2);
        h.add("alice", now_hour - 23, 100, 200); // inside 24 h
        h.add("alice", now_hour - 24, 1000, 2000); // outside 24 h, inside 30 d
        h.add("alice", now_hour - 719, 5, 6); // oldest bucket of 30 d
        h.add("alice", now_hour - 720, 7, 8); // too old
        h.add("bob", now_hour - 2, 3, 4);
        assert_eq!(h.sum("alice", now_hour, 24), (111, 222));
        assert_eq!(h.sum("alice", now_hour, KEEP_HOURS), (1116, 2228));
        assert_eq!(h.sum("bob", now_hour, 24), (3, 4));
        assert_eq!(h.sum("nobody", now_hour, 24), (0, 0));
        // Prune drops only the bucket 720 hours back.
        assert!(h.prune(now_hour));
        assert_eq!(h.sum("alice", now_hour, KEEP_HOURS + 1000), (1116, 2228));
        assert!(!h.prune(now_hour), "second prune changes nothing");
        // A user whose buckets are all old disappears.
        assert!(h.prune(now_hour + 10_000));
        assert_eq!(h.names().count(), 0);
    }

    #[test]
    fn history_roundtrip_and_corruption() {
        let mut h = History::default();
        h.add("alice", 5, 1, 2);
        h.add("alice", 6, u64::MAX, 3);
        h.add("bob-2", 7, 9, 10);
        let bytes = h.encode();
        assert_eq!(History::decode(&bytes).unwrap(), h);
        assert_eq!(
            History::decode(&History::default().encode()).unwrap(),
            History::default()
        );
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(History::decode(&bad).is_err(), "checksum");
        assert!(
            History::decode(&bytes[..bytes.len() - 1]).is_err(),
            "length"
        );
        assert!(History::decode(b"short").is_err());
        let mut magic = bytes;
        magic[0] = b'X';
        assert!(History::decode(&magic).is_err());
    }

    #[test]
    fn counters_roll_into_the_current_hour_and_persist() {
        let dir = std::env::temp_dir().join(format!("nexus-stats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db.traffic");
        let users = vec!["alice".to_string(), "bob".to_string()];
        let st = Stats::load(path.clone(), &users);
        let now = 400 * 86400 + 5 * H + 17;
        assert!(st.pending(now).is_none(), "nothing to write yet");

        let alice = st.meter("alice").unwrap();
        assert!(st.meter("carol").is_none());
        let c = alice.open(Proto::Vless, peer("203.0.113.5:1000"), "example.com:443");
        c.add_up(100);
        c.add_down(1000);
        let bytes = st.pending(now).expect("dirty after traffic");
        st.write(&bytes);
        assert!(st.pending(now).is_none(), "clean after write");
        // More traffic in the next hour lands in its own bucket.
        c.add_up(1);
        c.add_down(2);
        let rows = st.snapshot(now + H);
        let a = rows.iter().find(|r| r.name == "alice").unwrap();
        assert_eq!(a.h24, (101, 1002));
        assert_eq!(a.d30, (101, 1002));
        assert_eq!((a.vless, a.hy2), (1, 0));
        let b = rows.iter().find(|r| r.name == "bob").unwrap();
        assert_eq!((b.h24, b.d30), ((0, 0), (0, 0)));
        drop(c);

        // Restart: history comes back from the file, including what the
        // snapshot rolled (flush_now writes it).
        st.flush_now(now + H);
        let again = Stats::load(path.clone(), &users);
        let rows = again.snapshot(now + H);
        let a = rows.iter().find(|r| r.name == "alice").unwrap();
        assert_eq!(a.d30, (101, 1002));
        // 31 days later everything has been pruned.
        let later = now + 31 * 86400;
        let a = again
            .snapshot(later)
            .into_iter()
            .find(|r| r.name == "alice")
            .unwrap();
        assert_eq!((a.h24, a.d30), ((0, 0), (0, 0)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_user_keeps_history_and_is_marked() {
        let mut h = History::default();
        h.add("gone", 100, 1, 2);
        let st = Stats::new(PathBuf::from("/nonexistent/x"), &["alice".to_string()], h);
        let rows = st.snapshot(100 * H);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].current && rows[0].name == "alice");
        assert!(!rows[1].current && rows[1].name == "gone");
        assert_eq!(rows[1].d30, (1, 2));
    }

    #[test]
    fn live_counts_follow_open_and_drop() {
        let st = Stats::new(
            PathBuf::from("/nonexistent/x"),
            &["alice".to_string()],
            History::default(),
        );
        let m = st.meter("alice").unwrap();
        let a = m.open(Proto::Vless, peer("203.0.113.5:1"), "a.example:443");
        let b = m.open(Proto::Vless, peer("203.0.113.5:2"), "b.example:443");
        let c = m.open(Proto::Hy2, peer("[2001:db8::7]:9"), "c.example:443");
        let u = m.open(Proto::Hy2Udp, peer("[2001:db8::7]:9"), "1.1.1.1:53");
        let row = &st.snapshot(0)[0];
        assert!(row.online());
        assert_eq!((row.vless, row.hy2), (2, 2));
        assert_eq!(
            row.ips,
            vec![
                ("203.0.113.5".parse().unwrap(), iu(2, 0, 0)),
                ("2001:db8::7".parse().unwrap(), iu(0, 2, 0))
            ]
        );
        drop(a);
        drop(u);
        let row = &st.snapshot(0)[0];
        assert_eq!((row.vless, row.hy2), (1, 1));
        assert_eq!(row.ips.len(), 2);
        drop(b);
        drop(c);
        let row = &st.snapshot(0)[0];
        assert!(!row.online());
        assert!(row.ips.is_empty());
    }

    #[test]
    fn v4_mapped_peer_counts_as_v4() {
        let m = UserMeter::new("alice");
        let _c = m.open(Proto::Vless, peer("[::ffff:192.0.2.7]:5"), "x:1");
        let (_, _, ips) = m.live();
        assert_eq!(ips, vec![("192.0.2.7".parse().unwrap(), iu(1, 0, 0))]);
    }

    #[test]
    fn log_target_is_one_clean_token() {
        assert_eq!(target("example.com", 443), "example.com:443");
        assert_eq!(target("2001:db8::1", 80), "[2001:db8::1]:80");
        assert_eq!(clean("a b\nc\u{7}d"), "a_b_c_d");
        assert_eq!(clean(&"x".repeat(1000)).len(), 255);
    }

    #[test]
    fn unknown_reply_lines_from_a_newer_daemon_are_skipped() {
        let rows = sample();
        let mut text = encode_reply(&rows, &example_resources());
        text.push_str("X\tfuture\t1\n");
        text.push_str("Zz\n");
        assert_eq!(
            parse_reply(&text).unwrap(),
            (rows, Some(example_resources()))
        );
        // Known line types stay strict.
        assert!(parse_reply("NEXUS-STATS 1\nU\tonly\n").is_err());
    }

    #[test]
    fn daemon_version_ignores_everything_but_header_and_v_line() {
        assert_eq!(
            reply_version("NEXUS-STATS 1\nR\t1\nX\tnew\nV\t0.6.0\nU\tbroken\n"),
            Some("0.6.0".to_string())
        );
        assert_eq!(reply_version("NEXUS-STATS 1\n"), Some(String::new()));
        assert_eq!(reply_version("ERR unknown command\n"), None);
        assert_eq!(reply_version(""), None);
    }

    #[test]
    fn vless_slots_cap_one_user_and_release_on_drop() {
        let a = UserMeter::new("a");
        let b = UserMeter::new("b");
        let s1 = a.try_vless_slot(2).unwrap();
        let _s2 = a.try_vless_slot(2).unwrap();
        assert!(
            a.try_vless_slot(2).is_none(),
            "third session over a cap of 2"
        );
        // Another user is not affected.
        assert!(b.try_vless_slot(2).is_some());
        drop(s1);
        let _s3 = a.try_vless_slot(2).expect("a freed slot is reusable");
        assert!(a.try_vless_slot(2).is_none());
        // Lowering the cap below the held count refuses without underflow.
        assert!(a.try_vless_slot(1).is_none());
    }

    #[test]
    fn reply_roundtrip() {
        let rows = vec![
            UserRow {
                name: "alice".into(),
                vless: 3,
                hy2: 1,
                ips: vec![
                    ("203.0.113.5".parse().unwrap(), iu(3, 1, 0)),
                    ("2001:db8::7".parse().unwrap(), iu(0, 2, 1)),
                ],
                hy2_clients: 1,
                h24: (1, 2),
                d30: (3, 4),
                current: true,
            },
            UserRow {
                name: "gone".into(),
                vless: 0,
                hy2: 0,
                ips: vec![],
                hy2_clients: 0,
                h24: (0, 0),
                d30: (u64::MAX, 5),
                current: false,
            },
        ];
        let res = Resources {
            version: "0.6.0".into(),
            caps: Some((CapUse::default(), CapUse::default())),
            vless_mem_cap: Some(512),
            ..Resources::default()
        };
        assert_eq!(
            parse_reply(&encode_reply(&rows, &res)).unwrap(),
            (rows, Some(res))
        );
        assert!(parse_reply("nope\n").is_err());
        assert!(parse_reply("NEXUS-STATS 1\nU\tonly\n").is_err());
        assert_eq!(parse_reply("NEXUS-STATS 1\n").unwrap(), (vec![], None));
    }

    #[test]
    fn per_ip_detail_rides_on_the_r_line_so_older_readers_are_unaffected() {
        let rows = vec![UserRow {
            name: "a|b".into(),
            vless: 1,
            hy2: 2,
            ips: vec![
                ("203.0.113.5".parse().unwrap(), iu(1, 2, 0)),
                ("2001:db8::7".parse().unwrap(), iu(0, 0, 1)),
            ],
            hy2_clients: 1,
            h24: (0, 0),
            d30: (0, 0),
            current: true,
        }];
        let res = Resources {
            version: "0.6.0".into(),
            caps: Some((CapUse::default(), CapUse::default())),
            vless_mem_cap: Some(512),
            ..Resources::default()
        };
        let text = encode_reply(&rows, &res);
        // No line type other than R, V, U, C (v0.5.0 and older reject others),
        // the U line keeps ten fields with the per-IP total, and the R line's
        // first seventeen fields are the ones v0.5.x reads.
        for l in text.lines().skip(1) {
            assert!(
                matches!(l.split('\t').next().unwrap(), "R" | "V" | "U" | "C"),
                "{l}"
            );
        }
        let u = text.lines().find(|l| l.starts_with("U\t")).unwrap();
        assert_eq!(u.split('\t').count(), 10);
        assert!(u.contains("203.0.113.5=3,2001:db8::7=1"), "{u}");
        let r = text.lines().find(|l| l.starts_with("R\t")).unwrap();
        assert_eq!(r.split('\t').count(), 18, "{r}");
        assert_eq!(parse_reply(&text).unwrap().0, rows);

        // A daemon older than 0.6.0 sends no detail: the IPs come back
        // without a split and render as "-".
        let old: String = text
            .lines()
            .map(|l| {
                if l.starts_with("R\t") {
                    l.split('\t').take(17).collect::<Vec<_>>().join("\t")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let (got, _) = parse_reply(&old).unwrap();
        assert_eq!(got[0].ips.len(), 2);
        assert!(got[0].ips.iter().all(|(_, u)| *u == IpUse::default()));
        let t = conn_table(&got, &CertView::default());
        assert!(t.contains("203.0.113.5") && t.contains(" - │"), "{t}");

        // A damaged detail field costs the split, not the whole reply.
        let bad = text.replacen("203.0.113.5=1/2/0", "203.0.113.5=x", 1);
        let (got, _) = parse_reply(&bad).unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].ips.iter().all(|(_, u)| *u == IpUse::default()));
    }

    fn user_example() -> Vec<UserRow> {
        let tenth_mib = 1024u64 * 1024 / 10;
        vec![
            UserRow {
                name: "alice".into(),
                vless: 0,
                hy2: 12,
                ips: vec![("198.51.100.10".parse().unwrap(), iu(0, 12, 2))],
                hy2_clients: 2,
                h24: (188 * tenth_mib, 235 * tenth_mib),
                d30: (188 * tenth_mib, 235 * tenth_mib),
                current: true,
            },
            UserRow {
                name: "bob".into(),
                vless: 0,
                hy2: 0,
                ips: vec![],
                hy2_clients: 0,
                h24: (26 * 1024 / 10, 153 * 1024 / 10),
                d30: (26 * 1024 / 10, 153 * 1024 / 10),
                current: true,
            },
        ]
    }

    fn sample() -> Vec<UserRow> {
        vec![
            UserRow {
                name: "alice".into(),
                vless: 3,
                hy2: 1,
                ips: vec![("203.0.113.5".parse().unwrap(), iu(3, 1, 0))],
                hy2_clients: 0,
                h24: (5 << 20, 300 << 20),
                d30: (2 << 30, 40 << 30),
                current: true,
            },
            UserRow {
                name: "bob".into(),
                vless: 0,
                hy2: 0,
                ips: vec![],
                hy2_clients: 0,
                h24: (0, 0),
                d30: (1024, 2048),
                current: true,
            },
        ]
    }

    /// Every line of every box has the same display width as the box's top.
    fn assert_boxes_rectangular(t: &str) {
        let mut top: Option<usize> = None;
        for l in t.lines() {
            let boxed = l.starts_with(['┌', '│', '├', '└']);
            if l.starts_with('┌') {
                top = Some(crate::config::width(l));
            }
            if boxed {
                assert_eq!(Some(crate::config::width(l)), top, "{t}");
            }
            if l.starts_with('└') {
                top = None;
            }
        }
    }

    /// 46.0 KiB in 14 hits over 24 hours for VLESS, and so on.
    fn example_decoy() -> (DecoyWin, DecoyWin) {
        (
            DecoyWin {
                h24: DecoyUse {
                    count: 14,
                    up: 6 * 1024,
                    down: 40 * 1024,
                },
                d30: DecoyUse {
                    count: 212,
                    up: 91 * 1024,
                    down: 1280 * 1024,
                },
            },
            DecoyWin {
                h24: DecoyUse {
                    count: 3,
                    up: 480,
                    down: 1_650,
                },
                d30: DecoyUse {
                    count: 0,
                    up: 0,
                    down: 0,
                },
            },
        )
    }

    /// Fixed resource values for the snapshot tests (times relative to now).
    fn example_resources() -> Resources {
        Resources {
            rss: Some(14 * 1024 * 1024 + 3 * 1024 * 1024 / 10),
            heap: Some(3 * 1024 * 1024 + 1024 * 1024 / 10),
            decoy: Some(example_decoy()),
            ceiling: 200 * 1024 * 1024,
            pool_used: 0,
            pool_budget: 96 * 1024 * 1024,
            rate_up: 150_000,
            rate_down: 2_325_000,
            bw_up: 37_500_000,
            bw_down: 37_500_000,
            cert_not_after: Some(crate::util::now_unix() + 61 * 86400 + 3600),
            version: "0.5.1".to_string(),
            caps: Some((
                CapUse {
                    now: 3,
                    max: 1200,
                    peak: 9,
                },
                CapUse {
                    now: 2,
                    max: 300,
                    peak: 4,
                },
            )),
            vless_mem_cap: Some(3790),
        }
    }

    /// The database side of the certificate rows: 61 days left, last order
    /// succeeded on 2026-12-01 03:12 UTC.
    fn example_cert() -> CertView {
        CertView {
            not_after: example_resources().cert_not_after,
            last: Some(AcmeAttempt::success(1_796_094_720)),
            vless_per_user: Some(512),
            hy2_per_user: Some(5),
        }
    }

    #[test]
    fn render_user_example_running_and_stopped() {
        let running = "\
守护进程
┌────────────┬──────────────────────────────────────────────────┐
│ 状态       │ 运行中（v0.5.1）                                 │
│ 在线用户   │ 1 人（共 2 人）                                  │
├────────────┼──────────────────────────────────────────────────┤
│ 内存       │ 实际 3.1 MiB / 占用 14.3 MiB（上限 200 MiB，7%） │
│ 缓冲池     │ 0 B（上限 96 MiB，0%）                           │
├────────────┼──────────────────────────────────────────────────┤
│ VLESS 代理 │ 3（峰值 9）                                      │
│ Hy2 代理   │ 12 个（每客户端上限 1024 TCP、256 UDP）          │
│ Hy2 客户端 │ 2（峰值 4）                                      │
│ 内存可承载 │ 每用户 1895 个 VLESS 代理                        │
├────────────┼──────────────────────────────────────────────────┤
│ 上行速率   │ 1.2 Mbps（上限 300 Mbps）                        │
│ 下行速率   │ 18.6 Mbps（上限 300 Mbps）                       │
├────────────┼──────────────────────────────────────────────────┤
│ 证书       │ 还剩 61 天                                       │
│ 上次续期   │ 成功，2026-12-01 03:12 UTC                       │
└────────────┴──────────────────────────────────────────────────┘

连接
┌───────┬────────────┬──────────┬────────────┬───────────────┐
│ 用户  │ VLESS 代理 │ Hy2 代理 │ Hy2 客户端 │ 来源 IP       │
├───────┼────────────┼──────────┼────────────┼───────────────┤
│ alice │          0 │       12 │          2 │ 198.51.100.10 │
│ 合计  │    0 / 512 │       12 │      2 / 5 │               │
├───────┼────────────┼──────────┼────────────┼───────────────┤
│ bob   │    0 / 512 │        0 │      0 / 5 │               │
└───────┴────────────┴──────────┴────────────┴───────────────┘

流量
┌────────────┬───────────────────────────────────────┬───────────────────────────────────────┐
│ 用户       │             过去 24 小时              │              过去 30 天               │
│            ├──────────┬──────────┬─────────────────┼──────────┬──────────┬─────────────────┤
│            │     上行 │     下行 │            合计 │     上行 │     下行 │            合计 │
├────────────┼──────────┼──────────┼─────────────────┼──────────┼──────────┼─────────────────┤
│ alice      │ 18.8 MiB │ 23.5 MiB │        42.3 MiB │ 18.8 MiB │ 23.5 MiB │        42.3 MiB │
│ bob        │  2.6 KiB │ 15.3 KiB │        17.9 KiB │  2.6 KiB │ 15.3 KiB │        17.9 KiB │
├────────────┼──────────┼──────────┼─────────────────┼──────────┼──────────┼─────────────────┤
│ 伪装 VLESS │  6.0 KiB │ 40.0 KiB │ 46.0 KiB (14次) │ 91.0 KiB │  1.2 MiB │ 1.3 MiB (212次) │
│ 伪装 Hy2   │    480 B │  1.6 KiB │   2.1 KiB (3次) │      0 B │      0 B │       0 B (0次) │
└────────────┴──────────┴──────────┴─────────────────┴──────────┴──────────┴─────────────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
  伪装 = 没通过认证、被引到伪装页的访问，不计入用户；括号里是次数
";
        assert_eq!(
            render(
                &user_example(),
                true,
                Some(&example_resources()),
                &example_cert()
            ),
            running
        );
        let stopped = "\
守护进程
┌──────────┬────────────────────────────┐
│ 状态     │ 未运行                     │
├──────────┼────────────────────────────┤
│ 证书     │ 还剩 61 天                 │
│ 上次续期 │ 成功，2026-12-01 03:12 UTC │
└──────────┴────────────────────────────┘
"
        .to_string()
            + "
流量
┌───────┬────────────────────────────────┬────────────────────────────────┐
│ 用户  │          过去 24 小时          │           过去 30 天           │
│       ├──────────┬──────────┬──────────┼──────────┬──────────┬──────────┤
│       │     上行 │     下行 │     合计 │     上行 │     下行 │     合计 │
├───────┼──────────┼──────────┼──────────┼──────────┼──────────┼──────────┤
│ alice │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │
│ bob   │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │
└───────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
";
        assert_eq!(
            render(&user_example(), false, None, &example_cert()),
            stopped
        );
    }

    #[test]
    fn memory_headroom_row_per_user_and_warning_when_below_the_setting() {
        let mut r = example_resources();
        let t = render(&user_example(), true, Some(&r), &example_cert());
        assert!(
            t.contains("│ 内存可承载 │ 每用户 1895 个 VLESS 代理"),
            "{t}"
        );
        assert!(!t.contains("低于设定"), "{t}");
        // 700 / 2 users = 350, below the configured 512.
        r.vless_mem_cap = Some(700);
        let t = render(&user_example(), true, Some(&r), &example_cert());
        assert!(
            t.contains("每用户 350 个 VLESS 代理，低于设定的 512"),
            "{t}"
        );
        // Equal to the setting is not below it.
        r.vless_mem_cap = Some(1024);
        let t = render(&user_example(), true, Some(&r), &example_cert());
        assert!(t.contains("每用户 512 个 VLESS 代理 "), "{t}");
        // No users, or a daemon that does not send the cap: no row.
        let t = render(&[], true, Some(&r), &example_cert());
        assert!(!t.contains("内存可承载"), "{t}");
        r.vless_mem_cap = None;
        let t = render(&user_example(), true, Some(&r), &example_cert());
        assert!(!t.contains("内存可承载"), "{t}");
    }

    #[test]
    fn memory_cap_is_a_trailing_r_field_that_a_v0_4_reader_ignores() {
        let text = encode_reply(&[], &example_resources());
        let r = text.lines().nth(1).unwrap();
        let f: Vec<&str> = r.split('\t').collect();
        assert_eq!(f.len(), 17);
        assert_eq!(f[16], "3790");
        assert_eq!(
            parse_reply(&text).unwrap().1.unwrap().vless_mem_cap,
            Some(3790)
        );
        // A 0.5.0-style reply (16 fields) reads as no cap.
        let old = "NEXUS-STATS 1\nR\t1\t2\t3\t4\t5\t6\t7\t8\t-\t1\t2\t3\t4\t5\t6\n";
        assert_eq!(parse_reply(old).unwrap().1.unwrap().vless_mem_cap, None);
    }

    #[test]
    fn caps_are_per_user_in_connection_headers_not_in_the_daemon_rows() {
        let t = render(
            &user_example(),
            true,
            Some(&example_resources()),
            &example_cert(),
        );
        // The 连接 table headers stay plain; the caps sit in the 合计 and
        // offline rows as `n / cap`.
        assert!(!t.contains("VLESS 代理（上限"), "{t}");
        assert!(!t.contains("Hy2 客户端（上限"), "{t}");
        assert!(t.contains("0 / 512") && t.contains("2 / 5"), "{t}");
        assert!(t.contains("│ VLESS 代理 │ 3（峰值 9）"), "{t}");
        assert!(t.contains("│ Hy2 客户端 │ 2（峰值 4）"), "{t}");
        assert!(!t.contains("上限 1200") && !t.contains("上限 300，"), "{t}");
        // Without database values the headers stay plain.
        let t = render(
            &user_example(),
            true,
            Some(&example_resources()),
            &CertView::default(),
        );
        assert!(t.contains("│ VLESS 代理 │ Hy2 代理 │ Hy2 客户端 │"), "{t}");
    }

    #[test]
    fn render_online_view() {
        let t = render(&sample(), true, None, &CertView::default());
        assert!(t.starts_with("守护进程\n┌"), "{t}");
        assert!(
            t.contains("│ 状态     │ 运行中") && t.contains("│ 在线用户 │ 1 人（共 2 人）"),
            "{t}"
        );
        assert!(t.contains("alice") && t.contains("203.0.113.5"));
        assert!(!t.contains('×'), "{t}");
        assert!(t.contains("300.0 MiB") && t.contains("40.0 GiB") && t.contains("42.0 GiB"));
        assert!(t.contains("过去 24 小时") && t.contains("过去 30 天"));
        assert!(!t.contains("整点"), "{t}");
        assert!(!t.contains("在线 │") && !t.contains("│  是  │"), "{t}");
        let bob = t
            .lines()
            .find(|l| l.starts_with("│ bob ") && l.contains("│"))
            .unwrap();
        assert!(
            bob.contains(" 0 │") && bob.trim_end().ends_with("│"),
            "{bob}"
        );
        for secret in ["vless://", "hy2://", "password", "uuid"] {
            assert!(!t.to_lowercase().contains(secret));
        }
        assert_boxes_rectangular(&t);
    }

    #[test]
    fn render_without_daemon_says_so_and_has_no_live_columns() {
        let t = render(&sample(), false, None, &CertView::default());
        assert!(t.contains("│ 状态     │ 未运行"), "{t}");
        assert!(!t.contains("│ 内存") && !t.contains("速率"), "{t}");
        assert!(!t.contains("来源 IP") && !t.contains("连接\n"));
        assert!(t.contains("40.0 GiB"));
        let none = render(&[], true, None, &CertView::default());
        assert_eq!(none.matches("│ 还没有用户").count(), 2, "{none}");
        assert_boxes_rectangular(&none);
    }

    #[test]
    fn render_lists_one_row_per_source_ip_with_a_total() {
        let mut rows = user_example();
        rows[0].vless = 3;
        rows[0].hy2 = 8;
        rows[0].hy2_clients = 2;
        rows[0].ips = vec![
            ("198.51.100.17".parse().unwrap(), iu(0, 2, 1)),
            ("198.51.100.10".parse().unwrap(), iu(3, 6, 1)),
            (
                "2001:db8:1234:5678:abcd:ef01:2345:6789".parse().unwrap(),
                iu(0, 0, 0),
            ),
        ];
        let cert = CertView {
            vless_per_user: Some(512),
            hy2_per_user: Some(5),
            ..CertView::default()
        };
        let t = render(&rows, true, None, &cert);
        let conn: Vec<&str> = t
            .lines()
            .skip_while(|l| *l != "连接")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .collect();
        let text = conn.join("\n");
        // Plain headers; the name only on a user's first row; busiest IP
        // first; an IP without a split reads "-" and goes last.
        assert!(
            conn[1].contains("│ 用户") && conn[1].contains("│ VLESS 代理 │"),
            "{t}"
        );
        assert!(!conn[1].contains("上限"), "{t}");
        let ip_rows: Vec<&&str> = conn
            .iter()
            .filter(|l| l.contains("│ alice") || l.contains("│       │"))
            .collect();
        assert!(ip_rows[0].contains("198.51.100.10"), "{t}");
        assert!(ip_rows[1].contains("198.51.100.17"), "{t}");
        assert!(
            ip_rows[2].contains("2001:db8:1234:5678:abcd:ef01:2345:6789"),
            "{t}"
        );
        assert!(ip_rows[2].contains("-"), "{t}");
        assert!(!text.contains('×'), "{t}");
        // 合计 row: capped columns are `n / cap`, the slashes line up, and a
        // plain Hy2 代理 total. Offline user: name, zeros and caps, no IP.
        let total = conn.iter().find(|l| l.contains("合计")).unwrap();
        assert!(total.contains("3 / 512") && total.contains("2 / 5"), "{t}");
        assert!(total.contains("│ 8 │") || total.contains(" 8 │"), "{t}");
        let off = conn.iter().find(|l| l.contains("bob")).unwrap();
        assert!(off.contains("0 / 512") && off.contains("0 / 5"), "{t}");
        assert!(!off.contains("合计"));
        let slash = |l: &str| l.find("3 / 512").or_else(|| l.find("0 / 512")).unwrap();
        // Same display column for the slash of both rows (left numbers are
        // padded to a common width; both are one digit here).
        assert_eq!(
            crate::config::width(&total[..slash(total)]),
            crate::config::width(&off[..slash(off)]),
            "{t}"
        );
        // A rule between users, none between a user's IP rows and 合计.
        let rules = conn.iter().filter(|l| l.starts_with('├')).count();
        assert_eq!(rules, 2, "{t}");
        assert_boxes_rectangular(&t);

        // Without caps (no database) the totals are plain numbers.
        let t = render(&rows, true, None, &CertView::default());
        assert!(!t.contains(" / "), "{t}");
        // A deleted user's long name widens the column, nothing is cut.
        rows[1].current = false;
        rows[1].name = "a-very-long-user-name-32-chars-x".into();
        let t = render(&rows, true, None, &cert);
        assert!(
            t.contains("a-very-long-user-name-32-chars-x（已删除）"),
            "{t}"
        );
        assert!(t.contains("2001:db8:1234:5678:abcd:ef01:2345:6789"), "{t}");
        assert_boxes_rectangular(&t);
    }

    #[test]
    fn capped_numbers_pad_so_slashes_align() {
        assert_eq!(capped(3, Some(512), 3), "  3 / 512");
        assert_eq!(capped(120, Some(512), 3), "120 / 512");
        assert_eq!(capped(3, None, 3), "3");
    }

    #[test]
    fn render_aligns_columns_with_cjk_names() {
        let mut rows = sample();
        rows[1].current = false; // "bob（已删除）"
        let t = render(&rows, true, None, &CertView::default());
        assert!(t.contains("│ bob（已删除）"), "{t}");
        assert_boxes_rectangular(&t);
    }

    #[test]
    fn daemon_table_renewal_cases_and_alignment() {
        let head =
            |t: String| t[..t.find("\n连接\n").unwrap_or(t.find("\n流量\n").unwrap())].to_string();
        let r = example_resources();
        // A fresh install: no certificate and no attempt.
        let mut fresh = r.clone();
        fresh.cert_not_after = None;
        let t = head(render(
            &user_example(),
            true,
            Some(&fresh),
            &CertView::default(),
        ));
        assert!(t.contains("│ 未申请"), "{t}");
        assert!(t.contains("│ 从未续期"), "{t}");
        assert!(!t.contains("本次启动后") && !t.contains("不可用"), "{t}");
        // Failed renewal: the time, then the reason on its own row.
        let failed = CertView {
            last: Some(AcmeAttempt::failure(1_796_094_720, "acme order timeout")),
            ..example_cert()
        };
        let t = head(render(&user_example(), true, Some(&r), &failed));
        assert!(t.contains("│ 失败，2026-12-01 03:12 UTC"), "{t}");
        assert!(t.contains("│ acme order timeout"), "{t}");
        // The same record shows with the daemon stopped.
        let t = head(render(&user_example(), false, None, &failed));
        assert!(t.contains("│ 失败，2026-12-01 03:12 UTC"), "{t}");
        assert!(t.contains("│ acme order timeout"), "{t}");
        // Success has no reason row.
        let t = head(render(&user_example(), false, None, &example_cert()));
        assert!(t.contains("│ 成功，2026-12-01 03:12 UTC"), "{t}");
        assert!(!t.contains("失败原因"), "{t}");
        // An expired certificate.
        let expired = CertView {
            not_after: Some(1),
            last: None,
            ..CertView::default()
        };
        let t = head(render(&user_example(), false, None, &expired));
        assert!(t.contains("│ 已过期"), "{t}");
        // Every line of the daemon box has its vertical bars at the same
        // display columns (CJK and full-width parentheses count double).
        for (daemon, live, cert) in [
            (true, Some(example_resources()), example_cert()),
            (false, None, example_cert()),
            (false, None, failed.clone()),
        ] {
            let t = head(render(&user_example(), daemon, live.as_ref(), &cert));
            let mut cols: Option<Vec<usize>> = None;
            for l in t.lines().skip(1) {
                let mut pos = Vec::new();
                let mut c = 0;
                for ch in l.chars() {
                    if "│┌┐└┘├┤┼┬┴".contains(ch) {
                        pos.push(c);
                    }
                    c += dw(&ch.to_string());
                }
                assert_eq!(pos.len(), 3, "{l}");
                match &cols {
                    None => cols = Some(pos),
                    Some(p) => assert_eq!(&pos, p, "{t}"),
                }
            }
        }
    }

    #[test]
    fn rate_window_averages_recent_samples() {
        let t0 = Instant::now();
        let mut w = RateWindow::default();
        assert_eq!(w.rate(), (0, 0));
        // 1 MiB/s up, 2 MiB/s down for 30 s, sampled every second.
        for i in 0..=30u64 {
            w.push(t0 + Duration::from_secs(i), i << 20, 2 * (i << 20));
        }
        assert_eq!(w.rate(), (1 << 20, 2 << 20));
        assert!(w.samples.len() <= 11, "{}", w.samples.len());
        // Idle afterwards: the rate falls to zero within the window.
        for i in 31..=45u64 {
            w.push(t0 + Duration::from_secs(i), 30 << 20, 60 << 20);
        }
        assert_eq!(w.rate(), (0, 0));
    }

    #[test]
    fn resources_line_roundtrip() {
        let r = example_resources();
        let text = encode_reply(&sample(), &r);
        assert_eq!(parse_reply(&text).unwrap(), (sample(), Some(r)));
        let mut failed = example_resources();
        failed.rss = None;
        failed.cert_not_after = None;
        let text = encode_reply(&[], &failed);
        assert_eq!(parse_reply(&text).unwrap().1, Some(failed));
        assert!(parse_reply("NEXUS-STATS 1\nR\t1\t2\n").is_err());
        // A v0.2.x daemon sends two more fields and no version: still read.
        let old = "NEXUS-STATS 1\nR\t5\t6\t7\t8\t9\t10\t11\t12\t13\t1796094720\t1\n";
        let res = parse_reply(old).unwrap().1.unwrap();
        assert_eq!(
            (res.rss, res.cert_not_after, res.version.as_str()),
            (Some(5), Some(13), "")
        );
        assert!(parse_reply("NEXUS-STATS 1\nV\t0.3.0\n")
            .unwrap()
            .1
            .is_some());
    }

    #[test]
    fn heap_line_roundtrips_and_is_optional() {
        let r = example_resources();
        let text = encode_reply(&sample(), &r);
        assert!(
            text.contains(&format!("\nM\t{}\n", r.heap.unwrap())),
            "{text}"
        );
        assert_eq!(parse_reply(&text).unwrap().1.unwrap().heap, r.heap);
        // A daemon older than 0.8.0 sends no `M` line: heap unknown, and
        // the 内存 row keeps the old form.
        let old: String = text
            .lines()
            .filter(|l| !l.starts_with("M\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        let res = parse_reply(&old).unwrap().1.unwrap();
        assert_eq!(res.heap, None);
        let t = render(&sample(), true, Some(&res), &CertView::default());
        assert!(
            t.contains("│ 内存       │ 14.3 MiB（上限 200 MiB，7%）"),
            "{t}"
        );
        // A malformed `M` line costs the heap value, not the reply.
        let bad = format!("{old}M\tx\n");
        assert_eq!(parse_reply(&bad).unwrap().1.unwrap().heap, None);
    }

    #[test]
    fn cert_view_reads_the_database_record_or_infers_it() {
        let mut cfg = crate::config::Config::default();
        let caps = CertView {
            vless_per_user: Some(512),
            hy2_per_user: Some(5),
            ..CertView::default()
        };
        assert_eq!(CertView::from_config(&cfg), caps);
        // An older database: a certificate but no attempt record. The
        // certificate's issue time is the last successful attempt.
        cfg.certs = vec![vec![1, 2, 3]];
        cfg.cert_not_before = Some(1000);
        cfg.cert_not_after = Some(9000);
        let v = CertView::from_config(&cfg);
        assert_eq!(v.not_after, Some(9000));
        assert_eq!(v.last, Some(AcmeAttempt::success(1000)));
        // A recorded failure wins, and survives with no certificate at all.
        cfg.acme_last = Some(AcmeAttempt::failure(2000, "rate limited"));
        assert_eq!(CertView::from_config(&cfg).last, cfg.acme_last);
        let bare = crate::config::Config {
            acme_last: cfg.acme_last.clone(),
            ..Default::default()
        };
        assert_eq!(CertView::from_config(&bare).last, cfg.acme_last);
    }

    #[test]
    fn session_cap_counts_in_use_and_keeps_the_peak() {
        let c = SessionCap::new(3);
        assert_eq!((c.in_use(), c.max(), c.peak()), (0, 3, 0));
        let a = c.try_acquire().unwrap();
        let b = c.try_acquire().unwrap();
        let d = c.try_acquire().unwrap();
        assert!(c.try_acquire().is_none(), "cap reached");
        assert_eq!((c.in_use(), c.peak()), (3, 3));
        drop((a, b));
        assert_eq!((c.in_use(), c.peak()), (1, 3));
        drop(d);
        let _e = c.try_acquire().unwrap();
        assert_eq!((c.in_use(), c.peak()), (1, 3));
    }

    #[test]
    fn mbit_units() {
        assert_eq!(mbps(0), "0 Mbps");
        assert_eq!(mbps(1000), "<0.1 Mbps");
        assert_eq!(mbps(150_000), "1.2 Mbps");
        assert_eq!(mbps(12_500_000), "100 Mbps");
    }

    #[test]
    fn paths_sit_next_to_the_db() {
        let db = Path::new("/var/lib/nexus/nexus.db");
        assert_eq!(
            traffic_path(db),
            Path::new("/var/lib/nexus/nexus.db.traffic")
        );
        assert_eq!(socket_path(db), Path::new("/var/lib/nexus/nexus.db.sock"));
    }

    #[tokio::test]
    async fn control_socket_answers_stats_and_cli_reads_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nexus-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("nexus.db");
        // No daemon yet.
        assert!(query_daemon(&db).unwrap().is_none());
        let st = Arc::new(Stats::new(
            traffic_path(&db),
            &["alice".to_string()],
            History::default(),
        ));
        let m = st.meter("alice").unwrap();
        let conn = m.open(Proto::Vless, peer("198.51.100.9:4444"), "example.org:443");
        conn.add_up(10);
        conn.add_down(20);
        // A stale socket file from a crashed run is replaced.
        std::fs::write(socket_path(&db), b"stale").unwrap();
        tokio::spawn(serve_control(Arc::clone(&st), socket_path(&db)));
        let sock = socket_path(&db);
        let rows = loop {
            let p = sock.clone();
            let dbp = db.clone();
            match tokio::task::spawn_blocking(move || {
                let _ = p;
                query_daemon(&dbp)
            })
            .await
            .unwrap()
            {
                Ok(Some((r, res))) => break (r, res),
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let (rows, res) = rows;
        assert!(res.is_some(), "resource line");
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].vless, rows[0].hy2), (1, 0));
        assert_eq!(rows[0].h24, (10, 20));
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------------------------
// `nexus stat <user>`: one user's traffic per day.

/// One calendar day (in the configured offset) of a user's traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayTraffic {
    /// Local day number (days since 1970-01-01 in the offset).
    pub day: i64,
    pub up: u64,
    pub down: u64,
}

/// Split the hourly buckets into calendar days for the configured UTC
/// offset, keeping the `days` days that end today. Days without traffic are
/// present with zeros. Oldest first.
pub fn daily(buckets: &[(u32, Pair)], now: u64, offset_min: i16, days: i64) -> Vec<DayTraffic> {
    let off = offset_min as i64 * 60;
    let today = (now as i64 + off).div_euclid(86400);
    let first = today - days + 1;
    let mut out: Vec<DayTraffic> = (first..=today)
        .map(|day| DayTraffic {
            day,
            ..Default::default()
        })
        .collect();
    for (hour, (up, down)) in buckets {
        let day = (*hour as i64 * 3600 + off).div_euclid(86400);
        if day >= first && day <= today {
            let e = &mut out[(day - first) as usize];
            e.up = e.up.saturating_add(*up);
            e.down = e.down.saturating_add(*down);
        }
    }
    out
}

/// `MM-DD` of a local day number.
fn month_day(day: i64) -> String {
    let full = crate::config::utc_minute(day.max(0) as u64 * 86400);
    full[5..10].to_string()
}

/// `+08:00` written as 「北京时间」 when it is the default, else `UTC+05:30`.
pub fn tz_label(offset_min: i16) -> String {
    if offset_min == crate::config::DEFAULT_TZ_OFFSET_MIN {
        "北京时间".to_string()
    } else {
        format!(" UTC{}", crate::config::format_tz_offset(offset_min))
    }
}

/// Inline bar of `v` against `max`, `width` columns of eighth-blocks.
fn bar(v: u64, max: u64, width: usize) -> String {
    const PARTS: [char; 7] = ['▏', '▎', '▍', '▌', '▋', '▊', '▉'];
    if max == 0 || v == 0 {
        return String::new();
    }
    let eighths = ((v as f64 / max as f64) * (width * 8) as f64).round() as usize;
    let eighths = eighths.clamp(1, width * 8);
    let (full, rem) = (eighths / 8, eighths % 8);
    let mut s: String = "█".repeat(full);
    if rem > 0 {
        s.push(PARTS[rem - 1]);
    }
    s
}

pub fn render_daily(user: &str, deleted: bool, days: &[DayTraffic], offset_min: i16) -> String {
    let title = format!(
        "{user}{}  最近 30 天每日流量（按{}，新的在上）",
        if deleted { "（已删除）" } else { "" },
        tz_label(offset_min)
    );
    let up: Vec<String> = days.iter().map(|d| human(d.up)).collect();
    let down: Vec<String> = days.iter().map(|d| human(d.down)).collect();
    let total: Vec<String> = days
        .iter()
        .map(|d| human(d.up.saturating_add(d.down)))
        .collect();
    let dates: Vec<String> = days.iter().map(|d| month_day(d.day)).collect();
    let mut sum = (0u64, 0u64);
    for d in days {
        sum.0 = sum.0.saturating_add(d.up);
        sum.1 = sum.1.saturating_add(d.down);
    }
    let max = days
        .iter()
        .map(|d| d.up.saturating_add(d.down))
        .max()
        .unwrap_or(0);
    let bars: Vec<String> = days
        .iter()
        .map(|d| bar(d.up.saturating_add(d.down), max, 20))
        .collect();
    let sum_total = human(sum.0.saturating_add(sum.1));
    let (sum_up, sum_down) = (human(sum.0), human(sum.1));
    let w = vec![
        col_width(&["日期", "30 天合计"], &dates),
        col_width(&["上行"], &up).max(dw(&human(sum.0))),
        col_width(&["下行"], &down).max(dw(&human(sum.1))),
        col_width(&["合计"], &total).max(dw(&sum_total)),
        bars.iter()
            .map(|b| dw(b))
            .max()
            .unwrap_or(0)
            .max(dw("比例")),
    ];
    let n = w.len();
    let header = vec![
        Cell::new("日期", Align::Left),
        Cell::new("上行", Align::Right),
        Cell::new("下行", Align::Right),
        Cell::new("合计", Align::Right),
        Cell::new("比例", Align::Left),
    ];
    let mut body: Vec<Vec<Cell>> = Vec::new();
    for i in (0..days.len()).rev() {
        body.push(vec![
            Cell::new(&dates[i], Align::Left),
            Cell::new(&up[i], Align::Right),
            Cell::new(&down[i], Align::Right),
            Cell::new(&total[i], Align::Right),
            Cell::new(&bars[i], Align::Left),
        ]);
    }
    let foot = vec![
        Cell::new("30 天合计", Align::Left),
        Cell::new(&sum_up, Align::Right),
        Cell::new(&sum_down, Align::Right),
        Cell::new(&sum_total, Align::Right),
        Cell::new("", Align::Left),
    ];
    let rules = 4;
    let table = Table {
        borders: simple_borders(n, rules),
        w,
        rows: vec![vec![header], body, vec![foot]],
    }
    .render();
    format!("{title}\n{table}")
}

pub fn cmd_user_stats(db: &Path, user: &str) -> Result<()> {
    let cfg = crate::config::Config::load(db).ok();
    let in_config = cfg
        .as_ref()
        .map(|c| c.users.iter().any(|u| u.name == user))
        .unwrap_or(false);
    let offset = cfg.as_ref().map(|c| c.tz_offset_min()).unwrap_or(8 * 60);
    // The daemon has the counters that are not flushed yet; without it the
    // traffic file is the source.
    let (hist, live) = match query_history(db)? {
        Some(h) => (h, true),
        None => (load_history(&traffic_path(db))?, false),
    };
    if !in_config && !hist.names().any(|n| n == user) {
        return Err(err!("没有这个用户：{user}"));
    }
    let now = crate::util::now_unix();
    let days = daily(&hist.buckets(user), now, offset, 30);
    print!("{}", render_daily(user, !in_config, &days, offset));
    if !live {
        println!(
            "  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端；守护进程未运行，只统计已落盘的流量"
        );
    } else {
        println!("  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端");
    }
    Ok(())
}

/// One local day of decoy-page traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecoyDay {
    /// Local day number, as in [`DayTraffic`].
    pub day: i64,
    pub vless: DecoyUse,
    pub hy2: DecoyUse,
}

/// The decoy buckets split into calendar days for the UTC offset, the last
/// `days` days ending today, oldest first, empty days present as zeros: the
/// same bucketing as [`daily`].
pub fn decoy_daily(h: &History, now: u64, offset_min: i16, days: i64) -> Vec<DecoyDay> {
    let off = offset_min as i64 * 60;
    let today = (now as i64 + off).div_euclid(86400);
    let first = today - days + 1;
    let mut out: Vec<DecoyDay> = (first..=today)
        .map(|day| DecoyDay {
            day,
            ..Default::default()
        })
        .collect();
    for kind in [DECOY_VLESS, DECOY_HY2] {
        for (hour, d) in h.decoy_buckets(kind) {
            let day = (hour as i64 * 3600 + off).div_euclid(86400);
            if day >= first && day <= today {
                let e = &mut out[(day - first) as usize];
                let t = if kind == DECOY_VLESS {
                    &mut e.vless
                } else {
                    &mut e.hy2
                };
                t.count = t.count.saturating_add(d.count);
                t.up = t.up.saturating_add(d.up);
                t.down = t.down.saturating_add(d.down);
            }
        }
    }
    out
}

/// `nexus stat --decoy`: per day, the hits and bytes of both decoy pages,
/// newest day on top, a 30-day total at the bottom.
pub fn render_decoy_daily(days: &[DecoyDay], offset_min: i16) -> String {
    let title = format!(
        "伪装页  最近 30 天每日访问（按{}，新的在上）",
        tz_label(offset_min)
    );
    let mut sum = DecoyDay::default();
    for d in days {
        for (t, x) in [(&mut sum.vless, &d.vless), (&mut sum.hy2, &d.hy2)] {
            t.count = t.count.saturating_add(x.count);
            t.up = t.up.saturating_add(x.up);
            t.down = t.down.saturating_add(x.down);
        }
    }
    let cells = |d: &DecoyDay| -> [String; 6] {
        [
            d.vless.count.to_string(),
            human(d.vless.up),
            human(d.vless.down),
            d.hy2.count.to_string(),
            human(d.hy2.up),
            human(d.hy2.down),
        ]
    };
    let dates: Vec<String> = days.iter().map(|d| month_day(d.day)).collect();
    let body_cells: Vec<[String; 6]> = days.iter().rev().map(cells).collect();
    let foot_cells = cells(&sum);
    let heads = ["次数", "上行", "下行", "次数", "上行", "下行"];
    let mut w = vec![col_width(&["日期", "30 天合计"], &dates)];
    for i in 0..6 {
        let mut col: Vec<String> = body_cells.iter().map(|c| c[i].clone()).collect();
        col.push(foot_cells[i].clone());
        w.push(col_width(&[heads[i]], &col));
    }
    let n = 7;
    let group = vec![
        Cell::new("日期", Align::Left),
        Cell::new("VLESS", Align::Center).span(3),
        Cell::new("Hy2", Align::Center).span(3),
    ];
    let mut sub = vec![Cell::new("", Align::Left)];
    for h in heads {
        sub.push(Cell::new(h, Align::Right));
    }
    let row = |label: &str, c: &[String; 6]| {
        let mut r = vec![Cell::new(label, Align::Left)];
        for v in c {
            r.push(Cell::new(v, Align::Right));
        }
        r
    };
    let body: Vec<Vec<Cell>> = (0..days.len())
        .map(|i| row(&dates[days.len() - 1 - i], &body_cells[i]))
        .collect();
    let foot = vec![row("30 天合计", &foot_cells)];
    // Same frame as the 流量 table: no line across the 日期 column in the
    // middle of the two-row header, groups split at the fourth column.
    let mut mid_seg = vec![true; n];
    mid_seg[0] = false;
    let mut top_down = outer_and(n, &[4]);
    top_down[1] = true;
    let mid_up = outer_and(n, &[1, 4]);
    let borders = vec![
        (all(n, false), top_down, vec![true; n]),
        (mid_up, all(n, true), mid_seg),
        (all(n, true), all(n, true), vec![true; n]),
        (all(n, true), all(n, true), vec![true; n]),
        (all(n, true), all(n, false), vec![true; n]),
    ];
    let table = Table {
        w,
        borders,
        rows: vec![vec![group], vec![sub], body, foot],
    }
    .render();
    format!("{title}\n{table}")
}

/// `nexus stat --decoy`. The daemon has the counters not flushed yet; without
/// it the traffic file is the source, as for `nexus stat USER`.
pub fn cmd_decoy_stats(db: &Path) -> Result<()> {
    let cfg = crate::config::Config::load(db).ok();
    let offset = cfg.as_ref().map(|c| c.tz_offset_min()).unwrap_or(8 * 60);
    let (hist, live) = match query_decoy_history(db)? {
        Some(h) => (h, true),
        None => (load_history(&traffic_path(db))?, false),
    };
    let days = decoy_daily(&hist, crate::util::now_unix(), offset, 30);
    print!("{}", render_decoy_daily(&days, offset));
    let note = "  伪装 = 没通过认证、被引到伪装页的访问，不计入用户；上行 = 客户端 → 服务器，下行 = 服务器 → 客户端";
    if live {
        println!("{note}");
    } else {
        println!("{note}；守护进程未运行，只统计已落盘的");
    }
    Ok(())
}

#[cfg(test)]
mod client_tests {
    use super::*;

    fn iu(vless: u32, hy2: u32, clients: u32) -> IpUse {
        IpUse {
            vless,
            hy2,
            clients,
        }
    }

    #[test]
    fn hy2_client_guard_counts_per_user_and_ip_and_releases() {
        let m = UserMeter::new("alice");
        let peer: SocketAddr = "203.0.113.5:4444".parse().unwrap();
        let g1 = m.open_hy2_client(peer);
        let g2 = m.open_hy2_client(peer);
        let (v, h, ips) = m.live();
        assert_eq!((v, h, m.hy2_clients()), (0, 0, 2));
        assert_eq!(ips, vec![("203.0.113.5".parse().unwrap(), iu(0, 0, 2))]);
        // A proxied stream of the same client adds to the IP count too.
        let c = m.open(Proto::Hy2, peer, "example.org:443");
        assert_eq!(
            m.live().2,
            vec![("203.0.113.5".parse().unwrap(), iu(0, 1, 2))]
        );
        drop(c);
        drop(g1);
        assert_eq!(m.hy2_clients(), 1);
        drop(g2);
        assert_eq!(m.hy2_clients(), 0);
        assert!(m.live().2.is_empty());
    }

    #[test]
    fn client_lines_roundtrip_and_do_not_change_the_u_lines() {
        let mut rows = vec![UserRow {
            name: "alice".into(),
            vless: 1,
            hy2: 2,
            ips: Vec::new(),
            hy2_clients: 3,
            h24: (0, 0),
            d30: (0, 0),
            current: true,
        }];
        let text = encode_reply(&rows, &Resources::default());
        assert!(text.contains("C\talice\t3\n"), "{text}");
        for l in text.lines().filter(|l| l.starts_with("U\t")) {
            assert_eq!(l.split('\t').count(), 10);
        }
        assert_eq!(parse_reply(&text).unwrap().0, rows);
        rows[0].hy2_clients = 0;
        // A daemon that sends no C line reads as 0 clients.
        let old = "NEXUS-STATS 1\nU\talice\t1\t1\t2\t-\t0\t0\t0\t0\n";
        assert_eq!(parse_reply(old).unwrap().0, rows);
    }
}

mod daily_tests {
    use super::*;

    const H: u64 = 3600;

    #[test]
    fn days_follow_the_offset_and_are_zero_when_empty() {
        // 2026-12-11 16:00 UTC = 2026-12-12 00:00 Beijing. A bucket from
        // nine hours earlier (07:00 UTC = 15:00 Beijing on the 11th) is on
        // the previous Beijing day, but on the same UTC and New York day.
        let now = 1_797_000_000 - (1_797_000_000 % 3600) + 2 * 3600;
        let hour = (now / H) as u32;
        let b = vec![
            (hour - 9, (100, 200)),
            (hour, (5, 7)),
            (hour - 24 * 40, (9, 9)), // older than 30 days: ignored
        ];
        let bj = daily(&b, now, 8 * 60, 30);
        assert_eq!(bj.len(), 30);
        assert_eq!((bj[29].up, bj[29].down), (5, 7), "today in Beijing");
        assert_eq!((bj[28].up, bj[28].down), (100, 200));
        let half = daily(&b, now, 5 * 60 + 30, 30);
        assert_eq!(
            (half[29].up, half[29].down),
            (105, 207),
            "21:30 on the 11th"
        );
        let utc = daily(&b, now, 0, 30);
        assert_eq!((utc[29].up, utc[29].down), (105, 207), "same UTC day");
        let ny = daily(&b, now, -5 * 60, 30);
        assert_eq!((ny[29].up, ny[29].down), (105, 207));
        // Newest last in the data, oldest first; zeros for empty days.
        assert!(bj.windows(2).all(|w| w[1].day == w[0].day + 1));
        assert_eq!((bj[0].up, bj[0].down), (0, 0));
    }

    #[test]
    fn history_reply_roundtrip() {
        let mut h = History::default();
        h.add("alice", 100, 1, 2);
        h.add("alice", 101, 3, 4);
        h.add("bob", 100, 5, 6);
        let text = encode_history(&h);
        assert_eq!(parse_history(&text).unwrap(), h);
        assert!(parse_history("ERR unknown command\n").is_err());
        assert!(parse_history("NEXUS-HISTORY 1\nB\t1\t2\t3\n").is_err());
    }

    #[test]
    fn daily_render_is_rectangular_and_newest_first() {
        let now = 1_797_000_000;
        let hour = (now / H) as u32;
        let days = daily(&[(hour, (1 << 20, 2 << 20))], now, 480, 30);
        let t = render_daily("alice", false, &days, 480);
        assert!(
            t.starts_with("alice  最近 30 天每日流量（按北京时间，新的在上）"),
            "{t}"
        );
        let first_day = t.lines().nth(4).unwrap();
        assert!(
            first_day.contains("3.0 MiB") && first_day.contains("█"),
            "{first_day}"
        );
        assert!(t.contains("30 天合计"), "{t}");
        let d = render_daily("gone", true, &days, -300);
        assert!(
            d.starts_with("gone（已删除）  最近 30 天每日流量（按 UTC-05:00"),
            "{d}"
        );
        assert_eq!(bar(0, 10, 20), "");
        assert_eq!(bar(10, 10, 20), "█".repeat(20));
        assert_eq!(bar(1, 1000, 20), "▏");
    }
}

#[cfg(test)]
mod end_by_tests {
    use super::*;

    #[test]
    fn first_end_wins_and_kinds_are_kept() {
        let m = UserMeter::new("t");
        let c = m.open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "o:443");
        assert_eq!(c.end_by(), EndBy::Unknown);
        c.end(EndBy::Client);
        c.end(EndBy::Origin);
        assert_eq!(c.end_by(), EndBy::Client);
        let c = m.open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "o:443");
        let e = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        c.end(EndBy::from_io(EndBy::OriginErr, &e));
        assert_eq!(c.end_by(), EndBy::OriginErr);
        assert_eq!(c.end.load(Ordering::Relaxed) >> 4, kind_id("reset"));
        // A TCP reset from a VLESS client is a client reset.
        let c = m.open(Proto::Vless, "127.0.0.1:1".parse().unwrap(), "o:443");
        c.end(EndBy::from_io(EndBy::ClientErr, &e));
        assert_eq!(c.end_by(), EndBy::ClientReset);
        // The crate error keeps only text; the kind is recovered from it.
        let ce: crate::error::Error = std::io::Error::from(std::io::ErrorKind::BrokenPipe).into();
        assert_eq!(
            EndBy::from_error(EndBy::OriginErr, &ce),
            (EndBy::OriginErr, "broken-pipe")
        );
        let ce: crate::error::Error =
            std::io::Error::from(std::io::ErrorKind::ConnectionReset).into();
        assert_eq!(
            EndBy::from_error(EndBy::ClientErr, &ce),
            (EndBy::ClientReset, "")
        );
    }

    #[test]
    fn end_names_are_short_ascii() {
        for b in [
            EndBy::Unknown,
            EndBy::Origin,
            EndBy::Client,
            EndBy::ClientReset,
            EndBy::QuicGone,
            EndBy::Idle,
            EndBy::OriginErr,
            EndBy::ClientErr,
            EndBy::Err,
        ] {
            assert!(b
                .name()
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c == b'-'));
        }
    }
}

#[cfg(test)]
mod decoy_tests {
    use super::*;

    const H: u64 = 3600;

    fn users() -> Vec<UserRow> {
        let row = |name: &str, h24: Pair, d30: Pair| UserRow {
            name: name.into(),
            current: true,
            vless: 0,
            hy2: 0,
            ips: Vec::new(),
            hy2_clients: 0,
            h24,
            d30,
        };
        vec![
            row("alice", (1024, 2048), (4096, 8192)),
            row("bob", (0, 0), (0, 0)),
        ]
    }

    fn du(count: u64, up: u64, down: u64) -> DecoyUse {
        DecoyUse { count, up, down }
    }

    /// The bytes 0.9.x wrote: version 1, users only.
    fn v1_file(users: &[(&str, &[(u32, u64, u64)])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(users.len() as u32).to_be_bytes());
        for (name, buckets) in users {
            body.push(name.len() as u8);
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&(buckets.len() as u32).to_be_bytes());
            for (h, u, d) in *buckets {
                body.extend_from_slice(&h.to_be_bytes());
                body.extend_from_slice(&u.to_be_bytes());
                body.extend_from_slice(&d.to_be_bytes());
            }
        }
        let sum = crypto::sha256(&body);
        let mut out = b"NXTR".to_vec();
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&sum[..16]);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn a_version_1_file_loads_with_empty_decoy_and_upgrades_on_write() {
        let v1 = v1_file(&[
            ("alice", &[(100, 1, 2), (101, 3, 4)]),
            ("bob", &[(100, 5, 6)]),
        ]);
        let h = History::decode(&v1).unwrap();
        assert_eq!(h.buckets("alice"), vec![(100, (1, 2)), (101, (3, 4))]);
        assert_eq!(h.buckets("bob"), vec![(100, (5, 6))]);
        assert!(h.decoy_buckets(DECOY_VLESS).is_empty());
        assert!(h.decoy_buckets(DECOY_HY2).is_empty());
        assert_eq!(h.decoy_windows(101), Default::default());
        // The next write is version 2 and keeps every user bucket.
        let v2 = h.encode();
        assert_eq!(&v2[4..6], &2u16.to_be_bytes());
        assert_eq!(History::decode(&v2).unwrap(), h);
        // Through the daemon's own load and flush.
        let dir = std::env::temp_dir().join(format!("nexus-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db.traffic");
        std::fs::write(&path, &v1).unwrap();
        let st = Stats::load(path.clone(), &["alice".to_string(), "bob".to_string()]);
        st.decoy_vless.add(10, 20);
        st.flush_now(101 * H);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[4..6], &2u16.to_be_bytes());
        let back = History::decode(&bytes).unwrap();
        assert_eq!(back.buckets("alice"), vec![(100, (1, 2)), (101, (3, 4))]);
        assert_eq!(back.decoy_buckets(DECOY_VLESS), vec![(101, du(1, 10, 20))]);
        assert!(!dir.join("nexus.db.traffic.bad").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_2_roundtrips_and_bad_files_are_refused() {
        let mut h = History::default();
        h.add("alice", 100, 1, 2);
        h.add_decoy(DECOY_VLESS, 100, du(3, 30, 300));
        h.add_decoy(DECOY_VLESS, 102, du(1, 1, 1));
        h.add_decoy(DECOY_HY2, 101, du(7, 70, 700));
        let bytes = h.encode();
        let back = History::decode(&bytes).unwrap();
        assert_eq!(back, h);
        assert_eq!(
            back.decoy_buckets(DECOY_VLESS),
            vec![(100, du(3, 30, 300)), (102, du(1, 1, 1))]
        );
        assert_eq!(back.decoy_buckets(DECOY_HY2), vec![(101, du(7, 70, 700))]);
        // Same hour twice adds up; an empty history still encodes as v2.
        let mut twice = History::default();
        twice.add_decoy(DECOY_HY2, 5, du(1, 2, 3));
        twice.add_decoy(DECOY_HY2, 5, du(1, 2, 3));
        assert_eq!(twice.decoy_buckets(DECOY_HY2), vec![(5, du(2, 4, 6))]);
        assert_eq!(&History::default().encode()[4..6], &2u16.to_be_bytes());
        // A version 3 file, a short body and trailing bytes are errors.
        let mut v3 = bytes.clone();
        v3[5] = 3;
        assert!(History::decode(&v3).is_err());
        let mut short = bytes.clone();
        short.truncate(short.len() - 8);
        assert!(History::decode(&short).is_err());
        let mut trail = h.clone().encode();
        let body_len = trail.len() - HEADER + 1;
        trail.push(0);
        trail[6..10].copy_from_slice(&(body_len as u32).to_be_bytes());
        let sum = crypto::sha256(&trail[HEADER..]);
        trail[10..26].copy_from_slice(&sum[..16]);
        assert!(History::decode(&trail).is_err());
        // A v2 body cut after the users section (a v1 body marked v2).
        let mut cut = v1_file(&[("alice", &[(1, 1, 1)])]);
        cut[5] = 2;
        assert!(History::decode(&cut).is_err());
    }

    #[test]
    fn decoy_buckets_older_than_thirty_days_are_pruned_with_the_users() {
        let now_hour = 1_000_000u32;
        let oldest = now_hour - (KEEP_HOURS - 1);
        let mut h = History::default();
        h.add("alice", oldest - 1, 1, 1);
        h.add_decoy(DECOY_VLESS, oldest - 1, du(1, 1, 1));
        h.add_decoy(DECOY_VLESS, oldest, du(2, 2, 2));
        h.add_decoy(DECOY_HY2, oldest - 5, du(9, 9, 9));
        h.add_decoy(DECOY_HY2, now_hour, du(4, 4, 4));
        assert!(h.prune(now_hour));
        assert_eq!(h.decoy_buckets(DECOY_VLESS), vec![(oldest, du(2, 2, 2))]);
        assert_eq!(h.decoy_buckets(DECOY_HY2), vec![(now_hour, du(4, 4, 4))]);
        assert!(h.names().next().is_none(), "the old user bucket went too");
        assert!(!h.prune(now_hour), "nothing left to drop");
        // Only decoy buckets are old: still a change.
        let mut d = History::default();
        d.add_decoy(DECOY_HY2, 1, du(1, 1, 1));
        assert!(d.prune(now_hour));
    }

    #[test]
    fn windows_sum_24h_and_30d_and_include_unflushed_counters() {
        let now = 1_797_000_000 / H * H + 5 * 60;
        let hour = (now / H) as u32;
        let mut h = History::default();
        h.add_decoy(DECOY_VLESS, hour - 24, du(100, 1000, 10_000)); // 25 h ago: 30 d only
        h.add_decoy(DECOY_VLESS, hour - 23, du(2, 20, 200)); // inside 24 h
        h.add_decoy(DECOY_VLESS, hour - (KEEP_HOURS - 1), du(5, 50, 500)); // the oldest kept
        h.add_decoy(DECOY_VLESS, hour - KEEP_HOURS, du(7, 7, 7)); // out
        h.add_decoy(DECOY_HY2, hour, du(1, 10, 100));
        let st = Stats::new(PathBuf::from("/nonexistent/x.traffic"), &[], h);
        // Live, not yet in any bucket.
        st.decoy_vless.add(3, 30);
        st.decoy_hy2.add(1, 1);
        {
            let mut g = st.decoy_hy2.begin();
            g.up = 4;
            g.down = 8;
        }
        let (v, y) = st.decoy_windows(now);
        assert_eq!(v.h24, du(3, 23, 230));
        assert_eq!(v.d30, du(108, 1073, 10_730));
        assert_eq!(y.h24, du(3, 15, 109));
        assert_eq!(y.d30, y.h24);
        // Rolled once: asking again does not count them twice.
        assert_eq!(st.decoy_windows(now), (v, y));
        assert_eq!(st.decoy_vless.load(), DecoyUse::default());
        // And the live counters land in the current hour's bucket.
        let hist = st.history(now);
        assert_eq!(
            hist.decoy_buckets(DECOY_VLESS).last(),
            Some(&(hour, du(1, 3, 30)))
        );
    }

    #[test]
    fn reply_carries_the_windows_and_old_lines_are_ignored() {
        let res = Resources {
            decoy: Some(example_decoy_pair()),
            ceiling: 1,
            ..Resources::default()
        };
        let text = encode_reply(&users(), &res);
        assert!(
            text.contains("\nE\t0\t14\t6144\t40960\t212\t93184\t1310720\n"),
            "{text}"
        );
        assert!(text.contains("\nE\t1\t3\t480\t1650\t0\t0\t0\n"), "{text}");
        let (_, got) = parse_reply(&text).unwrap();
        assert_eq!(got.unwrap().decoy, Some(example_decoy_pair()));
        // 0.9.x sent a since-start `D` line: no decoy rows, no error.
        let old = "NEXUS-STATS 1\nR\t-\t1\t0\t0\t0\t0\t0\t0\t-\nD\t12\t1\t2\t3\t4\t5\n";
        assert_eq!(parse_reply(old).unwrap().1.unwrap().decoy, None);
        // A daemon without any decoy line (0.8.x and older) likewise.
        let none: String = text
            .lines()
            .filter(|l| !l.starts_with("E\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(parse_reply(&none).unwrap().1.unwrap().decoy, None);
    }

    fn example_decoy_pair() -> (DecoyWin, DecoyWin) {
        (
            DecoyWin {
                h24: du(14, 6144, 40960),
                d30: du(212, 93184, 1_310_720),
            },
            DecoyWin {
                h24: du(3, 480, 1650),
                d30: du(0, 0, 0),
            },
        )
    }

    #[test]
    fn decoy_history_reply_roundtrip_leaves_the_user_history_reply_alone() {
        let mut h = History::default();
        h.add("alice", 100, 1, 2);
        h.add_decoy(DECOY_VLESS, 100, du(3, 30, 300));
        h.add_decoy(DECOY_HY2, 99, du(1, 2, 3));
        let text = encode_decoy_history(&h);
        let got = parse_decoy_history(&text).unwrap();
        assert_eq!(got.decoy_buckets(DECOY_VLESS), h.decoy_buckets(DECOY_VLESS));
        assert_eq!(got.decoy_buckets(DECOY_HY2), h.decoy_buckets(DECOY_HY2));
        assert!(got.names().next().is_none());
        assert!(parse_decoy_history("ERR unknown command\n").is_err());
        assert!(parse_decoy_history("NEXUS-DECOY 1\nB\t2\t1\t1\t1\t1\n").is_err());
        assert!(parse_decoy_history("NEXUS-DECOY 1\nB\t0\t1\t1\n").is_err());
        // The history an older CLI reads is exactly what it was.
        assert_eq!(
            encode_history(&h),
            "NEXUS-HISTORY 1\nD\talice\nB\t100\t1\t2\n"
        );
    }

    #[tokio::test]
    async fn control_socket_serves_decoy_windows_and_history() {
        let dir = std::env::temp_dir().join(format!("nexus-decoyctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("nexus.db");
        let now = crate::util::now_unix();
        let hour = (now / H) as u32;
        let mut hist = History::default();
        hist.add_decoy(DECOY_HY2, hour - 30, du(5, 50, 500));
        let st = Arc::new(Stats::new(traffic_path(&db), &[], hist));
        st.decoy_vless.add(11, 22); // not flushed yet
        tokio::spawn(serve_control(Arc::clone(&st), socket_path(&db)));
        let dbp = db.clone();
        let (res, dh) = loop {
            let d = dbp.clone();
            let r = tokio::task::spawn_blocking(move || {
                Ok::<_, crate::error::Error>((query_daemon(&d)?, query_decoy_history(&d)?))
            })
            .await
            .unwrap();
            match r {
                Ok((Some((_, res)), Some(dh))) => break (res.unwrap(), dh),
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let (v, y) = res.decoy.unwrap();
        assert_eq!(v.h24, du(1, 11, 22), "the live counter is in the reply");
        assert_eq!(y.h24, DecoyUse::default());
        assert_eq!(y.d30, du(5, 50, 500));
        assert_eq!(
            dh.decoy_buckets(DECOY_HY2),
            vec![(hour - 30, du(5, 50, 500))]
        );
        assert_eq!(dh.decoy_buckets(DECOY_VLESS), vec![(hour, du(1, 11, 22))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_traffic_table_fills_both_windows_and_lines_up() {
        let (v, y) = example_decoy_pair();
        let t = traffic_table(&users(), Some(&(v, y)));
        let widths: Vec<usize> = t.lines().filter(|l| !l.is_empty()).map(dw).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{t}");
        let vl = t.lines().find(|l| l.contains("伪装 VLESS")).unwrap();
        let hl = t.lines().find(|l| l.contains("伪装 Hy2")).unwrap();
        assert!(
            vl.contains("46.0 KiB (14次)") && vl.contains("1.3 MiB (212次)"),
            "{t}"
        );
        assert!(
            hl.contains("2.1 KiB (3次)") && hl.contains("0 B (0次)"),
            "{t}"
        );
        // No count in the label cell, and the old since-start wording is gone.
        assert!(vl.starts_with("│ 伪装 VLESS │"), "{t}");
        let cert = CertView::default();
        let live = render_with(&users(), true, None, &cert, Some(&(v, y)));
        assert!(!live.contains("自守护进程启动"), "{live}");
        // Same count in both windows: the compact cell shows twice.
        let same = (
            DecoyWin {
                h24: du(14, 6144, 40960),
                d30: du(14, 6144, 40960),
            },
            DecoyWin::default(),
        );
        let t2 = traffic_table(&users(), Some(&same));
        assert_eq!(t2.matches("46.0 KiB (14次)").count(), 2, "{t2}");
        // Decoy bytes never reach a user row or a total.
        let without = traffic_table(&users(), None);
        for name in ["alice", "bob"] {
            let a = t.lines().find(|l| l.contains(name)).unwrap();
            let b = without.lines().find(|l| l.contains(name)).unwrap();
            let cells = |l: &str| {
                l.split('│')
                    .map(|c| c.trim().to_string())
                    .collect::<Vec<_>>()
            };
            assert_eq!(cells(a)[1..8], cells(b)[1..8], "{name}");
        }
        assert!(!without.contains("伪装"));
        let rule = t.lines().position(|l| l.contains("伪装 VLESS")).unwrap() - 1;
        assert!(t.lines().nth(rule).unwrap().starts_with('├'), "{t}");
    }

    #[test]
    fn stat_shows_decoy_rows_with_the_daemon_from_its_reply_and_without_it_from_the_file() {
        let cert = CertView::default();
        let res = Resources {
            decoy: Some(example_decoy_pair()),
            ..Resources::default()
        };
        let live = render(&users(), true, Some(&res), &cert);
        assert!(live.contains("46.0 KiB (14次)"), "{live}");
        // An older daemon sends nothing: no rows.
        let old = render(&users(), true, Some(&Resources::default()), &cert);
        assert!(!old.contains("伪装"), "{old}");
        // The daemon is down: the file's windows, zeros for a v1 file.
        let now_hour = (crate::util::now_unix() / H) as u32;
        let mut h = History::default();
        h.add_decoy(DECOY_HY2, now_hour, du(2, 3, 4));
        let off = render_with(
            &users(),
            false,
            None,
            &cert,
            Some(&h.decoy_windows(now_hour)),
        );
        assert!(off.contains("7 B (2次)"), "{off}");
        assert!(
            off.contains("伪装 VLESS") && off.contains("0 B (0次)"),
            "{off}"
        );
        assert!(!off.contains("连接"), "no connections table offline");
    }

    #[test]
    fn decoy_days_follow_the_offset_like_user_days() {
        let now = 1_797_000_000 - (1_797_000_000 % H) + 2 * H;
        let hour = (now / H) as u32;
        let mut h = History::default();
        h.add_decoy(DECOY_VLESS, hour - 9, du(1, 10, 20));
        h.add_decoy(DECOY_VLESS, hour, du(2, 1, 1));
        h.add_decoy(DECOY_HY2, hour, du(4, 5, 6));
        h.add_decoy(DECOY_HY2, hour - 24 * 40, du(9, 9, 9));
        let bj = decoy_daily(&h, now, 8 * 60, 30);
        assert_eq!(bj.len(), 30);
        assert_eq!(bj[29].vless, du(2, 1, 1));
        assert_eq!(bj[28].vless, du(1, 10, 20));
        assert_eq!(bj[29].hy2, du(4, 5, 6));
        assert_eq!(
            bj[0],
            DecoyDay {
                day: bj[0].day,
                ..Default::default()
            }
        );
        let utc = decoy_daily(&h, now, 0, 30);
        assert_eq!(utc[29].vless, du(3, 11, 21));
        assert!(bj.windows(2).all(|w| w[1].day == w[0].day + 1));
    }

    #[test]
    fn the_decoy_daily_table_is_rectangular_newest_first_with_a_total() {
        let now = 1_797_000_000;
        let hour = (now / H) as u32;
        let mut h = History::default();
        h.add_decoy(DECOY_VLESS, hour, du(14, 6144, 40960));
        h.add_decoy(DECOY_VLESS, hour - 30, du(1, 100, 200));
        h.add_decoy(DECOY_HY2, hour - 30, du(120, 1 << 20, 3 << 20));
        let days = decoy_daily(&h, now, 480, 30);
        let t = render_decoy_daily(&days, 480);
        assert!(
            t.starts_with("伪装页  最近 30 天每日访问（按北京时间，新的在上）\n"),
            "{t}"
        );
        let table: Vec<&str> = t.lines().skip(1).collect();
        let widths: Vec<usize> = table.iter().map(|l| dw(l)).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{t}");
        assert!(widths[0] <= 80, "fits a terminal: {}\n{t}", widths[0]);
        assert!(
            table[1].contains("日期") && table[1].contains("VLESS") && table[1].contains("Hy2"),
            "{t}"
        );
        assert!(
            table[3].contains("次数") && table[3].contains("上行") && table[3].contains("下行"),
            "{t}"
        );
        // 30 days, newest first, then the total.
        let rows: Vec<&&str> = table
            .iter()
            .filter(|l| l.contains("KiB") || l.contains(" B "))
            .collect();
        assert_eq!(rows.len(), 30 + 1, "{t}");
        assert!(
            rows[0].contains("14") && rows[0].contains("40.0 KiB"),
            "{t}"
        );
        let total = table.iter().rev().nth(1).unwrap();
        assert!(total.contains("30 天合计"), "{t}");
        assert!(
            total.contains("15")
                && total.contains("120")
                && total.contains("1.0 MiB")
                && total.contains("3.0 MiB"),
            "{t}"
        );
        let rules = table.iter().filter(|l| l.starts_with('├')).count();
        assert_eq!(rules, 2, "{t}");
        // A quiet month is all zeros, not an error.
        let empty = render_decoy_daily(&decoy_daily(&History::default(), now, 480, 30), 480);
        assert!(empty.contains("0 B"), "{empty}");
    }
}
