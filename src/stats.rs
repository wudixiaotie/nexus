//! Per-user accounting: access log lines, live connection counts, hourly
//! traffic buckets, and the local control socket `nexus stats` asks.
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
//! ```
//! Up is client → server, down is server → client, counted on the payload
//! (after Reality/QUIC framing and Vision padding).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::{crypto, Result};

const MAGIC: &[u8; 4] = b"NXTR";
const VERSION: u16 = 1;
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    users: BTreeMap<String, BTreeMap<u32, Pair>>,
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

    /// Drop buckets older than 30 days. True if anything was removed.
    pub fn prune(&mut self, now_hour: u32) -> bool {
        let oldest = now_hour.saturating_sub(KEEP_HOURS - 1);
        let mut changed = false;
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
        if version != VERSION {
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
pub struct UserMeter {
    pub name: String,
    up: AtomicU64,
    down: AtomicU64,
    vless: AtomicU32,
    hy2: AtomicU32,
    ips: Mutex<HashMap<IpAddr, u32>>,
}

impl UserMeter {
    pub fn new(name: &str) -> Arc<Self> {
        Arc::new(UserMeter {
            name: name.to_string(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            vless: AtomicU32::new(0),
            hy2: AtomicU32::new(0),
            ips: Mutex::new(HashMap::new()),
        })
    }

    /// Count a proxied connection or stream and write the access log line.
    /// The returned guard keeps the counts until it is dropped.
    pub fn open(self: &Arc<Self>, proto: Proto, peer: SocketAddr, target: &str) -> Conn {
        self.open_kex(proto, peer, target, "")
    }

    /// [`UserMeter::open`] with the TLS key exchange group in the log line
    /// (VLESS: one TLS connection per proxied connection).
    pub fn open_kex(
        self: &Arc<Self>,
        proto: Proto,
        peer: SocketAddr,
        target: &str,
        kex: &str,
    ) -> Conn {
        let counter = if proto == Proto::Vless {
            &self.vless
        } else {
            &self.hy2
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let ip = peer.ip().to_canonical();
        *self
            .ips
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(ip)
            .or_insert(0) += 1;
        let conn = Conn {
            meter: Arc::clone(self),
            proto,
            peer,
            target: clean(target),
            start: Instant::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        };
        if kex.is_empty() {
            ::log::info!(
                "conn open proto={} user={} src={} dst={}",
                proto.as_str(),
                self.name,
                peer,
                conn.target
            );
        } else {
            ::log::info!(
                "conn open proto={} user={} src={} dst={} kex={kex}",
                proto.as_str(),
                self.name,
                peer,
                conn.target
            );
        }
        conn
    }

    /// An authenticated user's connection that could not be opened.
    pub fn failed(&self, proto: Proto, peer: SocketAddr, target: &str, why: &str) {
        ::log::info!(
            "conn fail proto={} user={} src={} dst={} err={}",
            proto.as_str(),
            self.name,
            peer,
            clean(target),
            why.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        );
    }

    fn live(&self) -> (u32, u32, Vec<(IpAddr, u32)>) {
        let mut ips: Vec<(IpAddr, u32)> = self
            .ips
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(a, n)| (*a, *n))
            .collect();
        ips.sort();
        (
            self.vless.load(Ordering::Relaxed),
            self.hy2.load(Ordering::Relaxed),
            ips,
        )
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
}

impl Conn {
    /// Client → server payload bytes.
    pub fn add_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.up.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Server → client payload bytes.
    pub fn add_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
        self.meter.down.fetch_add(n as u64, Ordering::Relaxed);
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
            *n -= 1;
            if *n == 0 {
                ips.remove(&ip);
            }
        }
        drop(ips);
        ::log::info!(
            "conn close proto={} user={} src={} dst={} dur={:.1}s up={} down={}",
            self.proto.as_str(),
            self.meter.name,
            self.peer,
            self.target,
            self.start.elapsed().as_secs_f64(),
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed)
        );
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

/// One user as `nexus stats` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRow {
    pub name: String,
    pub vless: u32,
    pub hy2: u32,
    pub ips: Vec<(IpAddr, u32)>,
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
}

impl Stats {
    pub fn new(path: PathBuf, users: &[String], hist: History) -> Self {
        Stats {
            meters: users.iter().map(|n| UserMeter::new(n)).collect(),
            hist: Mutex::new(hist),
            path,
            dirty: AtomicBool::new(false),
        }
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

    /// Roll and write synchronously (shutdown).
    pub fn flush_now(&self, now: u64) {
        if let Some(b) = self.pending(now) {
            self.write(&b);
        }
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
// Control socket protocol. Request: `stats\n`. Reply: a header line, then
// one tab-separated line per user. Nothing secret crosses it.

pub fn encode_reply(rows: &[UserRow]) -> String {
    let mut s = String::from("NEXUS-STATS 1\n");
    for r in rows {
        let ips = if r.ips.is_empty() {
            "-".to_string()
        } else {
            r.ips
                .iter()
                .map(|(a, n)| format!("{a}={n}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        s.push_str(&format!(
            "U\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.name, r.current as u8, r.vless, r.hy2, ips, r.h24.0, r.h24.1, r.d30.0, r.d30.1
        ));
    }
    s
}

pub fn parse_reply(text: &str) -> Result<Vec<UserRow>> {
    let mut lines = text.lines();
    if lines.next() != Some("NEXUS-STATS 1") {
        return Err(err!("unexpected reply from the control socket"));
    }
    let mut rows = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 10 || f[0] != "U" {
            return Err(err!("bad stats line"));
        }
        let num = |s: &str| s.parse::<u64>().map_err(|_| err!("bad number in stats"));
        let mut ips = Vec::new();
        if f[5] != "-" {
            for part in f[5].split(',') {
                let (a, n) = part.split_once('=').ok_or_else(|| err!("bad ip entry"))?;
                ips.push((
                    a.parse::<IpAddr>().map_err(|_| err!("bad ip in stats"))?,
                    n.parse::<u32>().map_err(|_| err!("bad count in stats"))?,
                ));
            }
        }
        rows.push(UserRow {
            name: f[1].to_string(),
            current: f[2] == "1",
            vless: num(f[3])? as u32,
            hy2: num(f[4])? as u32,
            ips,
            h24: (num(f[6])?, num(f[7])?),
            d30: (num(f[8])?, num(f[9])?),
        });
    }
    Ok(rows)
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
                "control socket {}: {e}; `nexus stats` cannot see live state",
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
                encode_reply(&stats.snapshot(crate::util::now_unix()))
            } else {
                "ERR unknown command\n".to_string()
            };
            let _ =
                tokio::time::timeout(Duration::from_secs(2), w.write_all(reply.as_bytes())).await;
        });
    }
}

/// CLI side. `Ok(None)` when no daemon is listening.
pub fn query_daemon(db: &Path) -> Result<Option<Vec<UserRow>>> {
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
    s.write_all(b"stats\n")?;
    let mut text = String::new();
    s.take(MAX_REPLY).read_to_string(&mut text)?;
    parse_reply(&text).map(Some)
}

// ---------------------------------------------------------------------------
// `nexus stats`.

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
    let rows = match &live {
        Some(r) => r.clone(),
        None => offline_rows(db)?,
    };
    print!("{}", render(&rows, live.is_some()));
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
            current,
        })
        .collect())
}

fn right(s: &str, w: usize) -> String {
    format!(
        "{}{s}",
        " ".repeat(w.saturating_sub(crate::config::width(s)))
    )
}

fn left(s: &str, w: usize) -> String {
    crate::config::pad(s, w)
}

pub fn render(rows: &[UserRow], daemon: bool) -> String {
    let mut out = String::new();
    out.push_str("守护进程\n");
    if daemon {
        let online = rows.iter().filter(|r| r.online()).count();
        out.push_str(&format!(
            "  状态  运行中；在线用户 {online} / {}（在线 = 至少有一个活动的代理连接）\n",
            rows.iter().filter(|r| r.current).count()
        ));
    } else {
        out.push_str("  状态  未运行：无法查询在线与连接数，下面只有已落盘的历史流量\n");
    }

    let nw = rows
        .iter()
        .map(|r| crate::config::width(&display_name(r)))
        .max()
        .unwrap_or(4)
        .max(4);

    if daemon {
        out.push_str("\n在线与连接（当前；Hy2 含 UDP 会话）\n");
        out.push_str(&format!(
            "  {}  {}  {}  {}  {}\n",
            left("名字", nw),
            left("在线", 4),
            right("VLESS", 5),
            right("Hy2", 5),
            "来源 IP（连接数）"
        ));
        for r in rows {
            let line = format!(
                "  {}  {}  {}  {}  {}",
                left(&display_name(r), nw),
                left(if r.online() { "是" } else { "否" }, 4),
                right(&r.vless.to_string(), 5),
                right(&r.hy2.to_string(), 5),
                ip_list(r)
            );
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }

    out.push_str("\n流量（按整点小时累计：24 小时 = 最近 24 个整点桶，30 天 = 最近 720 个；上行 = 客户端 → 服务器）\n");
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
    let heads = ["上行", "下行", "合计", "上行", "下行", "合计"];
    let mut w = [0usize; 6];
    for i in 0..6 {
        w[i] = cells
            .iter()
            .map(|c| c[i].len())
            .max()
            .unwrap_or(0)
            .max(crate::config::width(heads[i]));
    }
    let mut head = format!("  {}", left("名字", nw));
    let mut group = format!("  {}", left("", nw));
    for i in 0..6 {
        head.push_str(&format!("  {}", right(heads[i], w[i])));
        if i == 0 {
            group.push_str(&format!(
                "  {}",
                left("最近 24 小时", w[0] + w[1] + w[2] + 4)
            ));
        }
        if i == 3 {
            group.push_str(&format!("  {}", left("最近 30 天", w[3] + w[4] + w[5] + 4)));
        }
    }
    out.push_str(group.trim_end());
    out.push('\n');
    out.push_str(head.trim_end());
    out.push('\n');
    for (r, c) in rows.iter().zip(&cells) {
        let mut line = format!("  {}", left(&display_name(r), nw));
        for i in 0..6 {
            line.push_str(&format!("  {}", right(&c[i], w[i])));
        }
        out.push_str(&line);
        out.push('\n');
    }
    if rows.is_empty() {
        out.push_str("  还没有用户（nexus config add user <名字>）\n");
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

fn ip_list(r: &UserRow) -> String {
    r.ips
        .iter()
        .map(|(a, n)| format!("{a}×{n}"))
        .collect::<Vec<_>>()
        .join("  ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3600;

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
                ("203.0.113.5".parse().unwrap(), 2),
                ("2001:db8::7".parse().unwrap(), 2)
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
        assert_eq!(ips, vec![("192.0.2.7".parse().unwrap(), 1)]);
    }

    #[test]
    fn log_target_is_one_clean_token() {
        assert_eq!(target("example.com", 443), "example.com:443");
        assert_eq!(target("2001:db8::1", 80), "[2001:db8::1]:80");
        assert_eq!(clean("a b\nc\u{7}d"), "a_b_c_d");
        assert_eq!(clean(&"x".repeat(1000)).len(), 255);
    }

    #[test]
    fn reply_roundtrip() {
        let rows = vec![
            UserRow {
                name: "alice".into(),
                vless: 3,
                hy2: 1,
                ips: vec![("203.0.113.5".parse().unwrap(), 4)],
                h24: (1, 2),
                d30: (3, 4),
                current: true,
            },
            UserRow {
                name: "gone".into(),
                vless: 0,
                hy2: 0,
                ips: vec![],
                h24: (0, 0),
                d30: (u64::MAX, 5),
                current: false,
            },
        ];
        assert_eq!(parse_reply(&encode_reply(&rows)).unwrap(), rows);
        assert!(parse_reply("nope\n").is_err());
        assert!(parse_reply("NEXUS-STATS 1\nU\tonly\n").is_err());
        assert_eq!(parse_reply("NEXUS-STATS 1\n").unwrap(), vec![]);
    }

    fn sample() -> Vec<UserRow> {
        vec![
            UserRow {
                name: "alice".into(),
                vless: 3,
                hy2: 1,
                ips: vec![("203.0.113.5".parse().unwrap(), 4)],
                h24: (5 << 20, 300 << 20),
                d30: (2 << 30, 40 << 30),
                current: true,
            },
            UserRow {
                name: "bob".into(),
                vless: 0,
                hy2: 0,
                ips: vec![],
                h24: (0, 0),
                d30: (1024, 2048),
                current: true,
            },
        ]
    }

    #[test]
    fn render_online_view() {
        let t = render(&sample(), true);
        assert!(t.contains("运行中；在线用户 1 / 2"), "{t}");
        assert!(t.contains("alice") && t.contains("203.0.113.5×4"));
        assert!(t.contains("300.0 MiB") && t.contains("40.0 GiB") && t.contains("42.0 GiB"));
        assert!(t.contains("最近 24 小时") && t.contains("最近 30 天"));
        let alice = t.lines().find(|l| l.contains("203.0.113.5")).unwrap();
        assert!(alice.contains("是"), "{alice}");
        let bob = t
            .lines()
            .find(|l| l.trim_start().starts_with("bob") && l.contains("否"))
            .unwrap();
        assert!(bob.trim_end().ends_with('0'), "{bob}");
        for secret in ["vless://", "hy2://", "password", "uuid"] {
            assert!(!t.to_lowercase().contains(secret));
        }
    }

    #[test]
    fn render_without_daemon_says_so_and_has_no_live_columns() {
        let t = render(&sample(), false);
        assert!(t.contains("未运行"), "{t}");
        assert!(!t.contains("来源 IP"));
        assert!(t.contains("40.0 GiB"));
        let none = render(&[], true);
        assert!(none.contains("还没有用户"));
    }

    #[test]
    fn render_aligns_columns_with_cjk_names() {
        let mut rows = sample();
        rows[1].current = false; // "bob（已删除）"
        let t = render(&rows, true);
        let traffic: Vec<&str> = t
            .lines()
            .skip_while(|l| !l.starts_with("流量"))
            .skip(3)
            .collect();
        assert_eq!(traffic.len(), 2);
        let w: Vec<usize> = traffic.iter().map(|l| crate::config::width(l)).collect();
        assert_eq!(w[0], w[1], "{traffic:?}");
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
                Ok(Some(r)) => break r,
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].vless, rows[0].hy2), (1, 0));
        assert_eq!(rows[0].h24, (10, 20));
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
