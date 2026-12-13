//! UDP stub resolver.
//!
//! Reads `/etc/resolv.conf`, asks for A and AAAA in parallel, and caches 256
//! names with TTL capped at 10 seconds (5 s for empty answers). Each query
//! uses its own random-port socket. Lookups never touch Tokio's blocking pool.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::OnceCell;
use tokio::time::timeout;

use crate::util::{self};
use crate::Result;

/// Addresses listed for `host` in `/etc/hosts`. A stub that skipped this
/// file would send ACME and the domain blacklist at the public DNS for names
/// that only exist locally.
fn read_hosts(host: &str) -> Option<Vec<IpAddr>> {
    let text = hosts_text()?;
    let ips = hosts_in(&text, host);
    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

/// /etc/hosts, read once and again only when its mtime or size changes
/// (L6), instead of on every lookup.
fn hosts_text() -> Option<std::sync::Arc<String>> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Key = (std::time::SystemTime, u64);
    static CACHE: OnceLock<Mutex<Option<(Key, Arc<String>)>>> = OnceLock::new();
    let meta = std::fs::metadata("/etc/hosts").ok()?;
    let key = (meta.modified().ok()?, meta.len());
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((k, text)) = g.as_ref() {
        if *k == key {
            return Some(Arc::clone(text));
        }
    }
    let text = Arc::new(std::fs::read_to_string("/etc/hosts").ok()?);
    *g = Some((key, Arc::clone(&text)));
    Some(text)
}

fn hosts_in(text: &str, host: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        if parts.any(|name| name.eq_ignore_ascii_case(host)) {
            out.push(ip);
        }
    }
    out
}

const CACHE_CAP: usize = 256;
const TTL_CAP: u64 = 10;
/// NXDOMAIN and empty answers are cached briefly so a client hammering a
/// dead name does not turn into one upstream query per request.
const NEG_TTL: u64 = 5;
/// Per-server wait. glibc's default is 5 s with 2 attempts; a proxy needs
/// to fail over sooner.
const SERVER_TIMEOUT: Duration = Duration::from_secs(2);

type Answer = std::result::Result<Vec<IpAddr>, String>;

struct Entry {
    addrs: Vec<IpAddr>,
    exp: Instant,
}

pub struct Resolver {
    servers: Servers,
    cache: Mutex<HashMap<(String, u16), Entry>>,
    /// Identical concurrent lookups share one query.
    inflight: Mutex<HashMap<(String, u16), Arc<OnceCell<Answer>>>>,
}

/// Where the name servers come from.
enum Servers {
    /// Given by the caller (tests).
    Fixed(Arc<Vec<SocketAddr>>),
    /// A resolv.conf, read again whenever its mtime or size changes (a DHCP
    /// renewal or systemd-resolved rewriting it), like `/etc/hosts`.
    File {
        path: std::path::PathBuf,
        seen: Mutex<Option<(FileKey, Arc<Vec<SocketAddr>>)>>,
    },
}

type FileKey = (Option<std::time::SystemTime>, u64);

/// Used when resolv.conf is missing or names no server.
fn fallback_servers() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
        SocketAddr::from((Ipv4Addr::new(9, 9, 9, 9), 53)),
    ]
}

impl Servers {
    fn current(&self) -> Arc<Vec<SocketAddr>> {
        match self {
            Servers::Fixed(v) => Arc::clone(v),
            Servers::File { path, seen } => {
                let key: FileKey = match std::fs::metadata(path) {
                    Ok(m) => (m.modified().ok(), m.len()),
                    Err(_) => (None, u64::MAX),
                };
                let mut g = seen.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((k, v)) = g.as_ref() {
                    if *k == key {
                        return Arc::clone(v);
                    }
                }
                let servers = std::fs::read_to_string(path)
                    .ok()
                    .and_then(|t| parse_resolv(&t))
                    .unwrap_or_else(fallback_servers);
                if g.is_some() {
                    ::log::info!("{} changed; dns servers {:?}", path.display(), servers);
                }
                let servers = Arc::new(servers);
                *g = Some((key, Arc::clone(&servers)));
                servers
            }
        }
    }
}

impl Resolver {
    pub fn from_system() -> Self {
        Self::from_resolv_file("/etc/resolv.conf")
    }

    /// Name servers from `path`, reloaded when the file changes.
    pub fn from_resolv_file(path: impl Into<std::path::PathBuf>) -> Self {
        Self::with(Servers::File {
            path: path.into(),
            seen: Mutex::new(None),
        })
    }

    pub fn with_servers(servers: Vec<SocketAddr>) -> Self {
        Self::with(Servers::Fixed(Arc::new(servers)))
    }

    fn with(servers: Servers) -> Self {
        Resolver {
            servers,
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        if let Some(ips) = read_hosts(host) {
            return Ok(ips);
        }
        // A and AAAA in parallel, like Go's resolver and glibc's
        // single-request default.
        let (v4, v6) = tokio::join!(self.lookup_type(host, 1), self.lookup_type(host, 28));
        let mut out = Vec::new();
        let mut first_err = None;
        for r in [v4, v6] {
            match r {
                Ok(v) => out.extend(v),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if out.is_empty() {
            return Err(first_err.unwrap_or_else(|| err!("dns: no address for {host}")));
        }
        Ok(out)
    }

    async fn lookup_type(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let key = (host.to_ascii_lowercase(), qtype);
        if let Some(addrs) = self.cached(&key) {
            return Ok(addrs);
        }
        let cell = {
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(map.entry(key.clone()).or_default())
        };
        let ans = cell
            .get_or_init(|| async {
                let r = self.query(&key.0, qtype).await.map_err(|e| e.to_string());
                if let Ok(addrs) = &r {
                    self.store(&key, addrs);
                }
                self.inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                r
            })
            .await
            .clone();
        ans.map_err(|e| err!("{e}"))
    }

    fn cached(&self, key: &(String, u16)) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(key)
            .filter(|e| e.exp > Instant::now())
            .map(|e| e.addrs.clone())
    }

    fn store(&self, key: &(String, u16), addrs: &[IpAddr]) {
        let ttl = if addrs.is_empty() { NEG_TTL } else { TTL_CAP };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHE_CAP {
            cache.retain(|_, e| e.exp > Instant::now());
        }
        if cache.len() >= CACHE_CAP {
            if let Some(k) = cache.keys().next().cloned() {
                cache.remove(&k);
            }
        }
        cache.insert(
            key.clone(),
            Entry {
                addrs: addrs.to_vec(),
                exp: Instant::now() + Duration::from_secs(ttl),
            },
        );
    }

    /// One query per call on its own random-port socket, connected to the
    /// server so the kernel drops datagrams from any other source. Replies
    /// with the wrong ID or question are ignored and the read continues
    /// until the deadline, as in Go's dnsPacketRoundTrip.
    async fn query(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let mut last = err!("dns: no server");
        let servers = self.servers.current();
        for server in servers.iter() {
            let id = u16::from_be_bytes(util::random::<2>());
            let pkt = build_query(id, host, qtype)?;
            match timeout(SERVER_TIMEOUT, exchange(*server, &pkt, id, qtype)).await {
                Ok(Ok(v)) => return Ok(v),
                Ok(Err(e)) => last = e,
                Err(_) => last = err!("dns timeout"),
            }
        }
        Err(last)
    }
}

async fn exchange(server: SocketAddr, pkt: &[u8], id: u16, qtype: u16) -> Result<Vec<IpAddr>> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(pkt).await?;
    let mut buf = [0u8; 1500];
    loop {
        let n = sock.recv(&mut buf).await?;
        let resp = &buf[..n];
        if !same_question(pkt, resp) {
            continue;
        }
        match parse_response(resp, id, qtype) {
            Err(e) if e.to_string().contains("id mismatch") => continue,
            r => return r,
        }
    }
}

/// The reply is a response (QR set) echoing our question section.
fn same_question(query: &[u8], resp: &[u8]) -> bool {
    let q = &query[12..];
    resp.len() >= 12 + q.len()
        && resp[2] & 0x80 != 0
        && resp[4..6] == query[4..6]
        && resp[12..12 + q.len()].eq_ignore_ascii_case(q)
}

fn parse_resolv(text: &str) -> Option<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let ip = rest.trim();
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                out.push(SocketAddr::from((v4, 53)));
            } else if let Ok(v6) = ip.parse::<Ipv6Addr>() {
                out.push(SocketAddr::from((v6, 53)));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&[0x00, 0x01]); // qdcount
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(err!("bad dns name"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]); // IN
    Ok(out)
}

pub fn parse_response(buf: &[u8], id: u16, qtype: u16) -> Result<Vec<IpAddr>> {
    if buf.len() < 12 {
        return Err(err!("dns short"));
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    if rid != id {
        return Err(err!("dns id mismatch"));
    }
    let rcode = buf[3] & 0x0f;
    if rcode == 3 {
        // NXDOMAIN: a definite empty answer, cached as negative.
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(err!("dns rcode {rcode}"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(buf, i)?;
        i += 4;
        if i > buf.len() {
            return Err(err!("dns question overrun"));
        }
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(buf, i)?;
        if i + 10 > buf.len() {
            return Err(err!("dns answer overrun"));
        }
        let typ = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        i += 10;
        if i + rdlen > buf.len() {
            return Err(err!("dns rdata overrun"));
        }
        if typ == qtype && typ == 1 && rdlen == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(
                buf[i],
                buf[i + 1],
                buf[i + 2],
                buf[i + 3],
            )));
        } else if typ == qtype && typ == 28 && rdlen == 16 {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[i..i + 16]);
            out.push(IpAddr::V6(Ipv6Addr::from(o)));
        }
        i += rdlen;
    }
    Ok(out)
}

fn skip_name(buf: &[u8], mut i: usize) -> Result<usize> {
    let mut hops = 0;
    loop {
        if i >= buf.len() {
            return Err(err!("dns name overrun"));
        }
        let len = buf[i];
        if len == 0 {
            return Ok(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            if i + 1 >= buf.len() {
                return Err(err!("dns pointer overrun"));
            }
            return Ok(i + 2);
        }
        i += 1 + len as usize;
        hops += 1;
        if hops > 32 {
            return Err(err!("dns name loop"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_is_read_again_when_it_changes() {
        let dir = std::env::temp_dir().join(format!("nexus-resolv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        std::fs::write(&path, "# dhcp\nnameserver 192.0.2.1\n").unwrap();
        let r = Resolver::from_resolv_file(&path);
        let a: SocketAddr = "192.0.2.1:53".parse().unwrap();
        assert_eq!(*r.servers.current(), vec![a]);
        // Unchanged file: the same parsed list is reused.
        assert!(Arc::ptr_eq(&r.servers.current(), &r.servers.current()));
        std::fs::write(&path, "nameserver 192.0.2.22\nnameserver 2001:db8::53\n").unwrap();
        let b: SocketAddr = "192.0.2.22:53".parse().unwrap();
        let c: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
        assert_eq!(*r.servers.current(), vec![b, c]);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(*r.servers.current(), fallback_servers());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_a_record() {
        // id 0x1234, one question example.com A, one answer 93.184.216.34, ttl ignored
        let mut pkt = build_query(0x1234, "example.com", 1).unwrap();
        // patch ancount
        pkt[6] = 0;
        pkt[7] = 1;
        // answer: pointer to offset 12, type A, class IN, ttl 60, rdlen 4, addr
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        ]);
        pkt.extend_from_slice(&[93, 184, 216, 34]);
        let got = parse_response(&pkt, 0x1234, 1).unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn hosts_file_matches_the_name() {
        let text = "127.0.0.1 localhost nexus.test\n# 10.0.0.1 nexus.test\n::1 nexus.test\n";
        let ips = hosts_in(text, "nexus.test");
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn rejects_bad_id() {
        let pkt = build_query(1, "example.com", 1).unwrap();
        assert!(parse_response(&pkt, 2, 1).is_err());
    }

    /// A fake DNS server: answers A queries with 10.0.0.<n> after a spoofed
    /// reply with the wrong ID, and counts queries.
    async fn fake_server(delay: Duration) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let q = buf[..n].to_vec();
                tokio::time::sleep(delay).await;
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let mut bad = q.clone();
                bad[0] ^= 0xff;
                bad[2] |= 0x80;
                let _ = sock.send_to(&bad, peer).await;
                let mut r = q.clone();
                r[2] |= 0x80;
                if qtype == 1 {
                    r[7] = 1;
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 7]);
                }
                let _ = sock.send_to(&r, peer).await;
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn spoofed_ids_are_skipped_and_concurrent_lookups_coalesce() {
        let (addr, count) = fake_server(Duration::from_millis(50)).await;
        let r = Arc::new(Resolver::with_servers(vec![addr]));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let r = Arc::clone(&r);
            tasks.push(tokio::spawn(async move { r.lookup("coalesce.test").await }));
        }
        for t in tasks {
            let ips = t.await.unwrap().unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))]);
        }
        // One A and one AAAA for all eight callers.
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Cached, including the empty AAAA answer.
        r.lookup("coalesce.test").await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn nxdomain_is_an_empty_answer() {
        let mut pkt = build_query(7, "nx.test", 1).unwrap();
        pkt[2] |= 0x80;
        pkt[3] = 0x83;
        assert!(parse_response(&pkt, 7, 1).unwrap().is_empty());
    }
}
