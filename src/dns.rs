//! UDP stub resolver.
//!
//! Reads `/etc/resolv.conf`, asks for A and AAAA, and caches 256 names with
//! TTL capped at 10 seconds. Lookups never touch Tokio's blocking pool.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use crate::util::{self};
use crate::Result;

/// Addresses listed for `host` in `/etc/hosts`. A stub that skipped this
/// file would send ACME and the domain blacklist at the public DNS for names
/// that only exist locally.
fn read_hosts(host: &str) -> Option<Vec<IpAddr>> {
    let text = std::fs::read_to_string("/etc/hosts").ok()?;
    let ips = hosts_in(&text, host);
    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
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

struct Entry {
    addrs: Vec<IpAddr>,
    exp: Instant,
}

pub struct Resolver {
    servers: Vec<SocketAddr>,
    cache: Mutex<HashMap<(String, u16), Entry>>,
    sock: AsyncMutex<Option<UdpSocket>>,
}

impl Resolver {
    pub fn from_system() -> Self {
        let servers = read_resolv().unwrap_or_else(|| {
            vec![
                SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
                SocketAddr::from((Ipv4Addr::new(9, 9, 9, 9), 53)),
            ]
        });
        Resolver {
            servers,
            cache: Mutex::new(HashMap::new()),
            sock: AsyncMutex::new(None),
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
        let mut out = Vec::new();
        out.extend(self.lookup_type(host, 1).await?);
        match self.lookup_type(host, 28).await {
            Ok(v6) => out.extend(v6),
            Err(e) => {
                if out.is_empty() {
                    return Err(e);
                }
            }
        }
        if out.is_empty() {
            return Err(err!("dns: no address for {host}"));
        }
        Ok(out)
    }

    async fn lookup_type(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let key = (host.to_ascii_lowercase(), qtype);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = cache.get(&key) {
                if e.exp > Instant::now() {
                    return Ok(e.addrs.clone());
                }
            }
        }
        let addrs = self.query(&key.0, qtype).await?;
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
            key,
            Entry {
                addrs: addrs.clone(),
                exp: Instant::now() + Duration::from_secs(TTL_CAP),
            },
        );
        Ok(addrs)
    }

    async fn query(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let id = u16::from_be_bytes(util::random::<2>());
        let pkt = build_query(id, host, qtype)?;
        let mut guard = self.sock.lock().await;
        if guard.is_none() {
            *guard = Some(UdpSocket::bind("0.0.0.0:0").await?);
        }
        let sock = guard.as_ref().unwrap();
        let mut last = err!("dns: no server");
        for server in &self.servers {
            if sock.send_to(&pkt, server).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 1500];
            match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => match parse_response(&buf[..n], id, qtype) {
                    Ok(v) => return Ok(v),
                    Err(e) => last = e,
                },
                Ok(Err(e)) => last = e.into(),
                Err(_) => last = err!("dns timeout"),
            }
        }
        Err(last)
    }
}

fn read_resolv() -> Option<Vec<SocketAddr>> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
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
}
