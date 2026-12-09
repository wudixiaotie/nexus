//! Outbound address filter.
//!
//! Every resolved address is unwrapped if it is IPv4-mapped IPv6, then
//! rejected when it is loopback, private, link-local, CGNAT, multicast,
//! broadcast, reserved, equal to a local interface address, or equal to an
//! address the configured domain currently resolves to. A NAT VPS does not
//! reveal its public ingress address to the guest, so that address is
//! covered by resolving the configured domain instead of guessing it.
//!
//! An IPv6 address that carries an IPv4 address (NAT64 64:ff9b::/96, 6to4
//! 2002::/16, IPv4-compatible ::/96, Teredo 2001::/32) is also checked as
//! that IPv4 address (M16). Local interface addresses are re-read every
//! minute.
//!
//! `--allow-loopback` permits 127.0.0.0/8 and ::1 only. It does not permit
//! RFC1918. It is for local interop tests and is off by default.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

#[derive(Debug)]
pub struct Guard {
    local: Mutex<HashSet<IpAddr>>,
    /// Refreshed on the same 10 s cadence as the DNS cache.
    domain: Mutex<HashSet<IpAddr>>,
    allow_loopback: bool,
}

impl Guard {
    pub fn collect(allow_loopback: bool) -> Self {
        Guard {
            local: Mutex::new(local_addrs()),
            domain: Mutex::new(HashSet::new()),
            allow_loopback,
        }
    }

    /// Re-read the interface addresses (an address added after startup,
    /// e.g. a new IPv6 lease, must be refused too).
    pub fn refresh_local(&self) {
        let fresh = local_addrs();
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = fresh;
    }

    /// Replace the set of addresses the configured domain resolves to.
    pub fn set_domain_ips(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let mut set = self.domain.lock().unwrap_or_else(|e| e.into_inner());
        set.clear();
        for ip in ips {
            set.insert(canonical(ip));
        }
    }

    pub fn allowed(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        // Loopback is also a local interface address. The flag has to win
        // over that check, or `--allow-loopback` never permits 127.0.0.1.
        if is_loopback(ip) {
            return self.allow_loopback;
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = embedded_v4(v6) {
                // The translator or relay would deliver to this IPv4
                // address: it has to pass the same checks.
                if !self.allowed(IpAddr::V4(v4)) {
                    return false;
                }
            }
        }
        if self
            .local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&ip)
        {
            return false;
        }
        if self
            .domain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&ip)
        {
            return false;
        }
        !is_blocked(ip)
    }
}

pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn local_addrs() -> HashSet<IpAddr> {
    let mut local = HashSet::new();
    for ip in read_local_v4() {
        local.insert(IpAddr::V4(ip));
    }
    for ip in read_local_v6() {
        local.insert(IpAddr::V6(ip));
    }
    local
}

/// The IPv4 address an IPv6 transition address delivers to.
pub fn embedded_v4(v: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = v.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    // 64:ff9b::/96 well-known NAT64 prefix (RFC 6052).
    if o[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
        return Some(tail);
    }
    // 2002::/16 6to4: the IPv4 address is bits 16..48.
    if o[0] == 0x20 && o[1] == 0x02 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    // 2001:0::/32 Teredo: the client address is the last 32 bits, inverted.
    if o[..4] == [0x20, 0x01, 0, 0] {
        return Some(Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]));
    }
    // ::/96 IPv4-compatible (deprecated), excluding :: and ::1.
    if o[..12] == [0; 12] && u32::from(tail) > 1 {
        return Some(tail);
    }
    None
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn is_blocked(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v) => blocked_v4(v),
        IpAddr::V6(v) => blocked_v6(v) || embedded_v4(v).map(blocked_v4).unwrap_or(false),
    }
}

fn blocked_v4(v: Ipv4Addr) -> bool {
    let o = v.octets();
    // 0.0.0.0/8, 10/8, 127/8
    if o[0] == 0 || o[0] == 10 || o[0] == 127 {
        return true;
    }
    // 100.64.0.0/10 CGNAT
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return true;
    }
    // 169.254.0.0/16 link-local
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12
    if o[0] == 172 && (o[1] & 0xf0) == 16 {
        return true;
    }
    // 192.168.0.0/16
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 192.0.0.0/24, 192.0.2.0/24
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return true;
    }
    // 198.18.0.0/15 benchmarking
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return true;
    }
    // 198.51.100.0/24, 203.0.113.0/24 documentation
    if (o[0] == 198 && o[1] == 51 && o[2] == 100) || (o[0] == 203 && o[1] == 0 && o[2] == 113) {
        return true;
    }
    // 224/4 multicast, 240/4 reserved, 255.255.255.255
    if o[0] >= 224 {
        return true;
    }
    false
}

fn blocked_v6(v: Ipv6Addr) -> bool {
    if v.is_unspecified() || v.is_loopback() {
        return true;
    }
    // fc00::/7 unique local
    let o = v.octets();
    if o[0] & 0xfe == 0xfc {
        return true;
    }
    // fe80::/10 link-local, fec0::/10 site-local (deprecated, still routed
    // inside some networks)
    if o[0] == 0xfe && (o[1] & 0xc0 == 0x80 || o[1] & 0xc0 == 0xc0) {
        return true;
    }
    // 100::/64 discard-only
    if o[..8] == [0x01, 0, 0, 0, 0, 0, 0, 0] {
        return true;
    }
    // 64:ff9b:1::/48 local-use NAT64: the translator is inside the network
    if o[..6] == [0, 0x64, 0xff, 0x9b, 0, 0x01] {
        return true;
    }
    // ff00::/8 multicast
    if o[0] == 0xff {
        return true;
    }
    // 2001:db8::/32 documentation
    if o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8 {
        return true;
    }
    false
}

fn read_local_v4() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let text = match std::fs::read_to_string("/proc/net/fib_trie") {
        Ok(t) => t,
        Err(_) => return out,
    };
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("/32 host LOCAL") {
            continue;
        }
        if i == 0 {
            continue;
        }
        let prev = lines[i - 1].trim();
        let ip = prev
            .trim_start_matches('|')
            .trim()
            .trim_start_matches("--")
            .trim();
        if let Ok(v) = ip.parse::<Ipv4Addr>() {
            out.push(v);
        }
    }
    out
}

fn read_local_v6() -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    let text = match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(t) => t,
        Err(_) => return out,
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hexip) = parts.next() else { continue };
        if hexip.len() != 32 {
            continue;
        }
        let mut octets = [0u8; 16];
        let bytes = hexip.as_bytes();
        let mut ok = true;
        for i in 0..16 {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            match (hi, lo) {
                (Some(h), Some(l)) => octets[i] = (h << 4) | l,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            out.push(Ipv6Addr::from(octets));
        }
    }
    out
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_the_listed_ranges() {
        let bad = [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:c0a8:0101::1",
            "2002:7f00:1::1",
            "::10.0.0.1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe",
            "fec0::1",
            "100::1",
        ];
        for s in bad {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked(ip), "{s} should be blocked");
        }
        let good = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "64:ff9b::808:808",
            "2002:0808:0808::1",
        ];
        for s in good {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked(ip), "{s} should be allowed");
        }
    }

    #[test]
    fn loopback_flag_is_narrow() {
        let mut g = Guard {
            local: Mutex::new(HashSet::new()),
            domain: Mutex::new(HashSet::new()),
            allow_loopback: true,
        };
        assert!(g.allowed("127.0.0.1".parse().unwrap()));
        g.local
            .get_mut()
            .unwrap()
            .insert("127.0.0.1".parse().unwrap());
        assert!(g.allowed("127.0.0.1".parse().unwrap()));
        assert!(!g.allowed("10.0.0.1".parse().unwrap()));
        g.allow_loopback = false;
        assert!(!g.allowed("127.0.0.1".parse().unwrap()));
        g.local
            .get_mut()
            .unwrap()
            .insert("1.2.3.4".parse().unwrap());
        assert!(!g.allowed("1.2.3.4".parse().unwrap()));
        g.set_domain_ips(["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert!(!g.allowed("9.9.9.9".parse().unwrap()));
        assert!(g.allowed("1.1.1.1".parse().unwrap()));
    }
}
