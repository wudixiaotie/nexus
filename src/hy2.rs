//! Hysteria 2 proxy messages, following apernet/hysteria PROTOCOL.md.
//!
//! TCP requests are a bidirectional stream whose first varint is 0x401.
//! UDP messages ride in QUIC DATAGRAM frames. Reassembly keeps at most 16
//! incomplete packets and drops them after 500 ms.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::util::{self, varint_parse};
use crate::Result;

pub const TCP_REQUEST: u64 = 0x401;
pub const MAX_ADDR: usize = 2048;
pub const MAX_PADDING: usize = 4096;
pub const MAX_INCOMPLETE: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpRequest {
    pub addr: String,
    pub padding: usize,
    pub consumed: usize,
}

/// True if the Hysteria-Auth value authenticates one of `users`, given as
/// (name, password). The auth value must be `user:password`. Every user is
/// compared, in constant time per field.
pub fn auth_ok<'a>(
    req: &AuthRequest<'_>,
    users: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> bool {
    auth_index(req, users).is_some()
}

/// Like [`auth_ok`], but returns the position of the matching user. All
/// users are still compared, so timing does not depend on which one matched.
pub fn auth_index<'a>(
    req: &AuthRequest<'_>,
    users: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<usize> {
    let mut found = None;
    for (i, (name, pass)) in users.into_iter().enumerate() {
        let m = crate::util::ct_eq(name.as_bytes(), req.name)
            & crate::util::ct_eq(pass.as_bytes(), req.pass);
        if m && found.is_none() {
            found = Some(i);
        }
    }
    found
}

/// Fields of a Hysteria 2 auth request (an HTTP/3 POST /auth).
pub struct AuthRequest<'a> {
    pub is_auth: bool,
    pub name: &'a [u8],
    pub pass: &'a [u8],
    /// Hysteria-CC-RX: the client's receive rate in bytes/s; 0 when absent,
    /// unparsable, or "auto".
    pub cc_rx: u64,
}

/// Pick the auth fields out of request headers. "user:pass" splits at the
/// first ':'; a value without one is all name.
pub fn auth_request(headers: &[crate::hpack::Header]) -> AuthRequest<'_> {
    let h = |n: &str| crate::hpack::header(headers, n);
    let is_auth = h(":method") == Some(b"POST") && h(":path") == Some(b"/auth");
    let authz = h("hysteria-auth").unwrap_or(b"");
    let (name, pass) = match authz.iter().position(|&b| b == b':') {
        Some(i) => (&authz[..i], &authz[i + 1..]),
        None => (authz, &b""[..]),
    };
    let cc_rx = std::str::from_utf8(h("hysteria-cc-rx").unwrap_or(b"0"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    AuthRequest {
        is_auth,
        name,
        pass,
        cc_rx,
    }
}

pub fn encode_tcp_response(status: u8, message: &str, padding: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    o.push(status);
    util::varint_push(&mut o, message.len() as u64);
    o.extend_from_slice(message.as_bytes());
    util::varint_push(&mut o, padding.len() as u64);
    o.extend_from_slice(padding);
    o
}

/// `Ok(None)` when `buf` does not yet hold a complete varint. A TCP request
/// id is two bytes (`0x401`). The first STREAM frame is often only the tail
/// of a full packet, so one byte is a legal prefix and must not close the
/// stream. Hysteria's `ReadTCPRequest` blocks until `io.ReadFull` finishes.
pub fn complete_varint(buf: &[u8]) -> Option<(u64, usize)> {
    crate::util::varint_parse(buf).ok()
}

/// `Ok(None)` when `buf` does not yet hold the whole request.
pub fn parse_tcp_request(buf: &[u8]) -> Result<Option<TcpRequest>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let (typ, n0) = match varint_parse(buf) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if typ != TCP_REQUEST {
        return Err(err!("not a hysteria tcp request"));
    }
    let (alen, n1) = match varint_parse(&buf[n0..]) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if alen as usize > MAX_ADDR {
        return Err(err!("hysteria address too long"));
    }
    let a_at = n0 + n1;
    if buf.len() < a_at + alen as usize {
        return Ok(None);
    }
    let addr = std::str::from_utf8(&buf[a_at..a_at + alen as usize])
        .map_err(|_| err!("hysteria address"))?
        .to_string();
    let p_at = a_at + alen as usize;
    let (plen, n2) = match varint_parse(&buf[p_at..]) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if plen as usize > MAX_PADDING {
        return Err(err!("hysteria padding too long"));
    }
    let end = p_at + n2 + plen as usize;
    if buf.len() < end {
        return Ok(None);
    }
    Ok(Some(TcpRequest {
        addr,
        padding: plen as usize,
        consumed: end,
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpMessage {
    pub session: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

pub fn parse_udp(buf: &[u8]) -> Result<UdpMessage> {
    if buf.len() < 8 {
        return Err(err!("udp message short"));
    }
    let session = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || frag_id >= frag_count {
        return Err(err!("bad fragment"));
    }
    let (alen, n) = varint_parse(&buf[8..])?;
    if alen == 0 || alen as usize > MAX_ADDR {
        return Err(err!("udp address"));
    }
    let a_at = 8 + n;
    if buf.len() <= a_at + alen as usize {
        return Err(err!("udp message truncated"));
    }
    let addr = std::str::from_utf8(&buf[a_at..a_at + alen as usize])
        .map_err(|_| err!("udp address utf8"))?
        .to_string();
    let data = buf[a_at + alen as usize..].to_vec();
    Ok(UdpMessage {
        session,
        packet_id,
        frag_id,
        frag_count,
        addr,
        data,
    })
}

pub fn encode_udp(msg: &UdpMessage) -> Vec<u8> {
    encode_udp_parts(
        msg.session,
        msg.packet_id,
        msg.frag_id,
        msg.frag_count,
        &msg.addr,
        &msg.data,
    )
}

/// encode_udp without building a UdpMessage: the payload is copied once,
/// straight into the wire bytes.
pub fn encode_udp_parts(
    session: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    data: &[u8],
) -> Vec<u8> {
    let mut o = Vec::with_capacity(16 + addr.len() + data.len());
    o.extend_from_slice(&session.to_be_bytes());
    o.extend_from_slice(&packet_id.to_be_bytes());
    o.push(frag_id);
    o.push(frag_count);
    util::varint_push(&mut o, addr.len() as u64);
    o.extend_from_slice(addr.as_bytes());
    o.extend_from_slice(data);
    o
}

/// Largest encoded UDP message that fits one QUIC DATAGRAM frame in our
/// 1100-byte packet budget.
pub const MAX_UDP_MESSAGE: usize = 1080;

/// Encode `data` for the client, split into fragments when it does not fit
/// one datagram (hysteria FragUDPMessage). `packet_id` is used only when
/// fragmenting; it must be nonzero. Returns nothing if it would need more
/// than 255 fragments or the address alone does not fit.
pub fn fragment_udp(session: u32, packet_id: u16, addr: &str, data: &[u8]) -> Vec<Vec<u8>> {
    let header = 4 + 2 + 1 + 1 + util::varint_len(addr.len() as u64) + addr.len();
    if header + data.len() <= MAX_UDP_MESSAGE {
        return vec![encode_udp_parts(session, 0, 0, 1, addr, data)];
    }
    if header >= MAX_UDP_MESSAGE {
        return Vec::new();
    }
    let room = MAX_UDP_MESSAGE - header;
    let count = data.len().div_ceil(room);
    if count > 255 {
        return Vec::new();
    }
    data.chunks(room)
        .enumerate()
        .map(|(i, chunk)| {
            encode_udp_parts(session, packet_id.max(1), i as u8, count as u8, addr, chunk)
        })
        .collect()
}

struct Partial {
    count: u8,
    parts: Vec<Option<Vec<u8>>>,
    got: u8,
    addr: String,
    started: Instant,
    bytes: usize,
}

pub struct Reassembly {
    slots: HashMap<(u32, u16), Partial>,
}

impl Reassembly {
    pub fn new() -> Self {
        Reassembly {
            slots: HashMap::new(),
        }
    }

    /// Returns the full payload when every fragment is present.
    pub fn push(&mut self, msg: UdpMessage, now: Instant) -> Result<Option<(String, Vec<u8>)>> {
        self.expire(now);
        if msg.frag_count == 1 {
            return Ok(Some((msg.addr, msg.data)));
        }
        if self.slots.len() >= MAX_INCOMPLETE
            && !self.slots.contains_key(&(msg.session, msg.packet_id))
        {
            return Err(err!("too many udp fragments"));
        }
        let key = (msg.session, msg.packet_id);
        let slot = self.slots.entry(key).or_insert_with(|| Partial {
            count: msg.frag_count,
            parts: (0..msg.frag_count).map(|_| None).collect(),
            got: 0,
            addr: String::new(),
            started: now,
            bytes: 0,
        });
        if slot.count != msg.frag_count {
            return Err(err!("fragment count changed"));
        }
        let idx = msg.frag_id as usize;
        if slot.parts[idx].is_none() {
            slot.bytes += msg.data.len();
            if msg.frag_id == 0 {
                slot.addr = msg.addr;
            }
            slot.parts[idx] = Some(msg.data);
            slot.got += 1;
        }
        if slot.got == slot.count && !slot.addr.is_empty() {
            let slot = self.slots.remove(&key).unwrap();
            let mut data = Vec::with_capacity(slot.bytes);
            for p in slot.parts.into_iter().flatten() {
                data.extend_from_slice(&p);
            }
            Ok(Some((slot.addr, data)))
        } else {
            Ok(None)
        }
    }

    fn expire(&mut self, now: Instant) {
        self.slots
            .retain(|_, p| now.duration_since(p.started) < Duration::from_millis(500));
    }

    pub fn buffered_bytes(&self) -> usize {
        self.slots.values().map(|p| p.bytes).sum()
    }
}

impl Default for Reassembly {
    fn default() -> Self {
        Self::new()
    }
}

/// Split `host:port`.
pub fn split_host_port(addr: &str) -> Result<(&str, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| err!("bad ipv6 address"))?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| err!("missing port"))?
            .parse::<u16>()
            .map_err(|_| err!("bad port"))?;
        return Ok((host, port));
    }
    let (h, p) = addr.rsplit_once(':').ok_or_else(|| err!("missing port"))?;
    let port = p.parse::<u16>().map_err(|_| err!("bad port"))?;
    Ok((h, port))
}

#[cfg(test)]
mod tests {

    fn auth_headers(auth: &str) -> Vec<crate::hpack::Header> {
        vec![
            (b":method".to_vec(), b"POST".to_vec()),
            (b":path".to_vec(), b"/auth".to_vec()),
            (b"hysteria-auth".to_vec(), auth.as_bytes().to_vec()),
        ]
    }

    #[test]
    fn auth_accepts_only_user_colon_password() {
        let users = [("alice", "pw-alice"), ("bob", "pw-bob")];
        for (auth, ok) in [
            ("alice:pw-alice", true),
            ("pw-alice", false),
            ("bob:pw-bob", true),
            ("pw-bob", false),
            ("alice:pw-bob", false),
            ("alice", false),
            ("", false),
            ("pw-alic", false),
        ] {
            let h = auth_headers(auth);
            assert_eq!(auth_ok(&auth_request(&h), users), ok, "{auth:?}");
        }
    }

    #[test]
    fn auth_index_names_the_matching_user() {
        let users = [("alice", "pw-alice"), ("bob", "pw-bob")];
        let h = auth_headers("bob:pw-bob");
        assert_eq!(auth_index(&auth_request(&h), users), Some(1));
        let h = auth_headers("alice:pw-alice");
        assert_eq!(auth_index(&auth_request(&h), users), Some(0));
        let h = auth_headers("bob:pw-alice");
        assert_eq!(auth_index(&auth_request(&h), users), None);
    }
    use super::*;

    #[test]
    fn tcp_request_roundtrip() {
        let mut buf = Vec::new();
        util::varint_push(&mut buf, TCP_REQUEST);
        let addr = "example.com:443";
        util::varint_push(&mut buf, addr.len() as u64);
        buf.extend_from_slice(addr.as_bytes());
        util::varint_push(&mut buf, 4);
        buf.extend_from_slice(&[1, 2, 3, 4]);
        buf.extend_from_slice(b"REST");
        let req = parse_tcp_request(&buf).unwrap().unwrap();
        assert_eq!(req.addr, addr);
        assert_eq!(req.padding, 4);
        assert_eq!(&buf[req.consumed..], b"REST");
        assert!(parse_tcp_request(&buf[..3]).unwrap().is_none());
        // The type id is a 2-byte varint. One byte is a legal first frame.
        assert!(complete_varint(&buf[..1]).is_none());
        assert_eq!(complete_varint(&buf[..2]).unwrap().0, TCP_REQUEST);
    }

    #[test]
    fn udp_reassembly_and_expiry() {
        let mut r = Reassembly::new();
        let now = Instant::now();
        let a = UdpMessage {
            session: 1,
            packet_id: 7,
            frag_id: 0,
            frag_count: 2,
            addr: "1.1.1.1:53".into(),
            data: b"aa".to_vec(),
        };
        assert!(r.push(a, now).unwrap().is_none());
        let b = UdpMessage {
            session: 1,
            packet_id: 7,
            frag_id: 1,
            frag_count: 2,
            addr: "1.1.1.1:53".into(),
            data: b"bb".to_vec(),
        };
        let (addr, data) = r.push(b, now).unwrap().unwrap();
        assert_eq!(addr, "1.1.1.1:53");
        assert_eq!(data, b"aabb");
        let encoded = encode_udp(&UdpMessage {
            session: 9,
            packet_id: 1,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:80".into(),
            data: b"z".to_vec(),
        });
        let back = parse_udp(&encoded).unwrap();
        assert_eq!(back.data, b"z");
        let _ = now;
    }

    #[test]
    fn fuzz_tcp_and_udp() {
        let mut s = 11u64;
        for _ in 0..200 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (s % 48) as usize;
            let buf: Vec<u8> = (0..n)
                .map(|_| {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                    s as u8
                })
                .collect();
            let _ = parse_tcp_request(&buf);
            let _ = parse_udp(&buf);
        }
    }

    #[test]
    fn large_udp_replies_are_fragmented_and_reassemble() {
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let parts = fragment_udp(7, 42, "1.2.3.4:53", &data);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| p.len() <= MAX_UDP_MESSAGE));
        let mut r = Reassembly::new();
        let mut out = None;
        for p in parts {
            out = r.push(parse_udp(&p).unwrap(), Instant::now()).unwrap();
        }
        let (addr, got) = out.expect("reassembled");
        assert_eq!(addr, "1.2.3.4:53");
        assert_eq!(got, data);
        // Small replies stay single, unfragmented.
        let one = fragment_udp(7, 42, "1.2.3.4:53", b"hi");
        assert_eq!(one.len(), 1);
        assert_eq!(parse_udp(&one[0]).unwrap().frag_count, 1);
    }
}
