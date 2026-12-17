//! Long-header and short-header packet protection.

use crate::crypto::{self, TrafficKeys};
use crate::util::{varint_parse, varint_write};
use crate::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Initial = 0,
    Handshake = 1,
    App = 2,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Cid {
    pub(crate) b: [u8; 20],
    pub(crate) n: u8,
}

impl Cid {
    pub(crate) fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 20 {
            return None;
        }
        let mut b = [0u8; 20];
        b[..bytes.len()].copy_from_slice(bytes);
        Some(Cid {
            b,
            n: bytes.len() as u8,
        })
    }
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.b[..self.n as usize]
    }
}

/// Protect a long-header packet. `type_bits` is 0 for Initial, 2 for Handshake.
pub fn protect_long(
    keys: &TrafficKeys,
    type_bits: u8,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if !(1..=4).contains(&pn_len) {
        return Err(err!("pn len"));
    }
    let mut hdr = Vec::new();
    hdr.push(0xc0 | ((type_bits & 0x03) << 4) | ((pn_len as u8) - 1));
    hdr.extend_from_slice(&1u32.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(scid);
    if type_bits == 0 {
        let mut tmp = [0u8; 8];
        let n = varint_write(&mut tmp, token.len() as u64)?;
        hdr.extend_from_slice(&tmp[..n]);
        hdr.extend_from_slice(token);
    }
    let length = pn_len + payload.len() + 16;
    let mut tmp = [0u8; 8];
    let n = varint_write(&mut tmp, length as u64)?;
    hdr.extend_from_slice(&tmp[..n]);
    let pn_off = hdr.len();
    let pn_bytes = pn.to_be_bytes();
    hdr.extend_from_slice(&pn_bytes[8 - pn_len..]);
    // Sealed in place behind the header: no copy of the payload.
    let hl = hdr.len();
    hdr.reserve(payload.len() + 16);
    hdr.extend_from_slice(payload);
    let nonce = crypto::traffic_nonce(&keys.iv, pn);
    let (aad, body) = hdr.split_at_mut(hl);
    let tag = crypto::aes128_seal_detached(&keys.key, &nonce, aad, body)?;
    hdr.extend_from_slice(&tag);
    apply_hp(&mut hdr, keys, pn_off, pn_len, true)?;
    let _ = pn_bytes;
    Ok(hdr)
}

pub fn protect_short(
    keys: &TrafficKeys,
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    payload: &[u8],
    key_phase: bool,
) -> Result<Vec<u8>> {
    let mut hdr = Vec::new();
    let mut first = 0x40 | ((pn_len as u8) - 1);
    if key_phase {
        first |= 0x04;
    }
    hdr.push(first);
    hdr.extend_from_slice(dcid);
    let pn_off = hdr.len();
    let pn_bytes = pn.to_be_bytes();
    hdr.extend_from_slice(&pn_bytes[8 - pn_len..]);
    let hl = hdr.len();
    hdr.reserve(payload.len() + 16);
    hdr.extend_from_slice(payload);
    let nonce = crypto::traffic_nonce(&keys.iv, pn);
    let (aad, body) = hdr.split_at_mut(hl);
    let tag = crypto::aes128_seal_detached(&keys.key, &nonce, aad, body)?;
    hdr.extend_from_slice(&tag);
    apply_hp(&mut hdr, keys, pn_off, pn_len, false)?;
    Ok(hdr)
}

pub(crate) fn apply_hp(
    pkt: &mut [u8],
    keys: &TrafficKeys,
    pn_off: usize,
    pn_len: usize,
    long: bool,
) -> Result<()> {
    if pkt.len() < pn_off + 4 + 16 {
        return Err(err!("packet too short to protect"));
    }
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&pkt[pn_off + 4..pn_off + 20]);
    let mask = crypto::aes128_block(&keys.hp, &sample);
    if long {
        pkt[0] ^= mask[0] & 0x0f;
    } else {
        pkt[0] ^= mask[0] & 0x1f;
    }
    for i in 0..pn_len {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(())
}

pub(crate) struct Opened {
    pub(crate) level: Level,
    pub(crate) pn: u64,
    pub(crate) payload: Vec<u8>,
    /// Bytes of this packet consumed from the datagram (long headers only).
    pub(crate) consumed: usize,
    pub(crate) dcid: Vec<u8>,
    pub(crate) scid: Vec<u8>,
    pub(crate) token: Vec<u8>,
    pub(crate) key_phase: bool,
}

pub(crate) fn open_datagram(
    buf: &[u8],
    spaces: &[Option<TrafficKeys>; 3],
    expected: &[u64; 3],
    dcid_len_hint: usize,
) -> Result<Vec<Opened>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        // Datagram padding is zero bytes after a packet. It is not a frame.
        if buf[off] == 0x00 {
            off += 1;
            continue;
        }
        if buf[off] & 0x80 != 0 {
            match open_long(&buf[off..], spaces, expected) {
                Ok((pkt, n)) => {
                    off += n;
                    out.push(pkt);
                }
                // RFC 9000 12.2: a packet that cannot be processed (keys
                // discarded, or not yet available) does not stop the rest
                // of the datagram.
                Err(e) => match long_len(&buf[off..]) {
                    Some(n) if n > 0 => off += n,
                    _ if out.is_empty() => return Err(e),
                    _ => break,
                },
            }
        } else {
            match open_short(
                &buf[off..],
                dcid_len_hint,
                spaces[2].as_ref().ok_or_else(|| err!("no app keys"))?,
                expected[2],
            ) {
                Ok(pkt) => out.push(pkt),
                Err(e) if out.is_empty() => return Err(e),
                Err(_) => break,
            }
            break;
        }
    }
    Ok(out)
}

/// Total length of the long-header packet at the start of `buf`, from its
/// header alone (no keys needed).
pub(crate) fn long_len(buf: &[u8]) -> Option<usize> {
    let first = *buf.first()?;
    let mut i = 5;
    let dl = *buf.get(i)? as usize;
    i += 1 + dl;
    let sl = *buf.get(i)? as usize;
    i += 1 + sl;
    if (first >> 4) & 0x03 == 0 {
        let (tlen, n) = varint_parse(buf.get(i..)?).ok()?;
        i += n + tlen as usize;
    }
    let (length, n) = varint_parse(buf.get(i..)?).ok()?;
    let total = i + n + length as usize;
    (total <= buf.len()).then_some(total)
}

pub(crate) fn open_long(
    buf: &[u8],
    spaces: &[Option<TrafficKeys>; 3],
    expected: &[u64; 3],
) -> Result<(Opened, usize)> {
    if buf.len() < 6 {
        return Err(err!("long header short"));
    }
    let first_masked = buf[0];
    if first_masked & 0x40 == 0 {
        return Err(err!("fixed bit"));
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if version != 1 {
        return Err(err!("unsupported quic version"));
    }
    let mut i = 5;
    let dlen = buf[i] as usize;
    i += 1;
    if buf.len() < i + dlen + 1 {
        return Err(err!("dcid"));
    }
    let dcid = buf[i..i + dlen].to_vec();
    i += dlen;
    let slen = buf[i] as usize;
    i += 1;
    if buf.len() < i + slen {
        return Err(err!("scid"));
    }
    let scid = buf[i..i + slen].to_vec();
    i += slen;
    // Type bits are not masked.
    let type_bits = (first_masked >> 4) & 0x03;
    let level = match type_bits {
        0 => Level::Initial,
        2 => Level::Handshake,
        1 => return Err(err!("0-rtt disabled")),
        _ => return Err(err!("retry not accepted")),
    };
    let mut token = Vec::new();
    if level == Level::Initial {
        let (tlen, n) = varint_parse(&buf[i..])?;
        i += n;
        if buf.len() < i + tlen as usize {
            return Err(err!("token"));
        }
        token = buf[i..i + tlen as usize].to_vec();
        i += tlen as usize;
    }
    let (length, n) = varint_parse(&buf[i..])?;
    i += n;
    let pn_off = i;
    let total = pn_off + length as usize;
    if buf.len() < total || length < 20 {
        return Err(err!("packet length"));
    }
    let keys = spaces[level as usize]
        .as_ref()
        .ok_or_else(|| err!("missing keys"))?;
    let (pn, _pn_len, payload) =
        decrypt_body(buf, pn_off, total, keys, true, expected[level as usize])?;
    Ok((
        Opened {
            level,
            pn,
            payload,
            consumed: total,
            dcid,
            scid,
            token,
            key_phase: false,
        },
        total,
    ))
}

pub(crate) fn open_short(
    buf: &[u8],
    dcid_len: usize,
    keys: &TrafficKeys,
    expected_pn: u64,
) -> Result<Opened> {
    if buf.len() < 1 + dcid_len + 20 {
        return Err(err!("short header short"));
    }
    let pn_off = 1 + dcid_len;
    let (pn, _pn_len, payload) = decrypt_body(buf, pn_off, buf.len(), keys, false, expected_pn)?;
    // key phase is bit 2 of the unprotected first byte. decrypt_body unmasks in a copy.
    Ok(Opened {
        level: Level::App,
        pn,
        payload,
        consumed: buf.len(),
        dcid: buf[1..1 + dcid_len].to_vec(),
        scid: Vec::new(),
        token: Vec::new(),
        key_phase: false,
    })
}

pub(crate) fn decrypt_body(
    buf: &[u8],
    pn_off: usize,
    end: usize,
    keys: &TrafficKeys,
    long: bool,
    expected_pn: u64,
) -> Result<(u64, usize, Vec<u8>)> {
    if end < pn_off + 4 + 16 || buf.len() < end {
        return Err(err!("sample"));
    }
    // Only the header is copied to unmask it; the body is copied once and
    // opened in place.
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&buf[pn_off + 4..pn_off + 20]);
    let mask = crypto::aes128_block(&keys.hp, &sample);
    let first = if long {
        buf[0] ^ (mask[0] & 0x0f)
    } else {
        buf[0] ^ (mask[0] & 0x1f)
    };
    let pn_len = ((first & 0x03) as usize) + 1;
    let mut header = buf[..pn_off + pn_len].to_vec();
    header[0] = first;
    for i in 0..pn_len {
        header[pn_off + i] ^= mask[1 + i];
    }
    let mut pn_raw = 0u64;
    for i in 0..pn_len {
        pn_raw = (pn_raw << 8) | header[pn_off + i] as u64;
    }
    let pn = decode_pn(pn_raw, pn_len, expected_pn);
    let mut body = buf[pn_off + pn_len..end].to_vec();
    let nonce = crypto::traffic_nonce(&keys.iv, pn);
    let n = crypto::aes128_open(&keys.key, &nonce, &header, &mut body)?;
    body.truncate(n);
    Ok((pn, pn_len, body))
}

pub fn decode_pn(truncated: u64, pn_len: usize, expected: u64) -> u64 {
    let win = 1u64 << (pn_len * 8);
    let half = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + half <= expected {
        candidate + win
    } else if candidate > expected + half && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Key-phase bit of a short header, using the header-protection key.
/// That key does not change across key updates.
pub(crate) fn short_key_phase(buf: &[u8], hp: &[u8; 16], dcid_len: usize) -> Option<bool> {
    let pn_off = 1 + dcid_len;
    if buf.len() < pn_off + 20 {
        return None;
    }
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&buf[pn_off + 4..pn_off + 20]);
    let mask = crypto::aes128_block(hp, &sample);
    let first = buf[0] ^ (mask[0] & 0x1f);
    Some(first & 0x04 != 0)
}

pub(crate) fn peek_dcid(pkt: &[u8]) -> Option<Cid> {
    if pkt.is_empty() {
        return None;
    }
    if pkt[0] & 0x80 != 0 {
        if pkt.len() < 6 {
            return None;
        }
        let n = pkt[5] as usize;
        if pkt.len() < 6 + n {
            return None;
        }
        Cid::new(&pkt[6..6 + n])
    } else {
        // Short header DCID length is ours: 8.
        if pkt.len() < 1 + 8 {
            return None;
        }
        Cid::new(&pkt[1..9])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, TrafficKeys};
    use crate::quic::crypto_keys::initial_keys;
    use crate::util;

    #[test]
    fn rfc9001_server_initial_packet() {
        let server_secret = crypto::derive_secret(
            &crypto::hkdf_extract_sha256(
                &super::super::crypto_keys::INITIAL_SALT,
                &util::hex_decode("8394c8f03e515708").unwrap(),
            ),
            "server in",
            b"",
        )
        .unwrap();
        let keys = TrafficKeys::from_secret(server_secret, true).unwrap();
        let payload = util::hex_decode(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
020304",
        )
        .unwrap();
        let scid = util::hex_decode("f067a5502a4262b5").unwrap();
        let pkt = protect_long(&keys, 0, &[], &scid, &[], 1, 2, &payload).unwrap();
        let expect = util::hex_decode(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
2158407dd074ee",
        )
        .unwrap();
        assert_eq!(pkt, expect);
        let mut spaces = [None, None, None];
        spaces[0] = Some(keys);
        let opened = open_datagram(&pkt, &spaces, &[1, 1, 1], 8).unwrap();
        assert_eq!(opened[0].pn, 1);
        assert_eq!(opened[0].payload, payload);
    }

    #[test]
    fn rfc9001_client_initial_packet() {
        let cid = util::hex_decode("8394c8f03e515708").unwrap();
        let keys = initial_keys(&cid, true).unwrap();
        let mut payload = util::hex_decode(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
04616c706e000500050100000000003300260024001d00209370b2c9caa47fba\
baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
0d0010000e0403050306030203080408050806002d00020101001c0002400100\
3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
75300901100f088394c8f03e51570806048000ffff",
        )
        .unwrap();
        payload.resize(1162, 0x00);
        let pkt = protect_long(&keys, 0, &cid, &[], &[], 2, 4, &payload).unwrap();
        let mut spaces = [None, None, None];
        spaces[0] = Some(keys);
        let opened = open_datagram(&pkt, &spaces, &[2, 1, 1], 0).unwrap();
        assert_eq!(opened[0].payload, payload);
        assert_eq!(opened[0].pn, 2);
    }

    #[test]
    fn pn_decode_examples() {
        assert_eq!(decode_pn(0xa82f30ea, 4, 0xa82f30ea), 0xa82f30ea);
    }

    #[test]
    fn key_update_keeps_header_protection() {
        let keys = TrafficKeys::from_secret([3u8; 32], true).unwrap();
        let next = crypto::quic_key_update(&keys).unwrap();
        assert_eq!(next.hp, keys.hp);
        assert_ne!(next.key, keys.key);
        let cid = b"01234567";
        let pkt = protect_short(&next, cid, 5, 2, b"hello", true).unwrap();
        assert_eq!(short_key_phase(&pkt, &keys.hp, 8), Some(true));
        let mut spaces = [None, None, None];
        spaces[2] = Some(next);
        let opened = open_datagram(&pkt, &spaces, &[5, 5, 5], 8).unwrap();
        assert_eq!(opened[0].payload, b"hello");
        assert_eq!(opened[0].pn, 5);
    }

    #[test]
    fn long_len_measures_a_packet_from_its_header() {
        // Initial: type 0, dcid 2, scid 1, token len 1 + token, length 3.
        let mut p = vec![0xc0, 0, 0, 0, 1, 2, 7, 7, 1, 8, 1, 0xaa, 3, 1, 2, 3];
        assert_eq!(super::long_len(&p), Some(16));
        p.extend_from_slice(&[0x40, 0, 0, 0, 0]); // a coalesced short packet
        assert_eq!(super::long_len(&p), Some(16));
        // Handshake (type 2) has no token field.
        let h = [0xe0, 0, 0, 0, 1, 0, 0, 2, 9, 9];
        assert_eq!(super::long_len(&h), Some(10));
        // A length past the datagram end is not a packet.
        assert_eq!(super::long_len(&[0xe0, 0, 0, 0, 1, 0, 0, 9, 1]), None);
    }
}
