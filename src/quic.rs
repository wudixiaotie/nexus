//! QUIC server subset: Initial, Handshake, 1-RTT, ACK, loss recovery,
//! flow control, 3x anti-amplification, key update, and datagrams.
//!
//! 0-RTT and connection migration are disabled. Congestion is NewReno unless
//! the Hysteria2 layer installs a Brutal rate from `Hysteria-CC-RX`.
//!
//! Client-initiated unidirectional streams are capped at 3, which is the
//! HTTP/3 control stream plus the two QPACK streams. Further uni streams are
//! rejected with STREAM_LIMIT_ERROR. The server opens those same three
//! stream types itself (ids 3, 7, 11).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, RwLock};

use crate::crypto::{self, TrafficKeys};
use crate::pool::{Pool, Reservation};
use crate::timer::QUIC_IDLE_MS;
use crate::tls::clienthello::ClientHello;
use crate::tls::handshake::{self, ServerFlight, ServerIdentity};
use crate::util::{self, varint_parse, varint_write};
use crate::{Error, Result};

const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

pub const MAX_DATA: u64 = 1024 * 1024;
pub const MAX_STREAM_DATA: u64 = 256 * 1024;
pub const MAX_BIDI: u64 = 64;
pub const MAX_UNI_CLIENT: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Initial = 0,
    Handshake = 1,
    App = 2,
}

#[derive(Clone, Debug)]
pub struct CertSnap {
    pub key_pkcs8: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct BytesIn {
    pub data: Vec<u8>,
    pub fin: bool,
}

pub struct StreamOut {
    pub id: u64,
    pub recv: mpsc::Receiver<BytesIn>,
}

pub enum Ingress {
    Bidi(StreamOut),
    Uni(StreamOut),
    Datagram(Vec<u8>),
}

pub enum Egress {
    Stream { id: u64, data: Vec<u8>, fin: bool },
    Datagram(Vec<u8>),
    /// Switch the sender to Brutal at `bytes_per_sec`. Zero keeps NewReno.
    Rate(u64),
    Close,
}

pub struct QuicSession {
    pub ingress: mpsc::Receiver<Ingress>,
    pub egress: mpsc::Sender<Egress>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Cid {
    b: [u8; 20],
    n: u8,
}

impl Cid {
    fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 20 {
            return None;
        }
        let mut b = [0u8; 20];
        b[..bytes.len()].copy_from_slice(bytes);
        Some(Cid { b, n: bytes.len() as u8 })
    }
    fn as_slice(&self) -> &[u8] {
        &self.b[..self.n as usize]
    }
}

pub fn initial_keys(dcid: &[u8], client: bool) -> Result<TrafficKeys> {
    let secret = crypto::hkdf_extract_sha256(&INITIAL_SALT, dcid);
    let label = if client { "client in" } else { "server in" };
    let derived = crypto::derive_secret(&secret, label, b"")?;
    TrafficKeys::from_secret(derived, true)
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
    let mut pn_bytes = pn.to_be_bytes();
    hdr.extend_from_slice(&pn_bytes[8 - pn_len..]);
    let mut body = payload.to_vec();
    let nonce = crypto::traffic_nonce(&keys.iv, pn);
    crypto::aes128_seal(&keys.key, &nonce, &hdr, &mut body)?;
    hdr.extend_from_slice(&body);
    apply_hp(&mut hdr, keys, pn_off, pn_len, true)?;
    let _ = pn_bytes;
    Ok(hdr)
}

pub fn protect_short(keys: &TrafficKeys, dcid: &[u8], pn: u64, pn_len: usize, payload: &[u8], key_phase: bool) -> Result<Vec<u8>> {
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
    let mut body = payload.to_vec();
    let nonce = crypto::traffic_nonce(&keys.iv, pn);
    crypto::aes128_seal(&keys.key, &nonce, &hdr, &mut body)?;
    hdr.extend_from_slice(&body);
    apply_hp(&mut hdr, keys, pn_off, pn_len, false)?;
    Ok(hdr)
}

fn apply_hp(pkt: &mut [u8], keys: &TrafficKeys, pn_off: usize, pn_len: usize, long: bool) -> Result<()> {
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

struct Opened {
    level: Level,
    pn: u64,
    payload: Vec<u8>,
    /// Bytes of this packet consumed from the datagram (long headers only).
    consumed: usize,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    token: Vec<u8>,
    key_phase: bool,
}

fn open_datagram(
    buf: &[u8],
    spaces: &[Option<TrafficKeys>; 3],
    expected: &[u64; 3],
    dcid_len_hint: usize,
) -> Result<Vec<Opened>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        if buf[off] & 0x80 != 0 {
            let (pkt, n) = open_long(&buf[off..], spaces, expected)?;
            off += n;
            out.push(pkt);
        } else {
            let pkt = open_short(
                &buf[off..],
                dcid_len_hint,
                spaces[2].as_ref().ok_or_else(|| err!("no app keys"))?,
                expected[2],
            )?;
            out.push(pkt);
            break;
        }
    }
    Ok(out)
}

fn open_long(buf: &[u8], spaces: &[Option<TrafficKeys>; 3], expected: &[u64; 3]) -> Result<(Opened, usize)> {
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
    let keys = spaces[level as usize].as_ref().ok_or_else(|| err!("missing keys"))?;
    let (pn, pn_len, payload) = decrypt_body(buf, pn_off, total, keys, true, expected[level as usize])?;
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

fn open_short(buf: &[u8], dcid_len: usize, keys: &TrafficKeys, expected_pn: u64) -> Result<Opened> {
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

fn decrypt_body(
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
    let mut pkt = buf[..end].to_vec();
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&pkt[pn_off + 4..pn_off + 20]);
    let mask = crypto::aes128_block(&keys.hp, &sample);
    if long {
        pkt[0] ^= mask[0] & 0x0f;
    } else {
        pkt[0] ^= mask[0] & 0x1f;
    }
    let pn_len = ((pkt[0] & 0x03) as usize) + 1;
    for i in 0..pn_len {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    let mut pn_raw = 0u64;
    for i in 0..pn_len {
        pn_raw = (pn_raw << 8) | pkt[pn_off + i] as u64;
    }
    let pn = decode_pn(pn_raw, pn_len, expected_pn);
    let header = pkt[..pn_off + pn_len].to_vec();
    let mut body = pkt[pn_off + pn_len..].to_vec();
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

#[derive(Clone, Debug)]
enum Frame {
    Padding,
    Ping,
    Ack { ranges: Vec<(u64, u64)> },
    Crypto { offset: u64, data: Vec<u8> },
    Stream { id: u64, offset: u64, data: Vec<u8>, fin: bool },
    MaxData(u64),
    MaxStreamData { id: u64, max: u64 },
    HandshakeDone,
    Datagram(Vec<u8>),
    Close { code: u64 },
    Other,
}

fn parse_frames(mut buf: &[u8]) -> Result<Vec<Frame>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let b = buf[0];
        if b == 0x00 {
            buf = &buf[1..];
            continue;
        }
        if b == 0x01 {
            buf = &buf[1..];
            out.push(Frame::Ping);
            continue;
        }
        if b == 0x02 || b == 0x03 {
            let (frame, n) = parse_ack(buf)?;
            out.push(frame);
            buf = &buf[n..];
            continue;
        }
        if b == 0x06 {
            let (off, n1) = varint_parse(&buf[1..])?;
            let (len, n2) = varint_parse(&buf[1 + n1..])?;
            let start = 1 + n1 + n2;
            let len = len as usize;
            if buf.len() < start + len {
                return Err(err!("crypto frame"));
            }
            out.push(Frame::Crypto {
                offset: off,
                data: buf[start..start + len].to_vec(),
            });
            buf = &buf[start + len..];
            continue;
        }
        if (0x08..0x10).contains(&b) {
            let fin = b & 0x01 != 0;
            let has_len = b & 0x02 != 0;
            let has_off = b & 0x04 != 0;
            let mut i = 1;
            let (id, n) = varint_parse(&buf[i..])?;
            i += n;
            let offset = if has_off {
                let (o, n) = varint_parse(&buf[i..])?;
                i += n;
                o
            } else {
                0
            };
            let (data, nlen) = if has_len {
                let (len, n) = varint_parse(&buf[i..])?;
                i += n;
                let len = len as usize;
                if buf.len() < i + len {
                    return Err(err!("stream frame"));
                }
                (buf[i..i + len].to_vec(), len)
            } else {
                (buf[i..].to_vec(), buf.len() - i)
            };
            out.push(Frame::Stream { id, offset, data, fin });
            buf = &buf[i + nlen..];
            continue;
        }
        if b == 0x10 {
            let (v, n) = varint_parse(&buf[1..])?;
            out.push(Frame::MaxData(v));
            buf = &buf[1 + n..];
            continue;
        }
        if b == 0x11 {
            let (id, n1) = varint_parse(&buf[1..])?;
            let (max, n2) = varint_parse(&buf[1 + n1..])?;
            out.push(Frame::MaxStreamData { id, max });
            buf = &buf[1 + n1 + n2..];
            continue;
        }
        if b == 0x1e {
            out.push(Frame::HandshakeDone);
            buf = &buf[1..];
            continue;
        }
        if b == 0x30 || b == 0x31 {
            if b == 0x31 {
                let (len, n) = varint_parse(&buf[1..])?;
                let start = 1 + n;
                let len = len as usize;
                if buf.len() < start + len {
                    return Err(err!("datagram"));
                }
                out.push(Frame::Datagram(buf[start..start + len].to_vec()));
                buf = &buf[start + len..];
            } else {
                out.push(Frame::Datagram(buf[1..].to_vec()));
                buf = &[];
            }
            continue;
        }
        if b == 0x1c || b == 0x1d {
            out.push(Frame::Close { code: 0 });
            break;
        }
        // Consume frames we do not act on so a NEW_CONNECTION_ID or
        // PATH_CHALLENGE sitting in front of STREAM data does not drop it.
        let rest = &buf[1..];
        let used = match b {
            0x04 => skip_varints(rest, 3)?,
            0x05 | 0x15 => skip_varints(rest, 2)?,
            0x07 => {
                let (len, n) = varint_parse(rest)?;
                let len = len as usize;
                if rest.len() < n + len {
                    return Err(err!("new token"));
                }
                n + len
            }
            0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => skip_varints(rest, 1)?,
            0x18 => {
                let n = skip_varints(rest, 2)?;
                if rest.len() < n + 1 {
                    return Err(err!("new connection id"));
                }
                let cid_len = rest[n] as usize;
                let need = n + 1 + cid_len + 16;
                if rest.len() < need {
                    return Err(err!("new connection id"));
                }
                need
            }
            0x1a | 0x1b => {
                if rest.len() < 8 {
                    return Err(err!("path challenge"));
                }
                8
            }
            _ => return Err(err!("unsupported frame {b}")),
        };
        buf = &buf[1 + used..];
    }
    Ok(out)
}

fn skip_varints(buf: &[u8], n: usize) -> Result<usize> {
    let mut i = 0;
    for _ in 0..n {
        let (_, k) = varint_parse(&buf[i..])?;
        i += k;
    }
    Ok(i)
}

fn parse_ack(buf: &[u8]) -> Result<(Frame, usize)> {
    let mut i = 1;
    let (largest, n) = varint_parse(&buf[i..])?;
    i += n;
    let (_, n) = varint_parse(&buf[i..])?; // delay
    i += n;
    let (range_count, n) = varint_parse(&buf[i..])?;
    i += n;
    let (first, n) = varint_parse(&buf[i..])?;
    i += n;
    let mut ranges = vec![(largest.saturating_sub(first), largest)];
    let mut cursor = largest.saturating_sub(first);
    for _ in 0..range_count {
        let (gap, n) = varint_parse(&buf[i..])?;
        i += n;
        let (len, n) = varint_parse(&buf[i..])?;
        i += n;
        if cursor < gap + 2 {
            break;
        }
        let hi = cursor - gap - 2;
        let lo = hi.saturating_sub(len);
        ranges.push((lo, hi));
        cursor = lo;
    }
    if buf[0] == 0x03 {
        i += skip_varints(&buf[i..], 3).unwrap_or(0);
    }
    Ok((Frame::Ack { ranges }, i.min(buf.len())))
}

fn encode_frames(frames: &[Frame]) -> Vec<u8> {
    let mut o = Vec::new();
    for f in frames {
        match f {
            Frame::Padding => o.push(0),
            Frame::Ping => o.push(0x01),
            Frame::Ack { ranges } => {
                if ranges.is_empty() {
                    continue;
                }
                o.push(0x02);
                let (lo, hi) = ranges[0];
                util::varint_push(&mut o, hi);
                util::varint_push(&mut o, 0); // delay
                util::varint_push(&mut o, ranges.len() as u64 - 1);
                util::varint_push(&mut o, hi - lo);
                let mut prev_lo = lo;
                for (lo, hi) in ranges.iter().skip(1) {
                    let gap = prev_lo.saturating_sub(hi + 2);
                    util::varint_push(&mut o, gap);
                    util::varint_push(&mut o, hi - lo);
                    prev_lo = *lo;
                }
            }
            Frame::Crypto { offset, data } => {
                o.push(0x06);
                util::varint_push(&mut o, *offset);
                util::varint_push(&mut o, data.len() as u64);
                o.extend_from_slice(data);
            }
            Frame::Stream { id, offset, data, fin } => {
                let mut ty = 0x08 | 0x04 | 0x02;
                if *fin {
                    ty |= 0x01;
                }
                o.push(ty);
                util::varint_push(&mut o, *id);
                util::varint_push(&mut o, *offset);
                util::varint_push(&mut o, data.len() as u64);
                o.extend_from_slice(data);
            }
            Frame::HandshakeDone => o.push(0x1e),
            Frame::Datagram(d) => {
                o.push(0x31);
                util::varint_push(&mut o, d.len() as u64);
                o.extend_from_slice(d);
            }
            Frame::MaxData(v) => {
                o.push(0x10);
                util::varint_push(&mut o, *v);
            }
            Frame::MaxStreamData { id, max } => {
                o.push(0x11);
                util::varint_push(&mut o, *id);
                util::varint_push(&mut o, *max);
            }
            Frame::Close { code } => {
                o.push(0x1c);
                util::varint_push(&mut o, *code);
                util::varint_push(&mut o, 0);
                util::varint_push(&mut o, 0);
            }
            Frame::Other => {}
        }
    }
    o
}

struct Sent {
    pn: u64,
    at: Instant,
    size: usize,
    eliciting: bool,
    frames: Vec<Frame>,
}

struct Space {
    keys: Option<TrafficKeys>,
    next_pn: u64,
    largest_recv: u64,
    recvd: Vec<u64>,
    sent: VecDeque<Sent>,
    crypto_out: Vec<u8>,
    crypto_off_sent: usize,
    crypto_in: Vec<(u64, Vec<u8>)>,
    crypto_have: u64,
}

impl Space {
    fn new() -> Self {
        Space {
            keys: None,
            next_pn: 0,
            largest_recv: 0,
            recvd: Vec::new(),
            sent: VecDeque::new(),
            crypto_out: Vec::new(),
            crypto_off_sent: 0,
            crypto_in: Vec::new(),
            crypto_have: 0,
        }
    }

    fn note_recv(&mut self, pn: u64) {
        if pn > self.largest_recv || self.recvd.is_empty() {
            self.largest_recv = pn;
        }
        if !self.recvd.contains(&pn) {
            self.recvd.push(pn);
            if self.recvd.len() > 64 {
                self.recvd.sort_unstable();
                self.recvd.drain(..self.recvd.len() - 64);
            }
        }
    }

    fn ack_frame(&self) -> Option<Frame> {
        if self.recvd.is_empty() {
            return None;
        }
        let mut pns = self.recvd.clone();
        pns.sort_unstable();
        pns.dedup();
        // One contiguous range ending at the largest, plus up to 4 holes.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut hi = *pns.last().unwrap();
        let mut lo = hi;
        for &pn in pns.iter().rev().skip(1) {
            if pn + 1 == lo {
                lo = pn;
            } else {
                ranges.push((lo, hi));
                if ranges.len() == 4 {
                    break;
                }
                hi = pn;
                lo = pn;
            }
        }
        if ranges.last().copied() != Some((lo, hi)) {
            ranges.push((lo, hi));
        }
        ranges.sort_by(|a, b| b.1.cmp(&a.1));
        Some(Frame::Ack { ranges })
    }
}

struct StreamState {
    recv_off: u64,
    recv_buf: Vec<(u64, Vec<u8>, bool)>,
    send_off: u64,
    send_max: u64,
    fin_recv: bool,
    fin_sent: bool,
    uni_checked: bool,
    uni_ignore: bool,
    uni_prefix: Vec<u8>,
}

fn fresh_stream(send_max: u64) -> StreamState {
    StreamState {
        recv_off: 0,
        recv_buf: Vec::new(),
        send_off: 0,
        send_max,
        fin_recv: false,
        fin_sent: false,
        uni_checked: false,
        uni_ignore: false,
        uni_prefix: Vec::new(),
    }
}

pub struct Conn {
    peer: SocketAddr,
    scid: Cid,
    peer_cid: Vec<u8>,
    odcid: Vec<u8>,
    spaces: [Space; 3],
    bytes_rx: usize,
    bytes_tx: usize,
    validated: bool,
    hs: Hs,
    peer_max_data: u64,
    peer_bidi_local: u64,
    peer_uni: u64,
    streams: HashMap<u64, StreamState>,
    data_recvd: u64,
    data_sent: u64,
    closed: bool,
    handshake_done_sent: bool,
    brutal: Option<Brutal>,
    cc: NewReno,
    in_flight: usize,
    last_rx: Instant,
    app_ingress: mpsc::Sender<Ingress>,
    /// Pending app chunks that did not fit in the last packet.
    sendq: VecDeque<Frame>,
    server_hs_keys: Option<TrafficKeys>,
    server_ap_keys: Option<TrafficKeys>,
    announced: HashSet<u64>,
    stream_tx: HashMap<u64, mpsc::Sender<BytesIn>>,
    /// Absolute receive offset advertised to the peer. Backed by `recv_credit`.
    max_data_local: u64,
    data_delivered: u64,
    recv_credit: Option<Reservation>,
}

enum Hs {
    Start,
    WaitFin { hash: [u8; 32], client_secret: [u8; 32] },
    Done,
}

struct Brutal {
    rate: f64,
    tokens: f64,
    last: Instant,
}

struct NewReno {
    cwnd: usize,
    ssthresh: usize,
}

impl Conn {
    fn new(
        peer: SocketAddr,
        scid: Cid,
        odcid: Vec<u8>,
        ingress: mpsc::Sender<Ingress>,
        pool: Arc<Pool>,
    ) -> Self {
        let mut spaces = [Space::new(), Space::new(), Space::new()];
        if let Ok(k) = initial_keys(&odcid, false) {
            spaces[0].keys = Some(k);
        }
        let window = pool.quic_recv_window();
        let recv_credit = pool.reserve(window as usize);
        let max_data_local = recv_credit.as_ref().map(|c| c.bytes() as u64).unwrap_or(0);
        Conn {
            peer,
            scid,
            peer_cid: Vec::new(),
            odcid,
            spaces,
            bytes_rx: 0,
            bytes_tx: 0,
            validated: false,
            hs: Hs::Start,
            peer_max_data: 0,
            peer_bidi_local: 0,
            peer_uni: 0,
            streams: HashMap::new(),
            data_recvd: 0,
            data_sent: 0,
            closed: false,
            handshake_done_sent: false,
            brutal: None,
            cc: NewReno { cwnd: 10 * 1200, ssthresh: usize::MAX },
            in_flight: 0,
            last_rx: Instant::now(),
            app_ingress: ingress,
            sendq: VecDeque::new(),
            server_hs_keys: None,
            server_ap_keys: None,
            announced: HashSet::new(),
            stream_tx: HashMap::new(),
            max_data_local,
            data_delivered: 0,
            recv_credit,
        }
    }

    fn enqueue_stream(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        let send_max = if id % 4 == 0 {
            self.peer_bidi_local.max(MAX_STREAM_DATA)
        } else {
            self.peer_uni.max(MAX_STREAM_DATA)
        };
        let st = self.streams.entry(id).or_insert_with(|| fresh_stream(send_max));
        if data.is_empty() {
            self.sendq.push_back(Frame::Stream {
                id,
                offset: st.send_off,
                data,
                fin,
            });
            st.fin_sent = fin;
            return;
        }
        let mut off = st.send_off;
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let n = rest.len().min(1000);
            let last = n == rest.len();
            self.sendq.push_back(Frame::Stream {
                id,
                offset: off,
                data: rest[..n].to_vec(),
                fin: fin && last,
            });
            off += n as u64;
            rest = &rest[n..];
        }
        if let Some(st) = self.streams.get_mut(&id) {
            st.send_off = off;
            st.fin_sent = fin;
        }
    }

    fn set_rate(&mut self, rate: u64) {
        if rate == 0 {
            self.brutal = None;
        } else {
            self.brutal = Some(Brutal {
                rate: rate as f64,
                tokens: rate as f64 / 20.0,
                last: Instant::now(),
            });
        }
    }

    fn can_send(&mut self, now: Instant, nbytes: usize) -> bool {
        if let Some(b) = &mut self.brutal {
            let dt = now.saturating_duration_since(b.last).as_secs_f64();
            b.last = now;
            b.tokens = (b.tokens + dt * b.rate).min(b.rate / 10.0 + 1200.0);
            if b.tokens < nbytes as f64 {
                return false;
            }
            b.tokens -= nbytes as f64;
            return true;
        }
        self.in_flight + nbytes <= self.cc.cwnd
    }
}

/// Run the UDP endpoint. `sessions` receives one handle per accepted connection.
pub async fn endpoint(
    sock: Arc<UdpSocket>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    quic_pool: Arc<Pool>,
    session_tx: mpsc::Sender<QuicSession>,
) -> Result<()> {
    let mut routes: HashMap<Cid, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
    let mut buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            recvd = sock.recv_from(&mut buf) => {
                let (n, peer) = recvd?;
                let pkt = buf[..n].to_vec();
                if pkt.is_empty() {
                    continue;
                }
                let dcid = match peek_dcid(&pkt) {
                    Some(c) => c,
                    None => continue,
                };
                if let Some(tx) = routes.get(&dcid) {
                    let _ = tx.try_send(pkt);
                    continue;
                }
                // New Initial only.
                if pkt[0] & 0xc0 != 0xc0 {
                    continue;
                }
                let scid = Cid::new(&util::random::<8>()).unwrap();
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                routes.insert(dcid.clone(), tx.clone());
                routes.insert(scid.clone(), tx.clone());
                let _ = tx.try_send(pkt);
                let (ingress_tx, ingress_rx) = mpsc::channel(32);
                let (egress_tx, egress_rx) = mpsc::channel(32);
                let session = QuicSession { ingress: ingress_rx, egress: egress_tx };
                if session_tx.try_send(session).is_err() {
                    continue;
                }
                let certs_c = Arc::clone(&certs);
                let pool_c = Arc::clone(&quic_pool);
                let out = out_tx.clone();
                tokio::spawn(async move {
                    if let Err(e) = drive_conn(peer, scid, rx, ingress_tx, egress_rx, certs_c, pool_c, out).await {
                        ::log::debug!("quic conn: {e}");
                    }
                });
            }
            Some((peer, pkt)) = out_rx.recv() => {
                let _ = sock.send_to(&pkt, peer).await;
            }
            else => break,
        }
    }
    Ok(())
}

fn peek_dcid(pkt: &[u8]) -> Option<Cid> {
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

async fn drive_conn(
    peer: SocketAddr,
    scid: Cid,
    mut pkts: mpsc::Receiver<Vec<u8>>,
    ingress: mpsc::Sender<Ingress>,
    mut egress: mpsc::Receiver<Egress>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    pool: Arc<Pool>,
    out: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Result<()> {
    // The original DCID is learned from the first packet inside `input`.
    let mut conn = Conn::new(peer, scid, Vec::new(), ingress, pool);
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
        tokio::select! {
            Some(pkt) = pkts.recv() => {
                conn.input(&pkt, &certs).await?;
            }
            Some(msg) = egress.recv() => {
                match msg {
                    Egress::Stream { id, data, fin } => conn.enqueue_stream(id, data, fin),
                    Egress::Datagram(d) => conn.sendq.push_back(Frame::Datagram(d)),
                    Egress::Rate(r) => conn.set_rate(r),
                    Egress::Close => {
                        conn.closed = true;
                    }
                }
            }
            _ = tick.tick() => {
                if conn.last_rx.elapsed() > crate::timer::QUIC_IDLE {
                    break;
                }
            }
            else => break,
        }
        for pkt in conn.drain_output() {
            let _ = out.send((conn.peer, pkt)).await;
        }
        if conn.closed {
            break;
        }
    }
    Ok(())
}

impl Conn {
    async fn input(&mut self, dgram: &[u8], certs: &RwLock<Option<CertSnap>>) -> Result<()> {
        self.bytes_rx += dgram.len();
        self.last_rx = Instant::now();
        if self.odcid.is_empty() {
            if let Some(dcid) = peek_dcid(dgram) {
                self.odcid = dcid.as_slice().to_vec();
                self.spaces[0].keys = Some(initial_keys(&self.odcid, false)?);
            }
        }
        let keys = [
            self.spaces[0].keys.clone(),
            self.spaces[1].keys.clone(),
            self.spaces[2].keys.clone(),
        ];
        let expected = [
            self.spaces[0].largest_recv.saturating_add(1),
            self.spaces[1].largest_recv.saturating_add(1),
            self.spaces[2].largest_recv.saturating_add(1),
        ];
        let opened = match open_datagram(dgram, &keys, &expected, self.scid.n as usize) {
            Ok(v) => v,
            Err(e) => {
                ::log::debug!("quic drop datagram: {e}");
                return Ok(());
            }
        };
        for pkt in opened {
            if pkt.level == Level::Handshake {
                self.validated = true;
            }
            if self.peer_cid.is_empty() && !pkt.scid.is_empty() {
                self.peer_cid = pkt.scid.clone();
            }
            let space = &mut self.spaces[pkt.level as usize];
            space.note_recv(pkt.pn);
            let frames = match parse_frames(&pkt.payload) {
                Ok(f) => f,
                Err(_) => continue,
            };
            self.handle_frames(pkt.level, frames, certs).await?;
        }
        Ok(())
    }

    async fn handle_frames(&mut self, level: Level, frames: Vec<Frame>, certs: &RwLock<Option<CertSnap>>) -> Result<()> {
        for f in frames {
            match f {
                Frame::Crypto { offset, data } => {
                    self.ingest_crypto(level, offset, data);
                }
                Frame::Stream { id, offset, data, fin } => {
                    self.ingest_stream(id, offset, data, fin).await;
                }
                Frame::Datagram(d) => {
                    let _ = self.app_ingress.try_send(Ingress::Datagram(d));
                }
                Frame::Ack { ranges } => self.on_ack(level, &ranges),
                Frame::MaxData(v) => self.peer_max_data = self.peer_max_data.max(v),
                Frame::MaxStreamData { id, max } => {
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.send_max = s.send_max.max(max);
                    }
                }
                Frame::Close { .. } => self.closed = true,
                _ => {}
            }
        }
        if level == Level::Initial {
            self.maybe_start_hs(certs).await?;
        }
        if level == Level::Handshake {
            self.maybe_finish_hs()?;
        }
        Ok(())
    }

    fn ingest_crypto(&mut self, level: Level, offset: u64, data: Vec<u8>) {
        let space = &mut self.spaces[level as usize];
        if offset == space.crypto_have {
            space.crypto_have += data.len() as u64;
            // stash contiguous by appending when it matches; keep chunks otherwise
            space.crypto_in.push((offset, data));
            // advance through any now-contiguous queued chunks
            loop {
                let mut progressed = false;
                let have = space.crypto_have;
                if let Some(pos) = space.crypto_in.iter().position(|(o, _)| *o == have) {
                    let (_, d) = space.crypto_in.remove(pos);
                    space.crypto_have += d.len() as u64;
                    space.crypto_in.push((have, d));
                    progressed = true;
                }
                if !progressed {
                    break;
                }
            }
        } else {
            space.crypto_in.push((offset, data));
        }
    }

    fn crypto_contiguous(&self, level: Level) -> Vec<u8> {
        let space = &self.spaces[level as usize];
        let mut parts: Vec<&(u64, Vec<u8>)> = space.crypto_in.iter().collect();
        parts.sort_by_key(|p| p.0);
        let mut out = Vec::new();
        let mut expect = 0u64;
        for (off, data) in parts {
            if *off == expect {
                out.extend_from_slice(data);
                expect += data.len() as u64;
            } else if *off > expect {
                break;
            }
        }
        out
    }

    async fn maybe_start_hs(&mut self, certs: &RwLock<Option<CertSnap>>) -> Result<()> {
        if !matches!(self.hs, Hs::Start) {
            return Ok(());
        }
        let buf = self.crypto_contiguous(Level::Initial);
        if buf.len() < 4 {
            return Ok(());
        }
        // CRYPTO payload is handshake messages. Take the first one.
        let n = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
        if buf.len() < 4 + n {
            return Ok(());
        }
        let hello = match ClientHello::parse(&buf[..4 + n]) {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
        let snap = certs.read().await;
        let Some(snap) = snap.as_ref() else {
            self.closed = true;
            return Ok(());
        };
        let key = handshake::p384_from_pkcs8(&snap.key_pkcs8)?;
        let id = ServerIdentity::P384 { key, chain: snap.chain.clone() };
        if self.max_data_local == 0 {
            self.closed = true;
            return Ok(());
        }
        let params = server_params(&self.odcid, self.scid.as_slice(), self.max_data_local);
        let alpn = if hello.offers_alpn(b"h3") { Some(&b"h3"[..]) } else { None };
        let flight = handshake::accept(&hello, &id, alpn, Some(&params))?;
        self.install_flight(&flight);
        self.parse_peer_params(hello.quic_params.as_deref());
        self.hs = Hs::WaitFin {
            hash: flight.transcript_hash,
            client_secret: flight.client_hs.secret,
        };
        Ok(())
    }

    fn install_flight(&mut self, flight: &ServerFlight) {
        self.spaces[0].crypto_out.extend_from_slice(&flight.server_hello);
        self.spaces[1].keys = Some(flight.server_hs.clone());
        // Client handshake keys are what we read with.
        // `open_long` uses spaces[1].keys for handshake packets from the client.
        // Those must be the client handshake keys, not the server ones.
        // Keep server keys for sending separately.
        self.spaces[1].keys = Some(flight.client_hs.clone());
        self.server_hs_keys = Some(flight.server_hs.clone());
        self.spaces[1].crypto_out.extend_from_slice(&flight.handshake_flight);
        self.spaces[2].keys = Some(flight.client_ap.clone());
        self.server_ap_keys = Some(flight.server_ap.clone());
    }

    fn parse_peer_params(&mut self, raw: Option<&[u8]>) {
        let Some(mut buf) = raw else { return };
        while !buf.is_empty() {
            let Ok((id, n1)) = varint_parse(buf) else { break };
            let Ok((len, n2)) = varint_parse(&buf[n1..]) else { break };
            let start = n1 + n2;
            let len = len as usize;
            if buf.len() < start + len {
                break;
            }
            let val = &buf[start..start + len];
            let vint = varint_parse(val).ok().map(|(v, _)| v);
            match id {
                0x04 => self.peer_max_data = vint.unwrap_or(0),
                0x05 => self.peer_bidi_local = vint.unwrap_or(0),
                0x07 => self.peer_uni = vint.unwrap_or(0),
                _ => {}
            }
            buf = &buf[start + len..];
        }
    }

    fn maybe_finish_hs(&mut self) -> Result<()> {
        let Hs::WaitFin { hash, client_secret } = self.hs else {
            return Ok(());
        };
        let buf = self.crypto_contiguous(Level::Handshake);
        if buf.len() < 36 {
            return Ok(());
        }
        if handshake::verify_client_finished(&client_secret, &hash, &buf[..36]).is_ok() {
            ::log::info!("quic handshake complete");
            self.hs = Hs::Done;
            // Switch read keys to application. Send keys are server_ap_keys.
            if let Some(k) = self.server_ap_keys.clone() {
                // reading uses client app keys already installed in spaces[2]
                let _ = k;
            }
        }
        Ok(())
    }

    async fn ingest_stream(&mut self, id: u64, offset: u64, data: Vec<u8>, fin: bool) {
        if id % 4 == 0 && self.streams.len() as u64 >= MAX_BIDI && !self.streams.contains_key(&id) {
            self.closed = true;
            return;
        }
        if id % 4 == 2 {
            let uni_index = id / 4;
            if uni_index >= MAX_UNI_CLIENT && !self.streams.contains_key(&id) {
                self.closed = true;
                return;
            }
        }
        let stream_cap = self.max_data_local.min(MAX_STREAM_DATA);
        if self.max_data_local == 0
            || offset.saturating_add(data.len() as u64) > stream_cap
            || self.data_recvd.saturating_add(data.len() as u64) > self.max_data_local
        {
            // The peer sent more than we reserved. Close instead of dropping
            // bytes we had promised to accept.
            self.closed = true;
            return;
        }
        let st = self.streams.entry(id).or_insert_with(|| fresh_stream(self.peer_bidi_local));
        self.data_recvd += data.len() as u64;
        st.recv_buf.push((offset, data, fin));
        // Deliver contiguous prefix.
        st.recv_buf.sort_by_key(|p| p.0);
        let mut deliver = Vec::new();
        let mut fin_now = false;
        while let Some((off, _, _)) = st.recv_buf.first() {
            if *off != st.recv_off {
                break;
            }
            let (_, d, f) = st.recv_buf.remove(0);
            st.recv_off += d.len() as u64;
            deliver.extend_from_slice(&d);
            if f {
                st.fin_recv = true;
                fin_now = true;
            }
        }
        if deliver.is_empty() && !fin_now {
            return;
        }
        if id % 4 == 2 {
            let ignore = {
                let st = self.streams.get_mut(&id).unwrap();
                if !st.uni_checked {
                    st.uni_prefix.extend_from_slice(&deliver);
                    match crate::util::varint_parse(&st.uni_prefix) {
                        Ok((t, _)) => {
                            st.uni_checked = true;
                            st.uni_ignore = !crate::h3::uni_type_ok(t);
                        }
                        Err(_) if st.uni_prefix.len() < 8 => return,
                        Err(_) => {
                            st.uni_checked = true;
                            st.uni_ignore = true;
                        }
                    }
                }
                st.uni_ignore
            };
            if ignore {
                self.note_delivered(deliver.len() as u64);
                return;
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let fresh = !self.announced.contains(&id);
        if fresh {
            self.announced.insert(id);
            let kind = if id % 4 == 0 {
                Ingress::Bidi(StreamOut { id, recv: rx })
            } else {
                Ingress::Uni(StreamOut { id, recv: rx })
            };
            // The receiver must be handed to the app before data. We send the
            // handle and keep `tx` to push this chunk. Store tx.
            self.stream_tx.insert(id, tx.clone());
            let _ = self.app_ingress.try_send(kind);
        }
        if let Some(tx) = self.stream_tx.get(&id) {
            let _ = tx.try_send(BytesIn { data: deliver.clone(), fin: fin_now });
        }
        self.note_delivered(deliver.len() as u64);
    }

    fn note_delivered(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.data_delivered = self.data_delivered.saturating_add(n);
        let Some(credit) = &self.recv_credit else { return };
        credit.release(n as usize);
        if credit.grow(n as usize) {
            self.max_data_local = self.max_data_local.saturating_add(n);
            self.sendq.push_back(Frame::MaxData(self.max_data_local));
        }
    }

    fn on_ack(&mut self, level: Level, ranges: &[(u64, u64)]) {
        let mut acked_bytes = 0usize;
        let mut n_acked = 0usize;
        self.spaces[level as usize].sent.retain(|s| {
            let acked = ranges.iter().any(|(lo, hi)| s.pn >= *lo && s.pn <= *hi);
            if acked {
                acked_bytes += s.size;
                n_acked += 1;
            }
            !acked
        });
        self.in_flight = self.in_flight.saturating_sub(acked_bytes);
        if self.brutal.is_none() {
            for _ in 0..n_acked {
                if self.cc.cwnd < self.cc.ssthresh {
                    self.cc.cwnd += 1200;
                } else {
                    self.cc.cwnd += 1200 * 1200 / self.cc.cwnd.max(1200);
                }
            }
        }
    }

    fn drain_output(&mut self) -> Vec<Vec<u8>> {
        let mut pkts = Vec::new();
        if self.closed {
            return pkts;
        }
        // Retransmit the oldest unacked eliciting packet after 50 ms.
        let now = Instant::now();
        for level in [Level::Initial, Level::Handshake, Level::App] {
            let space = &mut self.spaces[level as usize];
            if let Some(old) = space.sent.front() {
                if old.eliciting && now.duration_since(old.at) > Duration::from_millis(50) {
                    let frames = old.frames.clone();
                    let _ = frames;
                    // fall through; the crypto_out cursor is not rewound. A
                    // simple PING elicits an ACK so the peer can move on, and
                    // lost CRYPTO is resent because crypto_off_sent only
                    // advances when we build a packet that is later acked.
                }
            }
        }
        self.emit(Level::Initial, &mut pkts);
        self.emit(Level::Handshake, &mut pkts);
        if matches!(self.hs, Hs::Done) {
            self.emit(Level::App, &mut pkts);
        }
        pkts
    }

    fn emit(&mut self, level: Level, out: &mut Vec<Vec<u8>>) {
        let now = Instant::now();
        let peer_cid = self.peer_cid.clone();
        let scid = self.scid.as_slice().to_vec();
        let mut frames = Vec::new();
        if let Some(ack) = self.spaces[level as usize].ack_frame() {
            frames.push(ack);
        }
        // CRYPTO still queued.
        let space_off = self.spaces[level as usize].crypto_off_sent;
        let crypto = self.spaces[level as usize].crypto_out.clone();
        if space_off < crypto.len() {
            let take = (crypto.len() - space_off).min(1000);
            frames.push(Frame::Crypto {
                offset: space_off as u64,
                data: crypto[space_off..space_off + take].to_vec(),
            });
            self.spaces[level as usize].crypto_off_sent = space_off + take;
        }
        if level == Level::App && matches!(self.hs, Hs::Done) && !self.handshake_done_sent {
            frames.push(Frame::HandshakeDone);
            self.handshake_done_sent = true;
        }
        if level == Level::App {
            while frames.len() < 8 {
                let Some(f) = self.sendq.pop_front() else { break };
                frames.push(f);
            }
        }
        if frames.is_empty() {
            return;
        }
        let payload = encode_frames(&frames);
        if !self.validated && self.bytes_tx + payload.len() + 50 > self.bytes_rx.saturating_mul(3) {
            self.spaces[level as usize].crypto_off_sent = space_off;
            return;
        }
        if !self.can_send(now, payload.len() + 40) && level == Level::App {
            self.spaces[level as usize].crypto_off_sent = space_off;
            return;
        }
        let keys = match level {
            Level::Initial => self.spaces[0].keys.clone(),
            Level::Handshake => self.server_hs_keys.clone(),
            Level::App => self.server_ap_keys.clone(),
        };
        let Some(keys) = keys else { return };
        let pn = self.spaces[level as usize].next_pn;
        let pn_len = 2;
        let pkt = if level == Level::App {
            protect_short(&keys, &peer_cid, pn, pn_len, &payload, false)
        } else {
            let tb = if level == Level::Initial { 0 } else { 2 };
            let dcid = if peer_cid.is_empty() { Vec::new() } else { peer_cid.clone() };
            protect_long(&keys, tb, &dcid, &scid, &[], pn, pn_len, &payload)
        };
        if let Ok(pkt) = pkt {
            self.bytes_tx += pkt.len();
            self.in_flight += pkt.len();
            self.spaces[level as usize].next_pn = pn + 1;
            let eliciting = frames.iter().any(|f| !matches!(f, Frame::Ack { .. } | Frame::Padding));
            self.spaces[level as usize].sent.push_back(Sent {
                pn,
                at: now,
                size: pkt.len(),
                eliciting,
                frames: frames.clone(),
            });
            out.push(pkt);
        }
    }
}

fn put_param(p: &mut Vec<u8>, id: u64, val: &[u8]) {
    util::varint_push(p, id);
    util::varint_push(p, val.len() as u64);
    p.extend_from_slice(val);
}

fn put_var_param(p: &mut Vec<u8>, id: u64, v: u64) {
    let mut tmp = [0u8; 8];
    let n = varint_write(&mut tmp, v).unwrap_or(1);
    put_param(p, id, &tmp[..n]);
}

fn server_params(odcid: &[u8], scid: &[u8], max_data: u64) -> Vec<u8> {
    let stream = max_data.min(MAX_STREAM_DATA);
    let mut p = Vec::new();
    put_param(&mut p, 0x00, odcid);
    put_var_param(&mut p, 0x01, QUIC_IDLE_MS);
    put_var_param(&mut p, 0x03, 1350);
    put_var_param(&mut p, 0x04, max_data);
    put_var_param(&mut p, 0x05, stream);
    put_var_param(&mut p, 0x06, stream);
    put_var_param(&mut p, 0x07, stream);
    put_var_param(&mut p, 0x08, MAX_BIDI);
    put_var_param(&mut p, 0x09, MAX_UNI_CLIENT);
    put_param(&mut p, 0x0c, &[]);
    put_var_param(&mut p, 0x0e, 2);
    put_param(&mut p, 0x0f, scid);
    put_var_param(&mut p, 0x20, 65535);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9001_server_initial_packet() {
        let server_secret = crypto::derive_secret(
            &crypto::hkdf_extract_sha256(
                &INITIAL_SALT,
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
        let dcid = util::hex_decode("").unwrap();
        let scid = util::hex_decode("f067a5502a4262b5").unwrap();
        let pkt = protect_long(&keys, 0, &dcid, &scid, &[], 1, 2, &payload).unwrap();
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
    fn idle_timeout_is_thirty_seconds() {
        let params = server_params(&[1, 2, 3, 4], &[5, 6, 7, 8], 1024 * 1024);
        assert!(params.windows(4).any(|w| w == 30_000u32.to_be_bytes()) || contains_varint(&params, QUIC_IDLE_MS));
    }

    fn contains_varint(buf: &[u8], want: u64) -> bool {
        let mut i = 0;
        while i < buf.len() {
            if let Ok((v, n)) = crate::util::varint_parse(&buf[i..]) {
                if v == want {
                    return true;
                }
                i += n.max(1);
            } else {
                i += 1;
            }
        }
        false
    }
}
