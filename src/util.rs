//! Hex, base64, QUIC varints, and clock helpers. No heap growth on the
//! varint writers: callers pass a fixed buffer.

use crate::Result;

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Global token bucket: at most `burst` events at once, refilled at
/// `per_sec` tokens a second. Lock-light and allocation-free; used to bound
/// how often decoy pages may spend CPU, whoever asks.
pub struct RateGate {
    burst: f64,
    per_sec: f64,
    state: std::sync::Mutex<(f64, std::time::Instant)>,
}

impl RateGate {
    pub fn new(burst: u32, per_sec: u32) -> Self {
        RateGate {
            burst: burst as f64,
            per_sec: per_sec as f64,
            state: std::sync::Mutex::new((burst as f64, std::time::Instant::now())),
        }
    }

    /// Take one token now; false when the bucket is empty.
    pub fn try_take(&self) -> bool {
        self.take_at(std::time::Instant::now())
    }

    /// [`RateGate::try_take`] at a given instant (tests drive the clock).
    pub fn take_at(&self, now: std::time::Instant) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dt = now.saturating_duration_since(g.1).as_secs_f64();
        g.0 = (g.0 + dt * self.per_sec).min(self.burst);
        g.1 = g.1.max(now);
        if g.0 >= 1.0 {
            g.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

pub fn random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(err!("odd hex length"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(err!("bad hex digit")),
    }
}

pub fn hex_decode_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = hex_decode(s)?;
    v.try_into().map_err(|_| err!("expected {N} bytes"))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64_encode(data: &[u8]) -> String {
    b64_encode_tab(data, B64, true)
}

pub fn b64url_encode(data: &[u8]) -> String {
    b64_encode_tab(data, B64URL, false)
}

fn b64_encode_tab(data: &[u8], tab: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(tab[((n >> 18) & 63) as usize] as char);
        out.push(tab[((n >> 12) & 63) as usize] as char);
        out.push(tab[((n >> 6) & 63) as usize] as char);
        out.push(tab[(n & 63) as usize] as char);
        i += 3;
    }
    if i < data.len() {
        let rem = data.len() - i;
        let mut n = (data[i] as u32) << 16;
        if rem == 2 {
            n |= (data[i + 1] as u32) << 8;
        }
        out.push(tab[((n >> 18) & 63) as usize] as char);
        out.push(tab[((n >> 12) & 63) as usize] as char);
        if rem == 2 {
            out.push(tab[((n >> 6) & 63) as usize] as char);
            if pad {
                out.push('=');
            }
        } else if pad {
            out.push('=');
            out.push('=');
        }
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    b64_decode_inner(s, false)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    b64_decode_inner(s, true)
}

fn b64_val(c: u8, url: bool) -> Result<u8> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' if !url => Ok(62),
        b'/' if !url => Ok(63),
        b'-' if url => Ok(62),
        b'_' if url => Ok(63),
        _ => Err(err!("bad base64")),
    }
}

fn b64_decode_inner(s: &str, url: bool) -> Result<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut nbits: u32 = 0;
    for &c in bytes {
        if c == b'\n' || c == b'\r' || c == b' ' {
            continue;
        }
        let v = b64_val(c, url).or_else(|_| b64_val(c, !url))?;
        buf = (buf << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((buf >> nbits) as u8);
            buf &= (1 << nbits) - 1;
        }
    }
    Ok(out)
}

/// QUIC/HTTP3 variable-length integer. Returns (value, width).
pub fn varint_parse(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(err!("truncated varint"));
    }
    let prefix = buf[0] >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(err!("truncated varint"));
    }
    let mut v = (buf[0] & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | buf[i] as u64;
    }
    Ok((v, len))
}

pub fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

pub fn varint_write(buf: &mut [u8], v: u64) -> Result<usize> {
    let n = varint_len(v);
    if buf.len() < n {
        return Err(err!("varint buffer short"));
    }
    match n {
        1 => buf[0] = v as u8,
        2 => {
            buf[0] = (v >> 8) as u8 | 0x40;
            buf[1] = v as u8;
        }
        4 => {
            buf[0] = (v >> 24) as u8 | 0x80;
            buf[1] = (v >> 16) as u8;
            buf[2] = (v >> 8) as u8;
            buf[3] = v as u8;
        }
        _ => {
            buf[0] = (v >> 56) as u8 | 0xc0;
            buf[1] = (v >> 48) as u8;
            buf[2] = (v >> 40) as u8;
            buf[3] = (v >> 32) as u8;
            buf[4] = (v >> 24) as u8;
            buf[5] = (v >> 16) as u8;
            buf[6] = (v >> 8) as u8;
            buf[7] = v as u8;
        }
    }
    Ok(n)
}

pub fn varint_push(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 8];
    let n = varint_write(&mut tmp, v).expect("varint");
    out.extend_from_slice(&tmp[..n]);
}

pub fn read_u16(buf: &[u8]) -> Result<u16> {
    if buf.len() < 2 {
        return Err(err!("truncated u16"));
    }
    Ok(u16::from_be_bytes([buf[0], buf[1]]))
}

pub fn read_u24(buf: &[u8]) -> Result<usize> {
    if buf.len() < 3 {
        return Err(err!("truncated u24"));
    }
    Ok(((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize)
}

/// `NEXUS_POOL_LOG` is set: extra pool and queue logging for debugging.
/// Read once; the hot paths only load a cached bool.
pub fn pool_log() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("NEXUS_POOL_LOG").is_some())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    // subtle keeps the comparison from being optimized into an early exit
    use subtle::ConstantTimeEq;
    d.ct_eq(&0).into()
}

pub fn uuid_v4() -> [u8; 16] {
    let mut u = random::<16>();
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    u
}

pub fn uuid_parse(s: &str) -> Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    hex_decode_array(&hex)
}

pub fn uuid_format(u: &[u8; 16]) -> String {
    let h = hex_encode(u);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Password alphabet is 64 characters, so 24 chars is 144 bits.
pub fn gen_password() -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    let raw = random::<24>();
    raw.iter()
        .map(|b| ALPH[(b % 64) as usize] as char)
        .collect()
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

pub fn valid_domain(domain: &str) -> bool {
    if domain.len() < 3 || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    domain
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
        && !domain
            .split('.')
            .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-') || l.len() > 63)
}

/// Monotonic milliseconds since the first call (M17), offset by a day so 0
/// always reads as "long ago". A wall-clock step must not fire or postpone
/// an idle check.
pub fn mono_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 86_400_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        assert_eq!(hex_encode(&[0x0a, 0xff]), "0aff");
        assert_eq!(hex_decode("0aff").unwrap(), vec![0x0a, 0xff]);
    }

    #[test]
    fn b64_rfc() {
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(b64url_encode(&[0xff, 0xef]), "_-8");
        assert_eq!(b64url_decode("_-8").unwrap(), vec![0xff, 0xef]);
    }

    #[test]
    fn varints() {
        let cases = [0u64, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824];
        for v in cases {
            let mut buf = [0u8; 8];
            let n = varint_write(&mut buf, v).unwrap();
            let (got, gn) = varint_parse(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(gn, n);
        }
    }

    #[test]
    fn rate_gate_allows_a_burst_then_refills_at_its_rate() {
        use std::time::{Duration, Instant};
        let g = RateGate::new(3, 2);
        let t0 = Instant::now();
        assert!(g.take_at(t0));
        assert!(g.take_at(t0));
        assert!(g.take_at(t0));
        assert!(!g.take_at(t0), "the burst is spent");
        // 2 tokens a second: half a second brings one back, no more.
        let t1 = t0 + Duration::from_millis(500);
        assert!(g.take_at(t1));
        assert!(!g.take_at(t1));
        // A long pause refills to the burst and no further.
        let t2 = t1 + Duration::from_secs(60);
        for _ in 0..3 {
            assert!(g.take_at(t2));
        }
        assert!(!g.take_at(t2));
        // A clock that steps back neither panics nor mints tokens.
        assert!(!g.take_at(t0));
    }

    #[test]
    fn uuid_shape() {
        let u = uuid_v4();
        assert_eq!(u[6] >> 4, 4);
        assert_eq!(u[8] >> 6, 0b10);
        let s = uuid_format(&u);
        assert_eq!(uuid_parse(&s).unwrap(), u);
    }
}
