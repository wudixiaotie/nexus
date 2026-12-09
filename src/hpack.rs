//! HPACK and QPACK static-table decode, plus an uncompressed literal encoder.
//! Huffman codes are the ones in RFC 7541 Appendix B. QPACK indices are
//! 0-based (RFC 9204); HPACK indices are 1-based (RFC 7541).

use std::sync::OnceLock;

use crate::util::varint_parse;
use crate::Result;

pub type Header = (Vec<u8>, Vec<u8>);

const HUFF_CODE: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFF_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Canonical-code tables (L2): the HPACK code is canonical, so a code of
/// length L is valid when `code - first[L] < count[L]`, and its symbol is
/// `syms[offset[L] + code - first[L]]`. Decoding is one compare per bit,
/// with no hashing.
struct Canon {
    first: [u32; 31],
    count: [u32; 31],
    offset: [u32; 31],
    syms: [u16; 257],
}

fn canon() -> &'static Canon {
    static C: OnceLock<Canon> = OnceLock::new();
    C.get_or_init(|| {
        let mut all: Vec<(u8, u32, u16)> = HUFF_CODE
            .iter()
            .zip(HUFF_BITS.iter())
            .enumerate()
            .map(|(sym, (&code, &bits))| (bits, code, sym as u16))
            .collect();
        all.push((30, 0x3fff_ffff, 256));
        all.sort_unstable();
        let mut c = Canon {
            first: [0; 31],
            count: [0; 31],
            offset: [0; 31],
            syms: [0; 257],
        };
        for (i, &(bits, code, sym)) in all.iter().enumerate() {
            let l = bits as usize;
            if c.count[l] == 0 {
                c.first[l] = code;
                c.offset[l] = i as u32;
            }
            c.count[l] += 1;
            c.syms[i] = sym;
        }
        c
    })
}

pub fn huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    let t = canon();
    let mut out = Vec::with_capacity(input.len() * 8 / 5);
    let mut code: u32 = 0;
    let mut len: usize = 0;
    for &b in input {
        for k in (0..8).rev() {
            code = (code << 1) | ((b >> k) & 1) as u32;
            len += 1;
            if len > 30 {
                return Err(err!("huffman"));
            }
            if t.count[len] > 0 && code >= t.first[len] && code - t.first[len] < t.count[len] {
                let sym = t.syms[(t.offset[len] + code - t.first[len]) as usize];
                if sym == 256 {
                    return Err(err!("huffman eos"));
                }
                out.push(sym as u8);
                code = 0;
                len = 0;
            }
        }
    }
    // Padding: at most 7 bits, all ones (a prefix of EOS).
    if len > 7 {
        return Err(err!("huffman padding"));
    }
    if len > 0 && code != (1u32 << len) - 1 {
        return Err(err!("huffman padding bits"));
    }
    Ok(out)
}

fn read_int(buf: &[u8], first_mask: u8) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(err!("int truncated"));
    }
    let prefix = (buf[0] & first_mask) as u64;
    let max = first_mask as u64;
    if prefix < max {
        return Ok((prefix, 1));
    }
    let mut v = max;
    let mut m = 0u32;
    let mut i = 1;
    loop {
        if i >= buf.len() {
            return Err(err!("int truncated"));
        }
        let b = buf[i];
        v += ((b & 0x7f) as u64) << m;
        i += 1;
        m += 7;
        if m > 28 {
            return Err(err!("int too long"));
        }
        if b & 0x80 == 0 {
            break;
        }
    }
    Ok((v, i))
}

fn read_string(buf: &[u8]) -> Result<(Vec<u8>, usize)> {
    if buf.is_empty() {
        return Err(err!("string truncated"));
    }
    let huff = buf[0] & 0x80 != 0;
    let (len, n) = read_int(buf, 0x7f)?;
    let len = len as usize;
    if buf.len() < n + len {
        return Err(err!("string truncated"));
    }
    let raw = &buf[n..n + len];
    let s = if huff {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok((s, n + len))
}

/// HPACK static table, 1-based. Index 0 is unused.
fn hpack_static(i: usize) -> Option<(&'static [u8], &'static [u8])> {
    const T: &[(&str, &str)] = &[
        ("", ""),
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ];
    T.get(i).map(|(n, v)| (n.as_bytes(), v.as_bytes()))
}

pub fn decode_hpack(mut buf: &[u8]) -> Result<Vec<Header>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let b = buf[0];
        if b & 0x80 != 0 {
            let (idx, n) = read_int(buf, 0x7f)?;
            let (name, value) = hpack_static(idx as usize).ok_or_else(|| err!("hpack index"))?;
            out.push((name.to_vec(), value.to_vec()));
            buf = &buf[n..];
        } else if b & 0xe0 == 0x20 {
            let (_, n) = read_int(buf, 0x1f)?;
            buf = &buf[n..];
        } else {
            let indexed = b & 0xf0 != 0 || (b & 0x0f) != 0 && (b & 0xc0) == 0;
            // Literal: name is indexed when the prefix bits are non-zero.
            let (name_idx_mask, name_indexed) = if b & 0xc0 == 0x40 {
                (0x3f, true)
            } else if b & 0xf0 == 0x00 {
                (0x0f, (b & 0x0f) != 0)
            } else if b & 0xf0 == 0x10 {
                (0x0f, (b & 0x0f) != 0)
            } else {
                return Err(err!("hpack representation"));
            };
            let _ = indexed;
            let (idx, n) = read_int(buf, name_idx_mask)?;
            let mut i = n;
            let name = if name_indexed || idx > 0 {
                hpack_static(idx as usize)
                    .ok_or_else(|| err!("hpack name"))?
                    .0
                    .to_vec()
            } else {
                let (s, m) = read_string(&buf[i..])?;
                i += m;
                s
            };
            let (value, m) = read_string(&buf[i..])?;
            i += m;
            out.push((name, value));
            buf = &buf[i..];
        }
    }
    Ok(out)
}

/// QPACK static table, 0-based. Only the prefix the auth request needs is
/// required to be exact; later rows are here so indexed references resolve.
fn qpack_static(i: usize) -> Option<(&'static [u8], &'static [u8])> {
    const T: &[(&str, &str)] = &[
        (":authority", ""),
        (":path", "/"),
        ("age", "0"),
        ("content-disposition", ""),
        ("content-length", "0"),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("referer", ""),
        ("set-cookie", ""),
        (":method", "CONNECT"),
        (":method", "DELETE"),
        (":method", "GET"),
        (":method", "HEAD"),
        (":method", "OPTIONS"),
        (":method", "POST"),
        (":method", "PUT"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "103"),
        (":status", "200"),
        (":status", "304"),
        (":status", "404"),
        (":status", "503"),
        ("accept", "*/*"),
        ("accept", "application/dns-message"),
        ("accept-encoding", "gzip, deflate, br"),
        ("accept-ranges", "bytes"),
        ("access-control-allow-headers", "cache-control"),
        ("access-control-allow-headers", "content-type"),
        ("access-control-allow-origin", "*"),
        ("cache-control", "max-age=0"),
        ("cache-control", "max-age=2592000"),
        ("cache-control", "max-age=604800"),
        ("cache-control", "no-cache"),
        ("cache-control", "no-store"),
        ("cache-control", "public, max-age=31536000"),
        ("content-encoding", "br"),
        ("content-encoding", "gzip"),
        ("content-type", "application/dns-message"),
        ("content-type", "application/javascript"),
        ("content-type", "application/json"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-type", "image/gif"),
        ("content-type", "image/jpeg"),
        ("content-type", "image/png"),
        ("content-type", "text/css"),
        ("content-type", "text/html; charset=utf-8"),
        ("content-type", "text/plain"),
        ("content-type", "text/plain;charset=utf-8"),
        ("range", "bytes=0-"),
        ("strict-transport-security", "max-age=31536000"),
        (
            "strict-transport-security",
            "max-age=31536000; includesubdomains",
        ),
        (
            "strict-transport-security",
            "max-age=31536000; includesubdomains; preload",
        ),
        ("vary", "accept-encoding"),
        ("vary", "origin"),
        ("x-content-type-options", "nosniff"),
        ("x-xss-protection", "1; mode=block"),
        (":status", "100"),
        (":status", "204"),
        (":status", "206"),
        (":status", "302"),
        (":status", "400"),
        (":status", "403"),
        (":status", "421"),
        (":status", "425"),
        (":status", "500"),
        ("accept-language", ""),
        ("access-control-allow-credentials", "FALSE"),
        ("access-control-allow-credentials", "TRUE"),
        ("access-control-allow-headers", "*"),
        ("access-control-allow-methods", "get"),
        ("access-control-allow-methods", "get, post, options"),
        ("access-control-allow-methods", "options"),
        ("access-control-expose-headers", "content-length"),
        ("access-control-request-headers", "content-type"),
        ("access-control-request-method", "get"),
        ("access-control-request-method", "post"),
        ("alt-svc", "clear"),
        ("authorization", ""),
        (
            "content-security-policy",
            "script-src 'none'; object-src 'none'; base-uri 'none'",
        ),
        ("early-data", "1"),
        ("expect-ct", ""),
        ("forwarded", ""),
        ("if-range", ""),
        ("origin", ""),
        ("purpose", "prefetch"),
        ("server", ""),
        ("timing-allow-origin", "*"),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", ""),
        ("x-forwarded-for", ""),
        ("x-frame-options", "deny"),
        ("x-frame-options", "sameorigin"),
    ];
    T.get(i).map(|(n, v)| (n.as_bytes(), v.as_bytes()))
}

pub fn decode_qpack(buf: &[u8]) -> Result<Vec<Header>> {
    if buf.is_empty() {
        return Err(err!("qpack empty"));
    }
    let (ric, n1) = read_int(buf, 0xff)?;
    if ric != 0 {
        return Err(err!("qpack dynamic table"));
    }
    if buf.len() < n1 + 1 {
        return Err(err!("qpack base"));
    }
    // Delta Base is a 7-bit integer; the high bit is the sign.
    let (_, n2) = read_int(&buf[n1..], 0x7f)?;
    let mut rest = &buf[n1 + n2..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let b = rest[0];
        if b & 0x80 != 0 {
            let t = b & 0x40 != 0;
            let (idx, n) = read_int(rest, 0x3f)?;
            if !t {
                return Err(err!("qpack dynamic index"));
            }
            let (name, value) = qpack_static(idx as usize).ok_or_else(|| err!("qpack index"))?;
            out.push((name.to_vec(), value.to_vec()));
            rest = &rest[n..];
        } else if b & 0xc0 == 0x40 {
            let t = b & 0x10 != 0;
            let (idx, n) = read_int(rest, 0x0f)?;
            let mut i = n;
            if !t {
                return Err(err!("qpack dynamic name"));
            }
            let name = qpack_static(idx as usize)
                .ok_or_else(|| err!("qpack name"))?
                .0
                .to_vec();
            let (value, m) = read_string(&rest[i..])?;
            i += m;
            out.push((name, value));
            rest = &rest[i..];
        } else if b & 0xe0 == 0x20 {
            let huff = b & 0x08 != 0;
            let (len, n) = read_int(rest, 0x07)?;
            let len = len as usize;
            if rest.len() < n + len {
                return Err(err!("qpack name truncated"));
            }
            let raw = &rest[n..n + len];
            let name = if huff {
                huffman_decode(raw)?
            } else {
                raw.to_vec()
            };
            let (value, m) = read_string(&rest[n + len..])?;
            out.push((name, value));
            rest = &rest[n + len + m..];
        } else {
            return Err(err!("qpack post-base"));
        }
    }
    let _ = varint_parse;
    Ok(out)
}

pub fn encode_literal_headers(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in headers {
        out.push(0x00);
        write_str(&mut out, n);
        write_str(&mut out, v);
    }
    out
}

fn write_str(out: &mut Vec<u8>, s: &[u8]) {
    if s.len() < 127 {
        out.push(s.len() as u8);
    } else {
        out.push(0x7f);
        let mut left = s.len() - 127;
        while left >= 128 {
            out.push((left as u8) | 0x80);
            left >>= 7;
        }
        out.push(left as u8);
    }
    out.extend_from_slice(s);
}

/// QPACK field section: Required Insert Count 0, Delta Base 0, then literals.
pub fn encode_qpack_literals(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for (n, v) in headers {
        // 001 N=0 H=0, 3-bit name length, then the name, then a 7-bit value string.
        write_prefixed(&mut out, 0x20, 3, n);
        write_str(&mut out, v);
    }
    out
}

fn write_prefixed(out: &mut Vec<u8>, high: u8, bits: u8, s: &[u8]) {
    let max = (1usize << bits) - 1;
    if s.len() < max {
        out.push(high | (s.len() as u8));
        out.extend_from_slice(s);
    } else {
        out.push(high | (max as u8));
        let mut left = s.len() - max;
        while left >= 128 {
            out.push((left as u8) | 0x80);
            left >>= 7;
        }
        out.push(left as u8);
        out.extend_from_slice(s);
    }
}

pub fn header<'a>(headers: &'a [Header], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    #[test]
    fn huffman_www_example() {
        let enc = util::hex_decode("f1e3c2e5f23a6ba0ab90f4ff").unwrap();
        let got = huffman_decode(&enc).unwrap();
        assert_eq!(got, b"www.example.com");
    }

    #[test]
    fn hpack_indexed_get() {
        // index 2 (:method GET) = 0x82
        let h = decode_hpack(&[0x82]).unwrap();
        assert_eq!(h[0].0, b":method");
        assert_eq!(h[0].1, b"GET");
    }

    #[test]
    fn qpack_post_and_literal() {
        let mut sec = vec![0x00, 0x00, 0xd4];
        sec.extend(encode_qpack_literals(&[(b"hysteria-auth", b"ada:secret")]));
        // encode_qpack_literals already wrote the prefix; skip its first two bytes.
        let lit = encode_qpack_literals(&[(b"hysteria-auth", b"ada:secret")]);
        sec.truncate(3);
        sec.extend_from_slice(&lit[2..]);
        let got = decode_qpack(&sec).unwrap();
        assert_eq!(got[0].1, b"POST");
        assert_eq!(got[1].0, b"hysteria-auth");
        assert_eq!(got[1].1, b"ada:secret");
    }

    #[test]
    fn huffman_round_trips_every_symbol() {
        let input: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
        let mut bits: u64 = 0;
        let mut n = 0u32;
        let mut out = Vec::new();
        for &b in &input {
            let (code, len) = (
                super::HUFF_CODE[b as usize] as u64,
                super::HUFF_BITS[b as usize] as u32,
            );
            bits = (bits << len) | code;
            n += len;
            while n >= 8 {
                n -= 8;
                out.push((bits >> n) as u8);
            }
            bits &= (1u64 << n) - 1;
        }
        if n > 0 {
            out.push(((bits << (8 - n)) | ((1 << (8 - n)) - 1)) as u8);
        }
        assert_eq!(super::huffman_decode(&out).unwrap(), input);
    }
}
