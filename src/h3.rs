//! Minimal HTTP/3: control stream SETTINGS, one HEADERS frame, QPACK static
//! table. Enough for the Hysteria2 `/auth` exchange and the 404 page.

use crate::hpack::{self, Header};
use crate::util::varint_parse;
use crate::{Error, Result};

pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_SETTINGS: u64 = 0x04;

pub struct HeadersFrame {
    pub headers: Vec<Header>,
    /// Bytes consumed from `buf`, including the frame header.
    pub consumed: usize,
}

/// Parse one HTTP/3 frame. `Ok(None)` if the buffer is short.
pub fn parse_frame(buf: &[u8]) -> Result<Option<(u64, &[u8], usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let (typ, n1) = match varint_parse(buf) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if buf.len() < n1 {
        return Ok(None);
    }
    let (len, n2) = match varint_parse(&buf[n1..]) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let start = n1 + n2;
    let len = len as usize;
    if buf.len() < start + len {
        return Ok(None);
    }
    Ok(Some((typ, &buf[start..start + len], start + len)))
}

pub fn parse_headers(buf: &[u8]) -> Result<Option<HeadersFrame>> {
    let Some((typ, payload, consumed)) = parse_frame(buf)? else {
        return Ok(None);
    };
    if typ != FRAME_HEADERS {
        return Err(err!("expected headers frame"));
    }
    let headers = hpack::decode_qpack(payload)?;
    Ok(Some(HeadersFrame { headers, consumed }))
}

pub fn settings_frame() -> Vec<u8> {
    // QPACK_MAX_TABLE_CAPACITY (0x01) = 0, MAX_FIELD_SECTION_SIZE (0x06) = 16384.
    let mut payload = Vec::new();
    crate::util::varint_push(&mut payload, 0x01);
    crate::util::varint_push(&mut payload, 0);
    crate::util::varint_push(&mut payload, 0x06);
    crate::util::varint_push(&mut payload, 16384);
    frame(FRAME_SETTINGS, &payload)
}

pub fn headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let block = hpack::encode_qpack_literals(headers);
    frame(FRAME_HEADERS, &block)
}

pub fn data_frame(body: &[u8]) -> Vec<u8> {
    frame(FRAME_DATA, body)
}

pub fn frame(typ: u64, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    crate::util::varint_push(&mut o, typ);
    crate::util::varint_push(&mut o, payload.len() as u64);
    o.extend_from_slice(payload);
    o
}

/// Client-initiated unidirectional streams the server accepts: HTTP/3
/// control (0), QPACK encoder (2), and QPACK decoder (3). Any other type
/// is ignored. The QUIC transport parameter allows exactly three of them.
pub fn uni_type_ok(stream_type: u64) -> bool {
    matches!(stream_type, 0x00 | 0x02 | 0x03)
}

/// Stream type prefixes the control stream. 0x00 control, 0x02 encoder, 0x03 decoder.
pub fn uni_stream_header(stream_type: u64) -> Vec<u8> {
    let mut o = Vec::new();
    crate::util::varint_push(&mut o, stream_type);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uni_types_are_the_h3_trio() {
        assert!(uni_type_ok(0x00));
        assert!(uni_type_ok(0x02));
        assert!(uni_type_ok(0x03));
        assert!(!uni_type_ok(0x01));
        assert!(!uni_type_ok(0x21));
    }

    #[test]
    fn headers_roundtrip_shape() {
        let f = headers_frame(&[(b":status", b"233"), (b"hysteria-udp", b"true")]);
        let parsed = parse_headers(&f).unwrap().unwrap();
        assert_eq!(parsed.headers[0].0, b":status");
        assert_eq!(parsed.headers[0].1, b"233");
        assert_eq!(parsed.headers[1].1, b"true");
        assert_eq!(parsed.consumed, f.len());
    }

    #[test]
    fn fuzz_frames() {
        let mut s = 3u64;
        for _ in 0..200 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (s % 40) as usize;
            let buf: Vec<u8> = (0..n)
                .map(|_| {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                    s as u8
                })
                .collect();
            let _ = parse_frame(&buf);
        }
    }
}
