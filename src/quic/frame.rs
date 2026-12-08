//! QUIC frame codec. Unknown but specified frames are consumed so they
//! cannot desynchronise a later STREAM or CRYPTO frame.

use crate::util::{self, varint_parse};
use crate::Result;

#[derive(Clone, Debug)]
pub(crate) enum Frame {
    Padding,
    Ping,
    Ack {
        ranges: Vec<(u64, u64)>,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    Stream {
        id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    HandshakeDone,
    Datagram(Vec<u8>),
    /// RESET_STREAM. Parsed from the peer and sent when we abandon a stream.
    ResetStream {
        id: u64,
        final_size: u64,
    },
    /// STOP_SENDING from the peer: it discards anything more on `id`.
    StopSending {
        id: u64,
    },
    /// MAX_STREAMS (bidirectional): the cumulative count the peer may open.
    MaxStreamsBidi(u64),
    /// CONNECTION_CLOSE. `app` is the 0x1d (application) variant.
    Close {
        code: u64,
        app: bool,
    },
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    /// A frame we consume without acting on, tagged with its type so the
    /// connection can check it is allowed in the packet type it came in.
    Other(u8),
}

impl Frame {
    /// RFC 9000 12.4 table: frames an Initial or Handshake packet may carry.
    pub(crate) fn allowed_in_long(&self) -> bool {
        matches!(
            self,
            Frame::Padding
                | Frame::Ping
                | Frame::Ack { .. }
                | Frame::Crypto { .. }
                | Frame::Close { app: false, .. }
        )
    }
}

pub(crate) fn parse_frames(mut buf: &[u8]) -> Result<Vec<Frame>> {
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
            out.push(Frame::Stream {
                id,
                offset,
                data,
                fin,
            });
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
            let rest = &buf[1..];
            let (code, mut i) = varint_parse(rest)?;
            if b == 0x1c {
                i += skip_varints(&rest[i..], 1)?;
            }
            let (len, n) = varint_parse(&rest[i..])?;
            if (rest.len() - i - n) < len as usize {
                return Err(err!("connection close"));
            }
            out.push(Frame::Close {
                code,
                app: b == 0x1d,
            });
            break;
        }
        if b == 0x1a || b == 0x1b {
            if buf.len() < 9 {
                return Err(err!("path challenge"));
            }
            let mut d = [0u8; 8];
            d.copy_from_slice(&buf[1..9]);
            out.push(if b == 0x1a {
                Frame::PathChallenge(d)
            } else {
                Frame::PathResponse(d)
            });
            buf = &buf[9..];
            continue;
        }
        // Consume frames we do not act on so a NEW_CONNECTION_ID or
        // PATH_CHALLENGE sitting in front of STREAM data does not drop it.
        if b == 0x04 {
            let (id, n1) = varint_parse(&buf[1..])?;
            let (_, n2) = varint_parse(&buf[1 + n1..])?;
            let (final_size, n3) = varint_parse(&buf[1 + n1 + n2..])?;
            out.push(Frame::ResetStream { id, final_size });
            buf = &buf[1 + n1 + n2 + n3..];
            continue;
        }
        if b == 0x05 {
            let (id, n1) = varint_parse(&buf[1..])?;
            let (_, n2) = varint_parse(&buf[1 + n1..])?;
            out.push(Frame::StopSending { id });
            buf = &buf[1 + n1 + n2..];
            continue;
        }
        let rest = &buf[1..];
        let used = match b {
            0x15 => skip_varints(rest, 2)?,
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
            // Every RFC 9000 and RFC 9221 type is handled above. Anything
            // else was not negotiated: FRAME_ENCODING_ERROR (RFC 9000 12.4),
            // as quic-go does.
            _ => return Err(err!("unknown frame type {b:#x}")),
        };
        out.push(Frame::Other(b));
        buf = &buf[1 + used..];
    }
    Ok(out)
}

pub(crate) fn skip_varints(buf: &[u8], n: usize) -> Result<usize> {
    let mut i = 0;
    for _ in 0..n {
        let (_, k) = varint_parse(&buf[i..])?;
        i += k;
    }
    Ok(i)
}

pub(crate) fn parse_ack(buf: &[u8]) -> Result<(Frame, usize)> {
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

pub(crate) fn encode_frames(frames: &[Frame]) -> Vec<u8> {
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
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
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
            Frame::ResetStream { id, final_size } => {
                o.push(0x04);
                util::varint_push(&mut o, *id);
                util::varint_push(&mut o, 0);
                util::varint_push(&mut o, *final_size);
            }
            Frame::StopSending { id } => {
                o.push(0x05);
                util::varint_push(&mut o, *id);
                util::varint_push(&mut o, 0);
            }
            Frame::MaxStreamsBidi(n) => {
                o.push(0x12);
                util::varint_push(&mut o, *n);
            }
            Frame::Close { code, app } => {
                o.push(if *app { 0x1d } else { 0x1c });
                util::varint_push(&mut o, *code);
                if !*app {
                    util::varint_push(&mut o, 0);
                }
                util::varint_push(&mut o, 0);
            }
            Frame::PathChallenge(d) => {
                o.push(0x1a);
                o.extend_from_slice(d);
            }
            Frame::PathResponse(d) => {
                o.push(0x1b);
                o.extend_from_slice(d);
            }
            Frame::Other(_) => {}
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_frame_types_are_an_encoding_error() {
        assert!(parse_frames(&[0x01, 0x40, 0x00]).is_err());
        assert!(parse_frames(&[0x21]).is_err());
    }

    #[test]
    fn close_and_path_frames_round_trip() {
        let frames = vec![
            Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::Close {
                code: 0x0a,
                app: false,
            },
        ];
        let out = parse_frames(&encode_frames(&frames)).unwrap();
        assert!(matches!(out[0], Frame::PathChallenge(d) if d == [1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(matches!(out[1], Frame::Close { code: 0x0a, app: false }));
        // 0x1d with a reason phrase.
        let out = parse_frames(&[0x1d, 0x05, 0x02, b'h', b'i']).unwrap();
        assert!(matches!(out[0], Frame::Close { code: 5, app: true }));
        assert!(parse_frames(&[0x1d, 0x05, 0x09, b'h']).is_err());
    }

    #[test]
    fn long_header_frame_table() {
        assert!(Frame::Ping.allowed_in_long());
        assert!(Frame::Close { code: 0, app: false }.allowed_in_long());
        assert!(!Frame::Close { code: 0, app: true }.allowed_in_long());
        assert!(!Frame::HandshakeDone.allowed_in_long());
        assert!(!Frame::Datagram(vec![]).allowed_in_long());
        assert!(!Frame::MaxData(1).allowed_in_long());
    }
}
