//! HTTP/1.1 and HTTP/2 static responses. The body is the same page Hysteria2
//! serves on a failed authentication, so an active prober and a rejected
//! client see one site.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::hpack::{self, Header};
use crate::Result;

pub const PAGE: &[u8] = b"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Notes</title></head><body><h1>Notes</h1><p>Nothing else is published here.</p></body></html>";

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub fn h1_response(status: u16, reason: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let mut out = hdr.into_bytes();
    out.extend_from_slice(body);
    out
}

pub async fn serve_alpn<R, W>(alpn: &[u8], mut read: R, mut write: W) -> Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    if alpn == b"h2" {
        serve_h2(&mut read, &mut write).await
    } else {
        serve_h1(&mut read, &mut write).await
    }
}

async fn serve_h1<R, W>(read: &mut R, write: &mut W) -> Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 4096];
    let mut filled = 0;
    loop {
        if filled >= buf.len() {
            break;
        }
        let n = read.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let resp = h1_response(200, "OK", PAGE);
    write.write_all(&resp).await?;
    let _ = write.shutdown().await;
    Ok(())
}

async fn serve_h2<R, W>(read: &mut R, write: &mut W) -> Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut preface = [0u8; 24];
    read.read_exact(&mut preface).await?;
    if preface != PREFACE {
        return Err(err!("h2 preface"));
    }
    // HEADER_TABLE_SIZE = 0 so the client stays on the static table.
    let settings = h2_frame(0x4, 0, 0, &{
        let mut p = Vec::new();
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p
    });
    write.write_all(&settings).await?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = read.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        while let Some((frame, rest)) = take_frame(&buf) {
            buf = rest;
            handle_h2_frame(write, &frame).await?;
            if frame.kind == 0x1 && frame.flags & 0x1 != 0 {
                return Ok(());
            }
        }
        if buf.len() > 64 * 1024 {
            return Err(err!("h2 buffer"));
        }
    }
    Ok(())
}

struct H2Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

fn take_frame(buf: &[u8]) -> Option<(H2Frame, Vec<u8>)> {
    if buf.len() < 9 {
        return None;
    }
    let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
    if buf.len() < 9 + len {
        return None;
    }
    let frame = H2Frame {
        kind: buf[3],
        flags: buf[4],
        stream: u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff,
        payload: buf[9..9 + len].to_vec(),
    };
    Some((frame, buf[9 + len..].to_vec()))
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(9 + payload.len());
    let n = payload.len();
    o.push((n >> 16) as u8);
    o.push((n >> 8) as u8);
    o.push(n as u8);
    o.push(kind);
    o.push(flags);
    o.extend_from_slice(&stream.to_be_bytes());
    o.extend_from_slice(payload);
    o
}

async fn handle_h2_frame<W: AsyncWriteExt + Unpin>(write: &mut W, frame: &H2Frame) -> Result<()> {
    match frame.kind {
        0x4 => {
            if frame.flags & 0x1 == 0 {
                write.write_all(&h2_frame(0x4, 0x1, 0, &[])).await?;
            }
        }
        0x6 => {
            // PING. Echo with ACK.
            write
                .write_all(&h2_frame(0x6, 0x1, 0, &frame.payload))
                .await?;
        }
        0x1 => {
            let mut payload = frame.payload.as_slice();
            if frame.flags & 0x20 != 0 && payload.len() >= 5 {
                payload = &payload[5..];
            }
            if frame.flags & 0x08 != 0 && !payload.is_empty() {
                let pad = payload[0] as usize;
                if payload.len() > 1 + pad {
                    payload = &payload[1..payload.len() - pad];
                }
            }
            let _headers: Vec<Header> = hpack::decode_hpack(payload).unwrap_or_default();
            let mut block = Vec::new();
            block.push(0x88); // :status 200
            block.extend(hpack::encode_literal_headers(&[
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", PAGE.len().to_string().as_bytes()),
            ]));
            let headers = h2_frame(0x1, 0x04, frame.stream, &block);
            let data = h2_frame(0x0, 0x01, frame.stream, PAGE);
            write.write_all(&headers).await?;
            write.write_all(&data).await?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h1_has_length() {
        let r = h1_response(200, "OK", PAGE);
        let s = String::from_utf8_lossy(&r);
        assert!(s.contains("content-length:"));
        assert!(s.contains("Notes"));
    }
}
