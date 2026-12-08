//! TCP TLS 1.3 record layer.
//!
//! Application data is framed until [`TlsRead::start_direct`] /
//! [`TlsWrite::start_direct`]. Vision calls those when it sees
//! CommandPaddingDirect. After the switch, bytes are copied unchanged.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::crypto::{self, TrafficKeys};
use crate::pool::{Block, Class, Pool};
use crate::Result;

const MAX_PLAIN: usize = 8192;

/// Handshake-message length used to size Reality records before a Let's
/// Encrypt chain exists. It covers a typical P-384 leaf, one intermediate,
/// encrypted extensions, CertificateVerify, and Finished.
pub const FALLBACK_FLIGHT_TARGET: usize = 3072;

pub fn seal_record(
    keys: &TrafficKeys,
    seq: u64,
    content_type: u8,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    seal_record_padded(keys, seq, content_type, plain, 0, out)
}

pub fn seal_record_padded(
    keys: &TrafficKeys,
    seq: u64,
    content_type: u8,
    plain: &[u8],
    pad: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if plain.len() + pad > 16384 {
        return Err(err!("record plaintext too large"));
    }
    let mut inner = Vec::with_capacity(plain.len() + 1 + pad);
    inner.extend_from_slice(plain);
    inner.push(content_type);
    inner.resize(inner.len() + pad, 0);
    let nonce = crypto::traffic_nonce(&keys.iv, seq);
    let ct_len = (inner.len() + 16) as u16;
    let header = [0x17, 0x03, 0x03, (ct_len >> 8) as u8, ct_len as u8];
    crypto::aes128_seal(&keys.key, &nonce, &header, &mut inner)?;
    out.extend_from_slice(&header);
    out.extend_from_slice(&inner);
    Ok(())
}

pub fn open_record<'a>(
    keys: &TrafficKeys,
    seq: u64,
    record: &'a mut [u8],
) -> Result<(u8, &'a [u8])> {
    if record.len() < 5 + 16 {
        return Err(err!("record short"));
    }
    if record[0] != 0x17 || record[1] != 0x03 || record[2] != 0x03 {
        return Err(err!("unexpected record header"));
    }
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + len {
        return Err(err!("record length mismatch"));
    }
    let header = [record[0], record[1], record[2], record[3], record[4]];
    let nonce = crypto::traffic_nonce(&keys.iv, seq);
    let n = crypto::aes128_open(&keys.key, &nonce, &header, &mut record[5..])?;
    let plain = &record[5..5 + n];
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(err!("empty inner plaintext"));
    }
    let ctype = plain[end - 1];
    Ok((ctype, &plain[..end - 1]))
}

/// Encrypt `messages` as one or more handshake records.
pub fn seal_records(
    keys: &TrafficKeys,
    seq0: u64,
    content_type: u8,
    messages: &[u8],
) -> Result<(Vec<u8>, u64)> {
    seal_records_padded(keys, seq0, content_type, messages, messages.len())
}

/// Seal `messages`, padding TLS inner plaintext so the on-wire record lengths
/// match a flight whose handshake messages are `target_plain` bytes long.
pub fn seal_records_padded(
    keys: &TrafficKeys,
    seq0: u64,
    content_type: u8,
    messages: &[u8],
    target_plain: usize,
) -> Result<(Vec<u8>, u64)> {
    let target = target_plain.max(messages.len()).max(1);
    let mut out = Vec::new();
    let mut seq = seq0;
    let mut off = 0;
    while off < target {
        let chunk = (target - off).min(MAX_PLAIN);
        let start = off.min(messages.len());
        let end = (off + chunk).min(messages.len());
        let content = if start < end {
            &messages[start..end]
        } else {
            &[]
        };
        let pad = chunk - content.len();
        seal_record_padded(keys, seq, content_type, content, pad, &mut out)?;
        seq += 1;
        off += chunk;
    }
    Ok((out, seq))
}

pub fn record_lengths(wire: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 5 <= wire.len() {
        let n = 5 + u16::from_be_bytes([wire[i + 3], wire[i + 4]]) as usize;
        if i + n > wire.len() {
            break;
        }
        out.push(n);
        i += n;
    }
    out
}

pub struct TlsRead {
    sock: OwnedReadHalf,
    keys: TrafficKeys,
    seq: u64,
    direct: bool,
    /// Decrypted bytes waiting for the caller.
    plain: Vec<u8>,
    plain_pos: usize,
    /// Socket bytes not yet consumed as a record.
    raw: Vec<u8>,
    pool: std::sync::Arc<Pool>,
    _block: Option<Block>,
}

pub struct TlsWrite {
    sock: OwnedWriteHalf,
    keys: TrafficKeys,
    seq: u64,
    direct: bool,
}

impl TlsRead {
    pub fn new(
        sock: OwnedReadHalf,
        keys: TrafficKeys,
        prefix: Vec<u8>,
        pool: std::sync::Arc<Pool>,
    ) -> Self {
        TlsRead {
            sock,
            keys,
            seq: 0,
            direct: false,
            plain: Vec::new(),
            plain_pos: 0,
            raw: prefix,
            pool,
            _block: None,
        }
    }

    pub fn install_keys(&mut self, keys: TrafficKeys) {
        self.keys = keys;
        self.seq = 0;
    }

    pub fn start_direct(&mut self) {
        self.direct = true;
    }

    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Read one decrypted application-data buffer, or raw bytes in direct mode.
    pub async fn read_some(&mut self) -> Result<Vec<u8>> {
        if self.plain_pos < self.plain.len() {
            let out = self.plain[self.plain_pos..].to_vec();
            self.plain.clear();
            self.plain_pos = 0;
            return Ok(out);
        }
        if self.direct {
            let mut buf = self
                .pool
                .alloc(Class::B8)
                .ok_or_else(|| err!("pool exhausted"))?;
            let n = if !self.raw.is_empty() {
                let n = self.raw.len().min(buf.capacity());
                buf.as_mut()[..n].copy_from_slice(&self.raw[..n]);
                self.raw.drain(..n);
                n
            } else {
                let n = self.sock.read(buf.as_mut()).await?;
                if n == 0 {
                    return Err(err!("eof"));
                }
                n
            };
            return Ok(buf.as_mut()[..n].to_vec());
        }
        loop {
            while self.raw.len() < 5 {
                let mut tmp = [0u8; 4096];
                let n = self.sock.read(&mut tmp).await?;
                if n == 0 {
                    return Err(err!("eof"));
                }
                self.raw.extend_from_slice(&tmp[..n]);
            }
            let rec_type = self.raw[0];
            let len = u16::from_be_bytes([self.raw[3], self.raw[4]]) as usize;
            if len > 16640 {
                return Err(err!("record too large"));
            }
            // TLS 1.3 middlebox compatibility: a plaintext ChangeCipherSpec
            // sits between ClientHello and the encrypted handshake.
            if rec_type == 0x14 {
                while self.raw.len() < 5 + len {
                    let mut tmp = [0u8; 4096];
                    let n = self.sock.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(err!("eof"));
                    }
                    self.raw.extend_from_slice(&tmp[..n]);
                }
                self.raw.drain(..5 + len);
                continue;
            }
            while self.raw.len() < 5 + len {
                let mut tmp = [0u8; 4096];
                let n = self.sock.read(&mut tmp).await?;
                if n == 0 {
                    return Err(err!("eof"));
                }
                self.raw.extend_from_slice(&tmp[..n]);
            }
            let mut record = self.raw[..5 + len].to_vec();
            self.raw.drain(..5 + len);
            let (ctype, plain) = open_record(&self.keys, self.seq, &mut record)?;
            self.seq += 1;
            if ctype == 0x15 {
                return Err(err!("alert"));
            }
            if plain.is_empty() {
                continue;
            }
            return Ok(plain.to_vec());
        }
    }
}

impl TlsWrite {
    pub fn new(sock: OwnedWriteHalf, keys: TrafficKeys) -> Self {
        TlsWrite {
            sock,
            keys,
            seq: 0,
            direct: false,
        }
    }

    pub fn install_keys(&mut self, keys: TrafficKeys) {
        self.keys = keys;
        self.seq = 0;
    }

    pub fn start_direct(&mut self) {
        self.direct = true;
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if self.direct {
            self.sock.write_all(data).await?;
            return Ok(());
        }
        let mut off = 0;
        while off < data.len() {
            let n = (data.len() - off).min(MAX_PLAIN);
            let mut rec = Vec::new();
            seal_record(&self.keys, self.seq, 0x17, &data[off..off + n], &mut rec)?;
            self.seq += 1;
            self.sock.write_all(&rec).await?;
            off += n;
        }
        Ok(())
    }

    pub async fn write_handshake_flight(&mut self, messages: &[u8]) -> Result<()> {
        self.write_handshake_flight_padded(messages, messages.len())
            .await
    }

    pub async fn write_handshake_flight_padded(
        &mut self,
        messages: &[u8],
        target: usize,
    ) -> Result<()> {
        let (bytes, seq) = seal_records_padded(&self.keys, self.seq, 0x16, messages, target)?;
        self.seq = seq;
        self.sock.write_all(&bytes).await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.sock.flush().await?;
        Ok(())
    }
}

/// Read handshake messages from decrypted handshake records until `pred`.
pub async fn read_handshake_message(r: &mut TlsRead) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let part = r.read_some().await?;
        buf.extend_from_slice(&part);
        if buf.len() >= 4 {
            let n = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
            let total = 4 + n;
            if buf.len() >= total {
                let rest = buf[total..].to_vec();
                buf.truncate(total);
                if !rest.is_empty() {
                    r.plain = rest;
                    r.plain_pos = 0;
                }
                return Ok(buf);
            }
        }
        if buf.len() > 16384 {
            return Err(err!("handshake message too large"));
        }
    }
}

// Satisfy the compiler if a future change wants the Read trait. The server
// uses read_some / write_all directly so buffer ownership stays visible.
impl AsyncRead for TlsRead {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::TrafficKeys;

    #[test]
    fn record_roundtrip() {
        let secret = [9u8; 32];
        let keys = TrafficKeys::from_secret(secret, false).unwrap();
        let mut wire = Vec::new();
        seal_record(&keys, 0, 0x17, b"abc", &mut wire).unwrap();
        seal_record(&keys, 1, 0x16, b"hs", &mut wire).unwrap();
        let n = wire_len_first(&wire);
        let (c1, p1) = open_record(&keys, 0, &mut wire[..n]).unwrap();
        // open in place needs the exact record. Re-seal separately.
        let _ = (c1, p1);
        let mut a = Vec::new();
        seal_record(&keys, 7, 0x17, b"vision", &mut a).unwrap();
        let (ct, pt) = open_record(&keys, 7, &mut a).unwrap();
        assert_eq!(ct, 0x17);
        assert_eq!(pt, b"vision");
    }

    #[test]
    fn padded_flights_share_record_lengths() {
        let keys = TrafficKeys::from_secret([9u8; 32], false).unwrap();
        let short =
            seal_records_padded(&keys, 0, 0x16, b"reality-cert", FALLBACK_FLIGHT_TARGET).unwrap();
        let long = vec![7u8; FALLBACK_FLIGHT_TARGET];
        let full = seal_records_padded(&keys, 0, 0x16, &long, FALLBACK_FLIGHT_TARGET).unwrap();
        assert_eq!(record_lengths(&short.0), record_lengths(&full.0));
        let mut wire = short.0.clone();
        let (ct, pt) = open_record(&keys, 0, &mut wire).unwrap();
        assert_eq!(ct, 0x16);
        assert_eq!(pt, b"reality-cert");
    }

    fn wire_len_first(w: &[u8]) -> usize {
        5 + u16::from_be_bytes([w[3], w[4]]) as usize
    }
}
