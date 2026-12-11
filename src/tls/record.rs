//! TCP TLS 1.3 record layer.
//!
//! Application data is framed until [`TlsRead::start_direct`] /
//! [`TlsWrite::start_direct`]. Vision calls those when it sees
//! CommandPaddingDirect. After the switch, bytes are copied unchanged.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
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

/// Seal one record into `out`. Returns the number of bytes written.
pub fn seal_record_into(
    keys: &TrafficKeys,
    seq: u64,
    content_type: u8,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    if plain.len() > 16384 {
        return Err(err!("record plaintext too large"));
    }
    let body = plain.len() + 1;
    let total = 5 + body + 16;
    if out.len() < total {
        return Err(err!("seal buffer"));
    }
    out[5..5 + plain.len()].copy_from_slice(plain);
    out[5 + plain.len()] = content_type;
    let ct_len = (body + 16) as u16;
    let header = [0x17, 0x03, 0x03, (ct_len >> 8) as u8, ct_len as u8];
    let nonce = crypto::traffic_nonce(&keys.iv, seq);
    let tag = crypto::aes128_seal_detached(&keys.key, &nonce, &header, &mut out[5..5 + body])?;
    out[..5].copy_from_slice(&header);
    out[5 + body..total].copy_from_slice(&tag);
    Ok(total)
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
    /// Until `install_keys`, records carry handshake messages (0x16), and
    /// application data is refused; afterwards the reverse.
    handshake: bool,
    /// Handshake splitter remainder. Not used on the bulk relay path.
    pending: Vec<u8>,
    /// Ciphertext assembled from the socket. One 16 KiB block.
    raw_block: Option<Block>,
    raw_len: usize,
    /// Bytes of a record that do not fit in `raw_block` (a max TLS record is
    /// 261 bytes over 16 KiB).
    spill: [u8; 512],
    spill_len: usize,
    /// Leftover plaintext when the caller buffer is shorter than the record.
    hold: Option<Block>,
    hold_len: usize,
    hold_pos: usize,
    /// ClientHello tail, copied into the raw block on first use.
    prefix: Vec<u8>,
    pool: std::sync::Arc<Pool>,
    /// Bytes taken off the socket (plus the hello tail handed in), for the
    /// decoy-page counters. A plain add per socket read.
    wire: u64,
}

pub struct TlsWrite {
    sock: OwnedWriteHalf,
    keys: TrafficKeys,
    seq: u64,
    direct: bool,
    pool: std::sync::Arc<Pool>,
    seal: Option<Block>,
    /// Bytes put on the socket, for the decoy-page counters.
    wire: u64,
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
            handshake: true,
            pending: Vec::new(),
            raw_block: None,
            raw_len: 0,
            spill: [0u8; 512],
            spill_len: 0,
            hold: None,
            hold_len: 0,
            hold_pos: 0,
            wire: prefix.len() as u64,
            prefix,
            pool,
        }
    }

    /// Switch to application keys. Handshake bytes left over from the old
    /// keys are an error (RFC 8446 5.1: no message may span a key change).
    pub fn install_keys(&mut self, keys: TrafficKeys) -> Result<()> {
        if !self.pending.is_empty() || self.hold_pos < self.hold_len {
            return Err(err!("handshake data across key change"));
        }
        self.keys = keys;
        self.seq = 0;
        self.handshake = false;
        Ok(())
    }

    pub fn start_direct(&mut self) {
        self.direct = true;
    }

    /// Bytes read from the socket so far.
    pub fn wire_bytes(&self) -> u64 {
        self.wire
    }

    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Read one decrypted application-data buffer, or raw bytes in direct mode.
    /// Handshake callers copy the result out; the relay uses [`TlsRead::read_into`].
    pub async fn read_some(&mut self) -> Result<Vec<u8>> {
        if !self.pending.is_empty() {
            let out = std::mem::take(&mut self.pending);
            self.release_idle();
            return Ok(out);
        }
        // Handshake copy. The record blocks are acquired inside `read_into`
        // before this Vec exists, so we never wait while holding one.
        let mut dst = vec![0u8; 16 * 1024];
        let n = self.read_into(&mut dst).await?;
        if n == 0 {
            return Err(err!("eof"));
        }
        dst.truncate(n);
        Ok(dst)
    }

    /// Copy the next plaintext (or direct-mode bytes) into `dst`. The only
    /// buffers are pool blocks. A short `dst` leaves the rest in `hold`.
    /// `Ok(0)` is a clean end: close_notify, or TCP EOF at a record
    /// boundary in direct mode. EOF inside a record is an error.
    pub async fn read_into(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Err(err!("empty buffer"));
        }
        if !self.pending.is_empty() {
            let n = self.pending.len().min(dst.len());
            dst[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            self.release_idle();
            return Ok(n);
        }
        if self.hold_pos < self.hold_len {
            let n = (self.hold_len - self.hold_pos).min(dst.len());
            let start = self.hold_pos;
            dst[..n].copy_from_slice(&self.hold.as_ref().unwrap().buf()[start..start + n]);
            self.hold_pos += n;
            if self.hold_pos == self.hold_len {
                self.hold_pos = 0;
                self.hold_len = 0;
                self.release_idle();
            }
            return Ok(n);
        }
        // An idle connection borrows nothing: wait until the socket has
        // bytes (or EOF) before taking pool blocks.
        if self.buffered() == 0 {
            self.release_idle();
            // peek parks until a byte (or EOF) arrives and consumes nothing.
            // readable() can return at once on stale readiness.
            let mut probe = [0u8; 1];
            if self.sock.peek(&mut probe).await? == 0 {
                // Peer closed between records.
                return if self.direct {
                    Ok(0)
                } else {
                    Err(err!("eof without close_notify"))
                };
            }
        }
        self.ensure_blocks().await?;
        if self.direct {
            if self.buffered() > 0 {
                return Ok(self.copy_buffered(dst));
            }
            let n = self.sock.read(dst).await?;
            self.wire += n as u64;
            self.release_idle();
            return Ok(n);
        }
        loop {
            self.fill_to(5).await?;
            let (rec_type, len) = self.header()?;
            if len > 16640 {
                return Err(err!("record too large"));
            }
            let total = 5 + len;
            // TLS 1.3 middlebox compatibility: a plaintext ChangeCipherSpec
            // sits between ClientHello and the encrypted handshake.
            if rec_type == 0x14 {
                self.fill_to(total).await?;
                self.consume(total);
                continue;
            }
            self.fill_to(total).await?;
            self.ensure_pair().await?;
            let keys = TrafficKeys {
                secret: self.keys.secret,
                key: self.keys.key,
                iv: self.keys.iv,
                hp: self.keys.hp,
            };
            let seq = self.seq;
            let mut raw_block = self.raw_block.take().unwrap();
            let mut hold = self.hold.take().unwrap();
            let opened = if total <= self.raw_len {
                // M2: the whole record is in the raw block: open it in place.
                decrypt_in_place(
                    &keys,
                    seq,
                    &mut raw_block.buf_mut()[..total],
                    dst,
                    hold.buf_mut(),
                )
            } else {
                decrypt_record(
                    &keys,
                    seq,
                    raw_block.buf(),
                    &self.spill,
                    total,
                    dst,
                    hold.buf_mut(),
                )
            };
            self.raw_block = Some(raw_block);
            self.hold = Some(hold);
            let opened = opened?;
            self.seq += 1;
            self.consume(total);
            // M3: only application data is data.
            match opened.ctype {
                0x17 if !self.handshake => {}
                0x16 if self.handshake => {}
                0x15 => {
                    // close_notify (warning or fatal level, description 0)
                    // is a clean end; any other alert aborts.
                    if opened.dst >= 2 && dst[1] == 0 {
                        self.release_idle();
                        return Ok(0);
                    }
                    return Err(err!("alert {}", if opened.dst >= 2 { dst[1] } else { 255 }));
                }
                0x16 if opened.hold == 0 && !self.handshake => {
                    self.post_handshake(&dst[..opened.dst])?;
                    self.release_idle();
                    continue;
                }
                t => return Err(err!("unexpected record content type {t:#x}")),
            }
            self.hold_len = opened.hold;
            self.hold_pos = 0;
            if opened.dst == 0 {
                self.release_idle();
                continue;
            }
            self.release_idle();
            return Ok(opened.dst);
        }
    }

    /// Post-handshake messages from the client. KeyUpdate without a
    /// request rolls the read key (RFC 8446 4.6.3); anything else aborts.
    fn post_handshake(&mut self, msg: &[u8]) -> Result<()> {
        if msg.len() == 5 && msg[0] == 24 && msg[1..4] == [0, 0, 1] {
            if msg[4] != 0 {
                // update_requested needs our own KeyUpdate on the write side.
                return Err(err!("key update requested"));
            }
            let mut secret = [0u8; 32];
            crypto::hkdf_expand_label(&self.keys.secret, "traffic upd", b"", &mut secret)?;
            self.keys = TrafficKeys::from_secret(secret, false)?;
            self.seq = 0;
            return Ok(());
        }
        Err(err!("unexpected post-handshake message"))
    }

    /// Both record blocks, or neither. Waiting happens only while this
    /// reader holds no pool memory, so it cannot deadlock with itself.
    async fn ensure_pair(&mut self) -> Result<()> {
        if self.raw_block.is_some() && self.hold.is_some() {
            return Ok(());
        }
        if self.raw_block.is_some() || self.hold.is_some() {
            if self.hold_len == 0 {
                self.hold = None;
            }
            if self.buffered() == 0 {
                self.raw_block = None;
                self.raw_len = 0;
            }
        }
        if self.raw_block.is_some() && self.hold.is_some() {
            return Ok(());
        }
        if self.raw_block.is_none() && self.hold.is_none() {
            let mut blocks = self.pool.alloc_all(&[Class::B16, Class::B16]).await;
            self.install_raw(blocks.remove(0))?;
            self.hold = Some(blocks.remove(0));
            return Ok(());
        }
        // A partial record kept one block. Take the other without waiting
        // if we can; otherwise give the partial back and acquire the pair.
        if self.raw_block.is_none() {
            if let Some(b) = self.pool.alloc(Class::B16) {
                self.install_raw(b)?;
                return Ok(());
            }
        }
        if self.hold.is_none() {
            if let Some(b) = self.pool.alloc(Class::B16) {
                self.hold = Some(b);
                return Ok(());
            }
        }
        let partial_hold = self.hold_len > 0;
        let partial_raw = self.buffered() > 0;
        if !partial_hold {
            self.hold = None;
        }
        if !partial_raw {
            self.raw_block = None;
            self.raw_len = 0;
        }
        if self.raw_block.is_none() && self.hold.is_none() {
            let mut blocks = self.pool.alloc_all(&[Class::B16, Class::B16]).await;
            self.install_raw(blocks.remove(0))?;
            self.hold = Some(blocks.remove(0));
        }
        if self.raw_block.is_none() || self.hold.is_none() {
            return Err(err!("pool"));
        }
        Ok(())
    }

    fn install_raw(&mut self, mut block: Block) -> Result<()> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(block.capacity());
            block.buf_mut()[..n].copy_from_slice(&self.prefix[..n]);
            self.raw_len = n;
            if self.prefix.len() > n {
                let rest = &self.prefix[n..];
                if rest.len() > self.spill.len() {
                    return Err(err!("record too large"));
                }
                self.spill[..rest.len()].copy_from_slice(rest);
                self.spill_len = rest.len();
            }
            self.prefix.clear();
        }
        self.raw_block = Some(block);
        Ok(())
    }

    fn release_idle(&mut self) {
        if self.buffered() == 0 && self.hold_len == 0 && self.pending.is_empty() {
            self.raw_block = None;
            self.raw_len = 0;
            self.hold = None;
        } else if self.hold_len == 0 {
            self.hold = None;
        } else if self.buffered() == 0 {
            self.raw_block = None;
            self.raw_len = 0;
        }
    }

    async fn ensure_blocks(&mut self) -> Result<()> {
        if self.raw_block.is_none() {
            self.ensure_pair().await?;
            if self.raw_block.is_none() {
                return Err(err!("pool"));
            }
            return Ok(());
        }
        Ok(())
    }

    fn buffered(&self) -> usize {
        self.raw_len + self.spill_len
    }

    fn header(&self) -> Result<(u8, usize)> {
        if self.raw_len < 5 {
            return Err(err!("record short"));
        }
        let b = self.raw_block.as_ref().unwrap().buf();
        let len = u16::from_be_bytes([b[3], b[4]]) as usize;
        Ok((b[0], len))
    }

    fn copy_buffered(&mut self, dst: &mut [u8]) -> usize {
        let n = self.buffered().min(dst.len());
        let from_raw = n.min(self.raw_len);
        if from_raw > 0 {
            dst[..from_raw].copy_from_slice(&self.raw_block.as_ref().unwrap().buf()[..from_raw]);
        }
        if n > from_raw {
            let m = n - from_raw;
            dst[from_raw..n].copy_from_slice(&self.spill[..m]);
        }
        self.consume(n);
        n
    }

    /// M2: read straight into the raw block's free space (as much as the
    /// socket has, so a burst of records costs one syscall), and into the
    /// small spill only for the tail of a record larger than the block.
    async fn fill_to(&mut self, total: usize) -> Result<()> {
        while self.buffered() < total {
            let need = total - self.buffered();
            let cap = self.raw_block.as_ref().unwrap().capacity();
            let n = if self.raw_len < cap && self.spill_len == 0 {
                let start = self.raw_len;
                let b = self.raw_block.as_mut().unwrap();
                let n = self.sock.read(&mut b.buf_mut()[start..cap]).await?;
                self.wire += n as u64;
                self.raw_len += n;
                n
            } else {
                let start = self.spill_len;
                if start + need > self.spill.len() {
                    return Err(err!("record too large"));
                }
                let n = self.sock.read(&mut self.spill[start..start + need]).await?;
                self.wire += n as u64;
                self.spill_len += n;
                n
            };
            if n == 0 {
                return Err(err!("eof"));
            }
        }
        Ok(())
    }

    fn consume(&mut self, total: usize) {
        if total < self.raw_len {
            if let Some(b) = &mut self.raw_block {
                b.buf_mut().copy_within(total..self.raw_len, 0);
            }
            self.raw_len -= total;
            return;
        }
        let skip_spill = total - self.raw_len;
        let left = self.spill_len.saturating_sub(skip_spill);
        if left > 0 {
            if let Some(b) = &mut self.raw_block {
                b.buf_mut()[..left].copy_from_slice(&self.spill[skip_spill..skip_spill + left]);
            }
        }
        self.raw_len = left;
        self.spill_len = 0;
    }
}

struct Opened {
    ctype: u8,
    dst: usize,
    hold: usize,
}

fn decrypt_in_place(
    keys: &TrafficKeys,
    seq: u64,
    record: &mut [u8],
    dst: &mut [u8],
    hold: &mut [u8],
) -> Result<Opened> {
    let (ctype, plain) = open_record(keys, seq, record)?;
    let n = plain.len().min(dst.len());
    dst[..n].copy_from_slice(&plain[..n]);
    let rest = plain.len() - n;
    if rest > hold.len() {
        return Err(err!("record plaintext too large"));
    }
    hold[..rest].copy_from_slice(&plain[n..]);
    Ok(Opened {
        ctype,
        dst: n,
        hold: rest,
    })
}

fn decrypt_record(
    keys: &TrafficKeys,
    seq: u64,
    raw: &[u8],
    spill: &[u8],
    total: usize,
    dst: &mut [u8],
    hold: &mut [u8],
) -> Result<Opened> {
    if !(21..=16645).contains(&total) {
        return Err(err!("record short"));
    }
    let mut rec = [0u8; 16645];
    let from_raw = total.min(raw.len());
    rec[..from_raw].copy_from_slice(&raw[..from_raw]);
    if from_raw < total {
        let n = total - from_raw;
        if spill.len() < n {
            return Err(err!("record short"));
        }
        rec[from_raw..total].copy_from_slice(&spill[..n]);
    }
    let (ctype, plain) = open_record(keys, seq, &mut rec[..total])?;
    let n = plain.len().min(dst.len());
    dst[..n].copy_from_slice(&plain[..n]);
    let rest = plain.len() - n;
    if rest > hold.len() {
        return Err(err!("record plaintext too large"));
    }
    hold[..rest].copy_from_slice(&plain[n..]);
    Ok(Opened {
        ctype,
        dst: n,
        hold: rest,
    })
}

impl TlsWrite {
    pub fn new(sock: OwnedWriteHalf, keys: TrafficKeys, pool: std::sync::Arc<Pool>) -> Self {
        TlsWrite {
            sock,
            keys,
            seq: 0,
            direct: false,
            pool,
            seal: None,
            wire: 0,
        }
    }

    pub fn install_keys(&mut self, keys: TrafficKeys) {
        self.keys = keys;
        self.seq = 0;
    }

    pub fn start_direct(&mut self) {
        self.direct = true;
    }

    /// Bytes put on the socket so far, plus any `add_wire` from before this
    /// writer existed (the plaintext ServerHello).
    pub fn wire_bytes(&self) -> u64 {
        self.wire
    }

    pub fn add_wire(&mut self, n: usize) {
        self.wire += n as u64;
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if self.direct {
            self.sock.write_all(data).await?;
            self.wire += data.len() as u64;
            return Ok(());
        }
        if self.seal.is_none() {
            self.seal = Some(self.pool.alloc_wait(Class::B16).await);
        }
        let mut off = 0;
        while off < data.len() {
            let n = (data.len() - off).min(MAX_PLAIN);
            let keys = TrafficKeys {
                secret: self.keys.secret,
                key: self.keys.key,
                iv: self.keys.iv,
                hp: self.keys.hp,
            };
            let seq = self.seq;
            let mut seal = self.seal.take().unwrap();
            let rec_len = seal_record_into(&keys, seq, 0x17, &data[off..off + n], seal.buf_mut());
            self.seal = Some(seal);
            let rec_len = rec_len?;
            self.seq += 1;
            let seal = self.seal.as_ref().unwrap();
            self.sock.write_all(&seal.buf()[..rec_len]).await?;
            self.wire += rec_len as u64;
            off += n;
        }
        // Idle writers hold no seal block.
        self.seal = None;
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
        self.wire += bytes.len() as u64;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.sock.flush().await?;
        Ok(())
    }

    /// Send close_notify (unless in direct mode, where the peer reads raw
    /// TCP) and half-close the socket. Errors are ignored: the peer may
    /// already be gone.
    pub async fn close(&mut self) {
        if !self.direct {
            let mut rec = Vec::with_capacity(5 + 3 + 16);
            if seal_record(&self.keys, self.seq, 0x15, &[1, 0], &mut rec).is_ok() {
                self.seq += 1;
                if self.sock.write_all(&rec).await.is_ok() {
                    self.wire += rec.len() as u64;
                }
            }
        }
        let _ = self.sock.shutdown().await;
    }
}

/// Read handshake messages from decrypted handshake records until `pred`.
pub async fn read_handshake_message(r: &mut TlsRead) -> Result<Vec<u8>> {
    let mut buf = std::mem::take(&mut r.pending);
    // C6: a Finished is 36 bytes, so read in 4 KiB steps instead of a
    // 16 KiB buffer; a longer message just takes more reads.
    let mut tmp = [0u8; 4096];
    loop {
        if buf.len() >= 4 {
            let total =
                4 + (((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize);
            if buf.len() >= total {
                r.pending = buf.split_off(total);
                return Ok(buf);
            }
        }
        if buf.len() > 16384 {
            return Err(err!("handshake message too large"));
        }
        let n = r.read_into(&mut tmp).await?;
        if n == 0 {
            return Err(err!("eof"));
        }
        buf.extend_from_slice(&tmp[..n]);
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

    async fn reader_with(wire: Vec<u8>) -> TlsRead {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(&wire).await.unwrap();
            c.shutdown().await.unwrap();
            let mut sink = [0u8; 16];
            let _ = tokio::io::AsyncReadExt::read(&mut c, &mut sink).await;
        });
        let (s, _) = l.accept().await.unwrap();
        let (rh, _wh) = s.into_split();
        std::mem::forget(_wh);
        let hs = TrafficKeys::from_secret([1u8; 32], false).unwrap();
        TlsRead::new(rh, hs, Vec::new(), Pool::new(256 * 1024))
    }

    #[tokio::test]
    async fn handshake_then_application_data_then_close_notify() {
        let hs = TrafficKeys::from_secret([1u8; 32], false).unwrap();
        let ap = TrafficKeys::from_secret([2u8; 32], false).unwrap();
        let fin = [20u8, 0, 0, 2, 0xab, 0xcd];
        let mut wire = Vec::new();
        seal_record(&hs, 0, 0x16, &fin, &mut wire).unwrap();
        seal_record(&ap, 0, 0x17, b"hello", &mut wire).unwrap();
        seal_record(&ap, 1, 0x15, &[1, 0], &mut wire).unwrap();
        let mut r = reader_with(wire).await;
        assert_eq!(read_handshake_message(&mut r).await.unwrap(), fin);
        r.install_keys(ap).unwrap();
        let mut buf = [0u8; 64];
        let n = r.read_into(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(
            r.read_into(&mut buf).await.unwrap(),
            0,
            "close_notify is a clean end"
        );
    }

    #[tokio::test]
    async fn wrong_content_type_for_the_phase_is_refused() {
        let hs = TrafficKeys::from_secret([1u8; 32], false).unwrap();
        let mut wire = Vec::new();
        seal_record(&hs, 0, 0x17, b"early", &mut wire).unwrap();
        let mut r = reader_with(wire).await;
        assert!(
            read_handshake_message(&mut r).await.is_err(),
            "app data before Finished"
        );
        // EOF without close_notify is an error, not a clean end.
        let mut r = reader_with(Vec::new()).await;
        r.install_keys(TrafficKeys::from_secret([2u8; 32], false).unwrap())
            .unwrap();
        let mut buf = [0u8; 8];
        assert!(r.read_into(&mut buf).await.is_err());
    }

    /// The decoy counters rely on both ends counting the same bytes: what a
    /// writer puts on the socket is what the reader takes off it.
    #[tokio::test]
    async fn wire_counters_match_between_writer_and_reader() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ap = TrafficKeys::from_secret([2u8; 32], false).unwrap();
        let ap2 = TrafficKeys::from_secret([2u8; 32], false).unwrap();
        let writer = tokio::spawn(async move {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (_rh, wh) = s.into_split();
            let mut w = TlsWrite::new(wh, ap, Pool::new(256 * 1024));
            w.add_wire(11);
            w.write_all(&vec![9u8; 40_000]).await.unwrap();
            w.close().await;
            w.wire_bytes()
        });
        let (s, _) = l.accept().await.unwrap();
        let (rh, _wh) = s.into_split();
        let mut r = TlsRead::new(rh, ap2, Vec::new(), Pool::new(256 * 1024));
        r.install_keys(TrafficKeys::from_secret([2u8; 32], false).unwrap())
            .unwrap();
        let mut buf = vec![0u8; 16384];
        let mut total = 0;
        loop {
            let n = r.read_into(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(total, 40_000);
        let sent = writer.await.unwrap();
        // Every record adds a 5-byte header, a 1-byte content type and a
        // 16-byte tag (22 bytes); the close_notify record carries 2 bytes.
        let overhead = sent - 11 - 40_000 - 24;
        assert!(overhead >= 3 * 22 && overhead % 22 == 0, "{sent}");
        assert_eq!(r.wire_bytes(), sent - 11);
    }
}
