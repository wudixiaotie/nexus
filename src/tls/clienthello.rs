//! ClientHello parser. The input is one handshake message (type || u24 || body),
//! reassembled across records by [`read_client_hello`].

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;

use crate::pool::{Block, Pool};
use crate::util::{read_u16, read_u24};
use crate::Result;

pub const X25519: u16 = 0x001d;
pub const X25519MLKEM768: u16 = 0x11ec;
pub const TLS13: u16 = 0x0304;
pub const AES128_GCM_SHA256: u16 = 0x1301;

#[derive(Clone, Debug)]
pub struct KeyShare {
    pub group: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ClientHello {
    /// Handshake message, including the 4-byte header.
    pub raw: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    /// Offset of the session_id bytes inside `raw`.
    pub session_off: usize,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub versions: Vec<u16>,
    pub shares: Vec<KeyShare>,
    pub sig_algs: Vec<u16>,
    pub quic_params: Option<Vec<u8>>,
}

impl ClientHello {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 4 || raw[0] != 0x01 {
            return Err(err!("not a client hello"));
        }
        let hs_len = read_u24(&raw[1..4])?;
        if raw.len() != 4 + hs_len {
            return Err(err!("client hello length mismatch"));
        }
        let body = &raw[4..];
        if body.len() < 2 + 32 + 1 {
            return Err(err!("client hello short"));
        }
        let mut i = 0;
        let _legacy = read_u16(&body[i..])?;
        i += 2;
        let mut random = [0u8; 32];
        random.copy_from_slice(&body[i..i + 32]);
        i += 32;
        let sid_len = body[i] as usize;
        i += 1;
        if i + sid_len > body.len() {
            return Err(err!("session id overrun"));
        }
        let session_off = 4 + i;
        let session_id = body[i..i + sid_len].to_vec();
        i += sid_len;
        if i + 2 > body.len() {
            return Err(err!("ciphers short"));
        }
        let cs_len = read_u16(&body[i..])? as usize;
        i += 2;
        if i + cs_len > body.len() || cs_len % 2 != 0 {
            return Err(err!("ciphers overrun"));
        }
        let mut has_suite = false;
        for c in body[i..i + cs_len].chunks(2) {
            if u16::from_be_bytes([c[0], c[1]]) == AES128_GCM_SHA256 {
                has_suite = true;
            }
        }
        if !has_suite {
            return Err(err!("no TLS_AES_128_GCM_SHA256"));
        }
        i += cs_len;
        if i >= body.len() {
            return Err(err!("compression missing"));
        }
        let comp_len = body[i] as usize;
        i += 1 + comp_len;
        if i > body.len() {
            return Err(err!("compression overrun"));
        }
        let mut sni = None;
        let mut alpn = Vec::new();
        let mut versions = Vec::new();
        let mut shares = Vec::new();
        let mut sig_algs = Vec::new();
        let mut quic_params = None;
        if i + 2 <= body.len() {
            let ext_len = read_u16(&body[i..])? as usize;
            i += 2;
            if i + ext_len > body.len() {
                return Err(err!("extensions overrun"));
            }
            let end = i + ext_len;
            while i + 4 <= end {
                let et = read_u16(&body[i..])?;
                let el = read_u16(&body[i + 2..])? as usize;
                i += 4;
                if i + el > end {
                    return Err(err!("extension overrun"));
                }
                let data = &body[i..i + el];
                match et {
                    0x0000 => sni = parse_sni(data)?,
                    0x0010 => alpn = parse_alpn(data)?,
                    0x002b => versions = parse_versions(data)?,
                    0x0033 => shares = parse_shares(data)?,
                    0x000d => sig_algs = parse_u16_list(data, true)?,
                    0x0039 => quic_params = Some(data.to_vec()),
                    _ => {}
                }
                i += el;
            }
        }
        if !versions.contains(&TLS13) {
            return Err(err!("client did not offer TLS 1.3"));
        }
        Ok(ClientHello {
            raw: raw.to_vec(),
            random,
            session_id,
            session_off,
            sni,
            alpn,
            versions,
            shares,
            sig_algs,
            quic_params,
        })
    }

    /// The X25519 public key Reality authenticates with: the standalone
    /// X25519 share if there is one (uTLS keeps that key as `Ecdhe`, which
    /// sing-box and Xray clients use for the auth key), otherwise the X25519
    /// half (trailing 32 bytes) of the X25519MLKEM768 share, as Xray's
    /// REALITY server does. The key exchange itself is
    /// [`crate::tls::handshake::key_exchange`].
    pub fn x25519_share(&self) -> Option<[u8; 32]> {
        for s in &self.shares {
            if s.group == X25519 && s.data.len() == 32 {
                let mut o = [0u8; 32];
                o.copy_from_slice(&s.data);
                return Some(o);
            }
        }
        for s in &self.shares {
            if s.group == X25519MLKEM768 && s.data.len() >= 32 {
                let mut o = [0u8; 32];
                let start = s.data.len() - 32;
                o.copy_from_slice(&s.data[start..]);
                return Some(o);
            }
        }
        None
    }

    pub fn offers_alpn(&self, proto: &[u8]) -> bool {
        self.alpn.iter().any(|a| a == proto)
    }

    /// Handshake message with the session_id bytes replaced by zeros.
    /// This is the AES-GCM AAD Xray uses for Reality.
    pub fn reality_aad(&self) -> Vec<u8> {
        let mut raw = self.raw.clone();
        let end = self.session_off + self.session_id.len();
        if end <= raw.len() {
            for b in &mut raw[self.session_off..end] {
                *b = 0;
            }
        }
        raw
    }
}

fn parse_sni(data: &[u8]) -> Result<Option<String>> {
    if data.len() < 2 {
        return Ok(None);
    }
    let list = read_u16(data)? as usize;
    if data.len() < 2 + list || list < 3 {
        return Ok(None);
    }
    let typ = data[2];
    let nlen = read_u16(&data[3..])? as usize;
    if typ != 0 || 5 + nlen > data.len() {
        return Ok(None);
    }
    let name = std::str::from_utf8(&data[5..5 + nlen]).map_err(|_| err!("sni utf8"))?;
    Ok(Some(name.to_ascii_lowercase()))
}

fn parse_alpn(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    if data.len() < 2 {
        return Ok(Vec::new());
    }
    let list = read_u16(data)? as usize;
    let mut i = 2;
    let end = 2 + list;
    if end > data.len() {
        return Err(err!("alpn overrun"));
    }
    let mut out = Vec::new();
    while i < end {
        let n = data[i] as usize;
        i += 1;
        if i + n > end {
            return Err(err!("alpn item overrun"));
        }
        out.push(data[i..i + n].to_vec());
        i += n;
    }
    Ok(out)
}

fn parse_versions(data: &[u8]) -> Result<Vec<u16>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let n = data[0] as usize;
    if data.len() < 1 + n || n % 2 != 0 {
        return Err(err!("versions overrun"));
    }
    Ok(data[1..1 + n]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

fn parse_u16_list(data: &[u8], with_len: bool) -> Result<Vec<u16>> {
    let (body, _len) = if with_len {
        if data.len() < 2 {
            return Ok(Vec::new());
        }
        let n = read_u16(data)? as usize;
        if data.len() < 2 + n {
            return Err(err!("u16 list overrun"));
        }
        (&data[2..2 + n], n)
    } else {
        (data, data.len())
    };
    if body.len() % 2 != 0 {
        return Err(err!("odd u16 list"));
    }
    Ok(body
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

fn parse_shares(data: &[u8]) -> Result<Vec<KeyShare>> {
    if data.len() < 2 {
        return Ok(Vec::new());
    }
    let list = read_u16(data)? as usize;
    if data.len() < 2 + list {
        return Err(err!("key share overrun"));
    }
    let mut i = 2;
    let end = 2 + list;
    let mut out = Vec::new();
    while i + 4 <= end {
        let group = read_u16(&data[i..])?;
        let klen = read_u16(&data[i + 2..])? as usize;
        i += 4;
        if i + klen > end {
            return Err(err!("key share key overrun"));
        }
        out.push(KeyShare {
            group,
            data: data[i..i + klen].to_vec(),
        });
        i += klen;
    }
    Ok(out)
}

pub struct IncomingHello {
    pub hello: ClientHello,
    pub peer: SocketAddr,
    /// Bytes already pulled from the socket that belong to the next flight.
    /// Empty when every read stopped on a record boundary, which is the
    /// normal case. Kept so the record layer never re-reads the ClientHello.
    pub prefix: Vec<u8>,
    pub sock: TcpStream,
}

/// Read one ClientHello. Starts in a 4 KiB block. If a record or the
/// handshake message does not fit, allocate one 16 KiB block and finish.
pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;
pub const ALERT_UNRECOGNIZED_NAME: u8 = 112;

/// Write one plaintext fatal alert record and half-close. Errors are
/// ignored: the peer may already be gone.
pub async fn send_alert(sock: &mut TcpStream, desc: u8) {
    use tokio::io::AsyncWriteExt;
    let _ = sock.write_all(&alert_record(desc)).await;
    let _ = sock.shutdown().await;
}

pub fn alert_record(desc: u8) -> [u8; 7] {
    [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc]
}

pub async fn take_hello(
    sock: TcpStream,
    peer: SocketAddr,
    pool: &std::sync::Arc<Pool>,
) -> Result<IncomingHello> {
    let mut sock = sock;
    let hello = match read_records(&mut sock, pool).await {
        Ok(h) => h,
        Err(e) => {
            // M4: a malformed or non-TLS hello gets a fatal alert, as
            // TLS stacks send, rather than a bare close.
            send_alert(&mut sock, ALERT_HANDSHAKE_FAILURE).await;
            return Err(e);
        }
    };
    Ok(IncomingHello {
        hello: hello.0,
        peer,
        prefix: hello.1,
        sock,
    })
}

/// Read the ClientHello records (possibly split across several records and
/// reads). Returns the hello and any bytes that followed it. Generic over
/// the reader so the fuzzer can drive it with chunked byte slices.
pub async fn read_records<R: AsyncRead + Unpin>(
    sock: &mut R,
    pool: &std::sync::Arc<Pool>,
) -> Result<(ClientHello, Vec<u8>)> {
    let mut block = pool
        .alloc_at_least(4096)
        .ok_or_else(|| err!("pool exhausted reading client hello"))?;
    let mut filled = 0usize;
    filled = read_at_least(sock, block.as_mut(), filled, 5).await?;
    if block.as_mut()[0] != 0x16 {
        return Err(err!("first byte is not a handshake record"));
    }
    let rec_len = u16::from_be_bytes([block.as_mut()[3], block.as_mut()[4]]) as usize;
    if rec_len == 0 || rec_len > 16384 {
        return Err(err!("bad record length"));
    }
    block = ensure_capacity(pool, block, filled, 5 + rec_len)?;
    filled = read_at_least(sock, block.as_mut(), filled, 5 + rec_len).await?;

    let mut raw = Vec::new();
    let mut off = 0usize;
    loop {
        if filled < off + 5 {
            return Err(err!("truncated record header"));
        }
        let view = &block.as_mut()[..filled];
        if view[off] != 0x16 {
            return Err(err!("non-handshake record during client hello"));
        }
        let rlen = u16::from_be_bytes([view[off + 3], view[off + 4]]) as usize;
        if off + 5 + rlen > filled {
            return Err(err!("record exceeds buffer"));
        }
        raw.extend_from_slice(&view[off + 5..off + 5 + rlen]);
        off += 5 + rlen;
        if raw.len() >= 4 {
            let total = 4 + read_u24(&raw[1..4])?;
            if total > 16384 {
                return Err(err!("client hello larger than 16 KiB"));
            }
            if raw.len() > total {
                return Err(err!("trailing bytes in client hello record"));
            }
            if raw.len() == total {
                let prefix = if off < filled {
                    view[off..filled].to_vec()
                } else {
                    Vec::new()
                };
                return Ok((ClientHello::parse(&raw)?, prefix));
            }
        }
        let header_at = filled;
        block = ensure_capacity(pool, block, filled, filled + 5)?;
        filled = read_at_least(sock, block.as_mut(), filled, header_at + 5).await?;
        let rlen =
            u16::from_be_bytes([block.as_mut()[header_at + 3], block.as_mut()[header_at + 4]])
                as usize;
        if rlen > 16384 {
            return Err(err!("record too large"));
        }
        block = ensure_capacity(pool, block, filled, header_at + 5 + rlen)?;
        filled = read_at_least(sock, block.as_mut(), filled, header_at + 5 + rlen).await?;
    }
}

fn ensure_capacity(
    pool: &std::sync::Arc<Pool>,
    mut block: Block,
    filled: usize,
    need: usize,
) -> Result<Block> {
    if need > 16384 {
        return Err(err!("client hello does not fit in 16 KiB"));
    }
    if need <= block.capacity() {
        return Ok(block);
    }
    let mut big = pool
        .alloc_at_least(need)
        .ok_or_else(|| err!("pool exhausted growing client hello"))?;
    big.as_mut()[..filled].copy_from_slice(&block.as_mut()[..filled]);
    Ok(big)
}

async fn read_at_least<R: AsyncRead + Unpin>(
    sock: &mut R,
    buf: &mut [u8],
    mut filled: usize,
    need: usize,
) -> Result<usize> {
    if need > buf.len() {
        return Err(err!("read buffer smaller than record"));
    }
    while filled < need {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf[filled..need]))
            .await
            .map_err(|_| err!("client hello timed out"))??;
        if n == 0 {
            return Err(err!("client hello eof"));
        }
        filled += n;
    }
    Ok(filled)
}

/// Build a ClientHello for tests and the in-process QUIC client.
pub fn build_client_hello(
    random: &[u8; 32],
    session_id: &[u8],
    key_share: &[u8; 32],
    sni: &str,
    alpn: &[&[u8]],
    quic_params: Option<&[u8]>,
) -> Vec<u8> {
    build_client_hello_shares(
        random,
        session_id,
        &[(X25519, key_share.as_slice())],
        sni,
        alpn,
        quic_params,
    )
}

/// [`build_client_hello`] with any list of (group, key share).
pub fn build_client_hello_shares(
    random: &[u8; 32],
    session_id: &[u8],
    key_shares: &[(u16, &[u8])],
    sni: &str,
    alpn: &[&[u8]],
    quic_params: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    // one cipher
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.push(1);
    body.push(0);
    let mut ext = Vec::new();
    // sni
    let mut sni_body = Vec::new();
    let namelen = sni.len() as u16;
    let listlen = (1 + 2 + sni.len()) as u16;
    sni_body.extend_from_slice(&listlen.to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&namelen.to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    push_ext(&mut ext, 0x0000, &sni_body);
    // groups
    push_ext(
        &mut ext,
        0x000a,
        &[0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17],
    );
    // sigalgs
    push_ext(
        &mut ext,
        0x000d,
        &[
            0x00, 0x0a, 0x05, 0x03, 0x04, 0x03, 0x08, 0x07, 0x08, 0x04, 0x04, 0x01,
        ],
    );
    // alpn
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for p in alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut ab = Vec::new();
        ab.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ab.extend_from_slice(&list);
        push_ext(&mut ext, 0x0010, &ab);
    }
    // versions
    push_ext(&mut ext, 0x002b, &[0x02, 0x03, 0x04]);
    // key share
    let mut list = Vec::new();
    for (group, data) in key_shares {
        list.extend_from_slice(&group.to_be_bytes());
        list.extend_from_slice(&(data.len() as u16).to_be_bytes());
        list.extend_from_slice(data);
    }
    let mut ks = Vec::new();
    ks.extend_from_slice(&(list.len() as u16).to_be_bytes());
    ks.extend_from_slice(&list);
    push_ext(&mut ext, 0x0033, &ks);
    if let Some(q) = quic_params {
        push_ext(&mut ext, 0x0039, q);
    }
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01);
    let n = body.len() as u32;
    msg.push((n >> 16) as u8);
    msg.push((n >> 8) as u8);
    msg.push(n as u8);
    msg.extend_from_slice(&body);
    msg
}

fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_built_hello() {
        let random = [3u8; 32];
        let sid = [9u8; 32];
        let share = [4u8; 32];
        let msg = build_client_hello(
            &random,
            &sid,
            &share,
            "Example.COM",
            &[b"h2", b"http/1.1"],
            None,
        );
        let ch = ClientHello::parse(&msg).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
        assert_eq!(ch.x25519_share(), Some(share));
        assert!(ch.offers_alpn(b"h2"));
        assert_eq!(ch.session_id, sid);
        let aad = ch.reality_aad();
        assert!(aad[ch.session_off..ch.session_off + 32]
            .iter()
            .all(|b| *b == 0));
        assert_eq!(&ch.raw[ch.session_off..ch.session_off + 4], &sid[..4]);
    }

    #[test]
    fn hybrid_share_uses_tail() {
        let mut data = vec![0u8; 1216];
        data[1184..].copy_from_slice(&[8u8; 32]);
        let ch = ClientHello {
            raw: vec![0x01, 0, 0, 0],
            random: [0; 32],
            session_id: vec![],
            session_off: 0,
            sni: None,
            alpn: vec![],
            versions: vec![TLS13],
            shares: vec![KeyShare {
                group: X25519MLKEM768,
                data,
            }],
            sig_algs: vec![],
            quic_params: None,
        };
        assert_eq!(ch.x25519_share(), Some([8u8; 32]));
    }

    #[test]
    fn fuzz_parser_rejects() {
        let mut s: u64 = 0x1234_5678;
        for _ in 0..200 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (s % 300) as usize;
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = s as u8;
            }
            let _ = ClientHello::parse(&buf);
        }
    }

    #[tokio::test]
    async fn a_non_tls_hello_gets_a_handshake_failure_alert() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            got
        });
        let (s, peer) = l.accept().await.unwrap();
        assert!(take_hello(s, peer, &Pool::new(64 * 1024)).await.is_err());
        assert_eq!(client.await.unwrap(), alert_record(ALERT_HANDSHAKE_FAILURE));
    }
}
