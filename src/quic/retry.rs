//! Address validation for new connections (RFC 9000 8.1): Retry packets and
//! the tokens they carry, plus the per-source half-open handshake table.
//!
//! Like quic-go's RequireAddressValidation, a Retry is sent only while many
//! handshakes are open, so a normal connection costs no extra round trip.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use crate::crypto;
use crate::util::{self, varint_parse};

/// RFC 9001 5.8 Retry integrity key and nonce for QUIC v1.
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
/// A Retry token is good for this long (quic-go uses 5 s for Retry tokens).
const TOKEN_LIFETIME_SECS: u64 = 10;

/// Fields of a client Initial needed before any decryption.
pub(crate) struct InitialHeader {
    pub(crate) dcid: Vec<u8>,
    pub(crate) scid: Vec<u8>,
    pub(crate) token: Vec<u8>,
}

/// Parse a QUIC v1 Initial long header. Anything else returns `None`.
pub(crate) fn parse_initial(pkt: &[u8]) -> Option<InitialHeader> {
    if pkt.len() < 7 || pkt[0] & 0xf0 != 0xc0 || pkt[1..5] != [0, 0, 0, 1] {
        return None;
    }
    let mut i = 5;
    let dlen = *pkt.get(i)? as usize;
    i += 1;
    if dlen > 20 {
        return None;
    }
    let dcid = pkt.get(i..i + dlen)?.to_vec();
    i += dlen;
    let slen = *pkt.get(i)? as usize;
    i += 1;
    if slen > 20 {
        return None;
    }
    let scid = pkt.get(i..i + slen)?.to_vec();
    i += slen;
    let (tlen, n) = varint_parse(pkt.get(i..)?).ok()?;
    i += n;
    let token = pkt.get(i..i.checked_add(tlen as usize)?)?.to_vec();
    Some(InitialHeader { dcid, scid, token })
}

pub(crate) struct TokenKey([u8; 32]);

impl TokenKey {
    pub(crate) fn random() -> Self {
        TokenKey(util::random::<32>())
    }

    fn mac(&self, ip: IpAddr, ts: u64, odcid: &[u8], retry_scid: &[u8]) -> [u8; 16] {
        let mut m = Vec::with_capacity(64);
        match ip {
            IpAddr::V4(v) => m.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => m.extend_from_slice(&v.octets()),
        }
        m.extend_from_slice(&ts.to_be_bytes());
        m.push(odcid.len() as u8);
        m.extend_from_slice(odcid);
        m.extend_from_slice(retry_scid);
        let full = crypto::hmac_sha256(&self.0, &m);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    /// Token = timestamp, original DCID, MAC over (source IP, both CIDs).
    pub(crate) fn mint(&self, ip: IpAddr, odcid: &[u8], retry_scid: &[u8], now: u64) -> Vec<u8> {
        let mut t = Vec::with_capacity(8 + 1 + odcid.len() + 16);
        t.extend_from_slice(&now.to_be_bytes());
        t.push(odcid.len() as u8);
        t.extend_from_slice(odcid);
        t.extend_from_slice(&self.mac(ip, now, odcid, retry_scid));
        t
    }

    /// The original DCID if the token was minted for this source and for
    /// the DCID the client now uses, and has not expired.
    pub(crate) fn check(&self, token: &[u8], ip: IpAddr, dcid: &[u8], now: u64) -> Option<Vec<u8>> {
        if token.len() < 9 + 16 {
            return None;
        }
        let ts = u64::from_be_bytes(token[..8].try_into().ok()?);
        let olen = token[8] as usize;
        if token.len() != 9 + olen + 16 || olen > 20 {
            return None;
        }
        if now < ts || now - ts > TOKEN_LIFETIME_SECS {
            return None;
        }
        let odcid = &token[9..9 + olen];
        let mac = self.mac(ip, ts, odcid, dcid);
        if !util::ct_eq(&mac, &token[9 + olen..]) {
            return None;
        }
        Some(odcid.to_vec())
    }
}

/// Retry packet (RFC 9000 17.2.5) with its integrity tag (RFC 9001 5.8).
pub(crate) fn build_retry(
    client_scid: &[u8],
    retry_scid: &[u8],
    odcid: &[u8],
    token: &[u8],
) -> Option<Vec<u8>> {
    let first = 0xf0 | (util::random::<1>()[0] & 0x0f);
    retry_with(first, client_scid, retry_scid, odcid, token)
}

fn retry_with(
    first: u8,
    client_scid: &[u8],
    retry_scid: &[u8],
    odcid: &[u8],
    token: &[u8],
) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64 + token.len());
    pkt.push(first);
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.push(client_scid.len() as u8);
    pkt.extend_from_slice(client_scid);
    pkt.push(retry_scid.len() as u8);
    pkt.extend_from_slice(retry_scid);
    pkt.extend_from_slice(token);
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + pkt.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(&pkt);
    let mut tag = Vec::new();
    crypto::aes128_seal(&RETRY_KEY, &RETRY_NONCE, &pseudo, &mut tag).ok()?;
    pkt.extend_from_slice(&tag);
    Some(pkt)
}

/// Handshakes in progress, in total and per source (/64 for IPv6).
#[derive(Default)]
pub(crate) struct HalfOpen {
    inner: Mutex<(usize, HashMap<IpAddr, u32>)>,
}

/// Released when the handshake completes or the connection ends.
pub(crate) struct HalfOpenSlot {
    table: Arc<HalfOpen>,
    key: IpAddr,
}

impl HalfOpen {
    pub(crate) fn total(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    pub(crate) fn take(
        self: &Arc<Self>,
        peer: SocketAddr,
        max_total: usize,
        max_ip: u32,
    ) -> Option<HalfOpenSlot> {
        let key = source_key(peer.ip());
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 >= max_total {
            return None;
        }
        let n = g.1.entry(key).or_insert(0);
        if *n >= max_ip {
            return None;
        }
        *n += 1;
        g.0 += 1;
        Some(HalfOpenSlot {
            table: Arc::clone(self),
            key,
        })
    }
}

impl Drop for HalfOpenSlot {
    fn drop(&mut self) {
        let mut g = self.table.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.saturating_sub(1);
        if let Some(n) = g.1.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.1.remove(&self.key);
            }
        }
    }
}

fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_integrity_tag_matches_rfc9001_a4() {
        // RFC 9001 Appendix A.4: ODCID 8394c8f03e515708, Retry SCID
        // f067a5502a4262b5, token "token", empty client SCID.
        let odcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let scid = [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];
        let pkt = retry_with(0xff, &[], &scid, &odcid, b"token").unwrap();
        let tag = &pkt[pkt.len() - 16..];
        assert_eq!(
            tag,
            &[
                0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24,
                0x96, 0xba
            ]
        );
    }

    #[test]
    fn tokens_bind_source_cid_and_time() {
        let k = TokenKey::random();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let t = k.mint(ip, b"odcid123", b"retry-scid", 1000);
        assert_eq!(k.check(&t, ip, b"retry-scid", 1005).unwrap(), b"odcid123");
        assert!(k
            .check(&t, "192.0.2.2".parse().unwrap(), b"retry-scid", 1005)
            .is_none());
        assert!(k.check(&t, ip, b"other-scid", 1005).is_none());
        assert!(k.check(&t, ip, b"retry-scid", 1011).is_none());
        let mut bad = t.clone();
        bad[20] ^= 1;
        assert!(k.check(&bad, ip, b"retry-scid", 1005).is_none());
    }

    #[test]
    fn half_open_limits_total_and_per_source() {
        let t = Arc::new(HalfOpen::default());
        let a: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:1".parse().unwrap();
        let s1 = t.take(a, 3, 2).unwrap();
        let _s2 = t.take(a, 3, 2).unwrap();
        assert!(t.take(a, 3, 2).is_none());
        let _s3 = t.take(b, 3, 2).unwrap();
        assert!(t.take(b, 3, 2).is_none(), "total cap");
        drop(s1);
        assert_eq!(t.total(), 2);
        assert!(t.take(a, 3, 2).is_some());
    }

    #[test]
    fn parses_initial_header_and_rejects_others() {
        let mut p = vec![
            0xc3, 0, 0, 0, 1, 4, 1, 2, 3, 4, 2, 9, 9, 3, b'a', b'b', b'c',
        ];
        p.extend_from_slice(&[0; 20]);
        let h = parse_initial(&p).unwrap();
        assert_eq!(h.dcid, vec![1, 2, 3, 4]);
        assert_eq!(h.scid, vec![9, 9]);
        assert_eq!(h.token, b"abc");
        p[0] = 0xe3; // Handshake
        assert!(parse_initial(&p).is_none());
        p[0] = 0xc3;
        p[4] = 2; // unknown version
        assert!(parse_initial(&p).is_none());
    }
}
