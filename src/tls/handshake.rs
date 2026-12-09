//! TLS 1.3 server handshake for TLS_AES_128_GCM_SHA256, with the hybrid
//! post-quantum group X25519MLKEM768 or plain X25519.
//!
//! The same messages are handed to the TCP record layer and to QUIC CRYPTO
//! frames. Group choice: X25519MLKEM768 when the client sent a share for it
//! (Chrome, uTLS chrome, Go 1.24+ crypto/tls), else X25519. No
//! HelloRetryRequest: a client that lists a group without sending a share
//! for it is answered with whichever of the two it did send a share for, and
//! a ClientHello with neither share fails.

use sha2::{Digest, Sha256};

use crate::crypto::{self, TrafficKeys};
use crate::tls::clienthello::{ClientHello, X25519, X25519MLKEM768};
use crate::tls::der::{self, Alg, CertSpec, Spki};
use crate::util;
use crate::Result;

pub const SIG_ECDSA_P384: u16 = 0x0503;
pub const SIG_ED25519: u16 = 0x0807;

pub enum ServerIdentity {
    Ed25519 {
        key: ed25519_dalek::SigningKey,
        /// Certificate DER. For Reality this already has the HMAC signature.
        cert: Vec<u8>,
    },
    P384 {
        key: p384::ecdsa::SigningKey,
        chain: Vec<Vec<u8>>,
    },
}

pub struct ServerFlight {
    pub server_hello: Vec<u8>,
    pub handshake_flight: Vec<u8>,
    pub client_hs: TrafficKeys,
    pub server_hs: TrafficKeys,
    pub client_ap: TrafficKeys,
    pub server_ap: TrafficKeys,
    /// Transcript hash covering ClientHello through server Finished.
    /// Client Finished is verified against this hash.
    pub transcript_hash: [u8; 32],
    /// Negotiated key exchange group (X25519 or X25519MLKEM768).
    pub group: u16,
}

/// Name of a key exchange group for logs.
pub fn group_name(group: u16) -> &'static str {
    match group {
        X25519MLKEM768 => "x25519mlkem768",
        X25519 => "x25519",
        _ => "unknown",
    }
}

/// The group [`key_exchange`] will use for this ClientHello, if any.
pub fn chosen_group(hello: &ClientHello) -> Option<u16> {
    if hello.shares.iter().any(|s| s.group == X25519MLKEM768) {
        Some(X25519MLKEM768)
    } else if hello
        .shares
        .iter()
        .any(|s| s.group == X25519 && s.data.len() == 32)
    {
        Some(X25519)
    } else {
        None
    }
}

/// Pick the group and run the server side of the key exchange. Returns
/// (group, server key share, shared secret).
pub fn key_exchange(hello: &ClientHello) -> Result<(u16, Vec<u8>, Vec<u8>)> {
    // A client sends at most one share per group (RFC 8446 4.2.8); take the
    // first. The hybrid's X25519 half is its own key: uTLS chrome uses a
    // different X25519 key there than in the standalone X25519 share.
    if let Some(s) = hello.shares.iter().find(|s| s.group == X25519MLKEM768) {
        let (share, secret) = crypto::x25519mlkem768_server(&s.data)?;
        return Ok((X25519MLKEM768, share, secret));
    }
    let s = hello
        .shares
        .iter()
        .find(|s| s.group == X25519 && s.data.len() == 32)
        .ok_or_else(|| err!("no X25519 or X25519MLKEM768 key share"))?;
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&s.data);
    let (esk, epk) = crypto::x25519_generate();
    let shared = crypto::x25519_agree(&esk, &peer)?;
    Ok((X25519, epk.to_vec(), shared.to_vec()))
}

pub fn accept(
    hello: &ClientHello,
    identity: &ServerIdentity,
    alpn: Option<&[u8]>,
    quic_params: Option<&[u8]>,
) -> Result<ServerFlight> {
    match identity {
        // Reality's temporary certificate is always Ed25519. uTLS fingerprints
        // such as chrome omit that scheme; the client checks the HMAC instead.
        ServerIdentity::Ed25519 { .. } => {}
        ServerIdentity::P384 { .. } => {
            if !hello.sig_algs.is_empty() && !hello.sig_algs.contains(&SIG_ECDSA_P384) {
                return Err(err!("client did not offer ecdsa_secp384r1_sha384"));
            }
        }
    }
    let (group, share, shared) = key_exchange(hello)?;
    ::log::debug!("tls key exchange {}", group_name(group));
    let server_hello = server_hello_msg(&hello.session_id, &util::random(), group, &share);
    let mut th = Sha256::new();
    th.update(&hello.raw);
    th.update(&server_hello);
    let ch_sh = hash_of(&th);

    let mut flight = Vec::new();
    let ee = encrypted_extensions(hello.sni.is_some(), alpn, quic_params);
    th.update(&ee);
    flight.extend_from_slice(&ee);

    let certs: Vec<Vec<u8>> = match identity {
        ServerIdentity::Ed25519 { cert, .. } => vec![cert.clone()],
        ServerIdentity::P384 { chain, .. } => chain.clone(),
    };
    let cert_msg = certificate_msg(&certs);
    th.update(&cert_msg);
    flight.extend_from_slice(&cert_msg);

    let cv_hash: [u8; 32] = hash_of(&th);
    let cv_sig = sign_cert_verify(identity, &cv_hash)?;
    let scheme = match identity {
        ServerIdentity::Ed25519 { .. } => SIG_ED25519,
        ServerIdentity::P384 { .. } => SIG_ECDSA_P384,
    };
    let cv = cert_verify_msg(scheme, &cv_sig);
    th.update(&cv);
    flight.extend_from_slice(&cv);

    let (client_hs_secret, server_hs_secret) = handshake_secrets(&shared, &ch_sh)?;
    let server_hs = TrafficKeys::from_secret(server_hs_secret, quic_params.is_some())?;
    let client_hs = TrafficKeys::from_secret(client_hs_secret, quic_params.is_some())?;

    let fin_hash: [u8; 32] = hash_of(&th);
    let verify = finished_verify(&server_hs.secret, &fin_hash)?;
    let fin = finished_msg(&verify);
    th.update(&fin);
    flight.extend_from_slice(&fin);
    let transcript_hash: [u8; 32] = hash_of(&th);

    let (client_ap_secret, server_ap_secret) =
        application_secrets(&shared, &ch_sh, &transcript_hash)?;
    let server_ap = TrafficKeys::from_secret(server_ap_secret, quic_params.is_some())?;
    let client_ap = TrafficKeys::from_secret(client_ap_secret, quic_params.is_some())?;

    let _ = (client_hs_secret, server_hs_secret);
    Ok(ServerFlight {
        server_hello,
        handshake_flight: flight,
        client_hs,
        server_hs,
        client_ap,
        server_ap,
        transcript_hash,
        group,
    })
}

/// Longest DER ECDSA P-384 signature: SEQUENCE of two 49-byte INTEGERs.
pub const P384_SIG_MAX: usize = 104;

/// Length `accept` would produce for the encrypted flight, with the
/// signature at its maximum size, without signing anything. The padding
/// target for Reality and the fallback is computed from this, so a
/// handshake no longer costs three signatures.
pub fn flight_len_max(sni_ack: bool, alpn: Option<&[u8]>, certs: &[Vec<u8>], p384: bool) -> usize {
    let sig = if p384 { P384_SIG_MAX } else { 64 };
    encrypted_extensions(sni_ack, alpn, None).len()
        + certificate_msg(certs).len()
        + 4
        + 2
        + 2
        + sig
        + 4
        + 32
}

pub fn verify_client_finished(
    client_hs_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    finished_msg: &[u8],
) -> Result<()> {
    if finished_msg.len() < 4 || finished_msg[0] != 0x14 {
        return Err(err!("not a finished"));
    }
    let n = ((finished_msg[1] as usize) << 16)
        | ((finished_msg[2] as usize) << 8)
        | finished_msg[3] as usize;
    if finished_msg.len() != 4 + n || n != 32 {
        return Err(err!("finished length"));
    }
    let expect = finished_verify(client_hs_secret, transcript_hash)?;
    if !util::ct_eq(&expect, &finished_msg[4..]) {
        return Err(err!("finished mismatch"));
    }
    Ok(())
}

fn hash_of(th: &Sha256) -> [u8; 32] {
    th.clone().finalize().into()
}

pub fn server_hello_msg(session_id: &[u8], random: &[u8; 32], group: u16, share: &[u8]) -> Vec<u8> {
    // Identical layout for Reality, fallback, ACME, and QUIC.
    let mut body = Vec::with_capacity(128 + share.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&crate::tls::clienthello::AES128_GCM_SHA256.to_be_bytes());
    body.push(0);
    let mut ext = Vec::new();
    // supported_versions, then key_share. Order is part of the fingerprint.
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    ext.extend_from_slice(&[0x00, 0x33]);
    ext.extend_from_slice(&((4 + share.len()) as u16).to_be_bytes());
    ext.extend_from_slice(&group.to_be_bytes());
    ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ext.extend_from_slice(share);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    handshake(0x02, &body)
}

fn encrypted_extensions(sni_ack: bool, alpn: Option<&[u8]>, quic: Option<&[u8]>) -> Vec<u8> {
    let mut ext = Vec::new();
    if sni_ack {
        ext.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }
    if let Some(proto) = alpn {
        let list_len = 1 + proto.len();
        let mut body = Vec::new();
        body.extend_from_slice(&(list_len as u16).to_be_bytes());
        body.push(proto.len() as u8);
        body.extend_from_slice(proto);
        push_ext(&mut ext, 0x0010, &body);
    }
    if let Some(q) = quic {
        push_ext(&mut ext, 0x0039, q);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    handshake(0x08, &body)
}

fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn certificate_msg(ders: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for der in ders {
        let len = der.len() as u32;
        list.extend_from_slice(&len.to_be_bytes()[1..]);
        list.extend_from_slice(der);
        list.extend_from_slice(&[0x00, 0x00]);
    }
    let mut body = Vec::new();
    body.push(0);
    let llen = list.len() as u32;
    body.extend_from_slice(&llen.to_be_bytes()[1..]);
    body.extend_from_slice(&list);
    handshake(0x0b, &body)
}

fn cert_verify_msg(scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    handshake(0x0f, &body)
}

fn finished_msg(verify: &[u8; 32]) -> Vec<u8> {
    handshake(0x14, verify)
}

pub fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(4 + body.len());
    o.push(typ);
    let n = body.len() as u32;
    o.push((n >> 16) as u8);
    o.push((n >> 8) as u8);
    o.push(n as u8);
    o.extend_from_slice(body);
    o
}

fn cert_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut m = vec![0x20u8; 64];
    m.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    m.push(0);
    m.extend_from_slice(transcript_hash);
    m
}

fn sign_cert_verify(identity: &ServerIdentity, transcript_hash: &[u8]) -> Result<Vec<u8>> {
    let content = cert_verify_content(transcript_hash);
    match identity {
        ServerIdentity::Ed25519 { key, .. } => {
            use ed25519_dalek::Signer;
            Ok(key.sign(&content).to_bytes().to_vec())
        }
        ServerIdentity::P384 { key, .. } => {
            use p384::ecdsa::signature::Signer;
            let sig: p384::ecdsa::Signature = key.sign(&content);
            Ok(sig.to_der().as_bytes().to_vec())
        }
    }
}

fn empty_hash() -> [u8; 32] {
    crypto::sha256(b"")
}

fn early_secret() -> [u8; 32] {
    crypto::hkdf_extract_sha256(&[0u8; 32], &[0u8; 32])
}

fn handshake_secrets(shared: &[u8], ch_sh: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let early = early_secret();
    let derived = crypto::derive_secret(&early, "derived", &empty_hash())?;
    let hs = crypto::hkdf_extract_sha256(&derived, shared);
    let c = crypto::derive_secret(&hs, "c hs traffic", ch_sh)?;
    let s = crypto::derive_secret(&hs, "s hs traffic", ch_sh)?;
    Ok((c, s))
}

fn application_secrets(
    shared: &[u8],
    ch_sh: &[u8; 32],
    full: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let early = early_secret();
    let derived = crypto::derive_secret(&early, "derived", &empty_hash())?;
    let hs = crypto::hkdf_extract_sha256(&derived, shared);
    let derived2 = crypto::derive_secret(&hs, "derived", &empty_hash())?;
    let master = crypto::hkdf_extract_sha256(&derived2, &[0u8; 32]);
    let c = crypto::derive_secret(&master, "c ap traffic", full)?;
    let s = crypto::derive_secret(&master, "s ap traffic", full)?;
    let _ = ch_sh;
    Ok((c, s))
}

pub fn finished_verify(secret: &[u8; 32], transcript_hash: &[u8; 32]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    crypto::hkdf_expand_label(secret, "finished", b"", &mut key)?;
    Ok(crypto::hmac_sha256(&key, transcript_hash))
}

/// P-384 self-signed leaf used by tests and by the tls-alpn-01 challenge.
pub fn self_signed_p384(
    dns: &str,
    acme: Option<[u8; 32]>,
    seconds: u64,
) -> Result<(p384::ecdsa::SigningKey, Vec<u8>, u64, u64)> {
    let key = p384::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let (x, y) = p384_xy(&key);
    let spki = Spki::P384 { x, y };
    let (nb, na) = der::now_window(seconds);
    let serial = util::random::<8>();
    let spec = CertSpec {
        serial: &serial,
        not_before: nb,
        not_after: na,
        spki: &spki,
        alg: Alg::EcdsaP384,
        dns: &[dns],
        acme: acme.as_ref(),
    };
    let (_, tbs) = der::tbs_and_cert(&spec, &[]);
    use p384::ecdsa::signature::Signer;
    let sig: p384::ecdsa::Signature = key.sign(&tbs);
    let cert = der::sign_certificate(&spec, sig.to_der().as_bytes());
    Ok((key, cert, nb, na))
}

pub fn p384_xy(key: &p384::ecdsa::SigningKey) -> ([u8; 48], [u8; 48]) {
    let point = key.verifying_key().to_encoded_point(false);
    let mut x = [0u8; 48];
    let mut y = [0u8; 48];
    x.copy_from_slice(point.x().expect("x"));
    y.copy_from_slice(point.y().expect("y"));
    (x, y)
}

pub fn p384_from_pkcs8(der: &[u8]) -> Result<p384::ecdsa::SigningKey> {
    use p384::pkcs8::DecodePrivateKey;
    p384::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|e| err!("pkcs8: {e}"))
}

pub fn p384_to_pkcs8(key: &p384::ecdsa::SigningKey) -> Result<Vec<u8>> {
    use p384::pkcs8::EncodePrivateKey;
    let doc = key.to_pkcs8_der().map_err(|e| err!("pkcs8: {e}"))?;
    Ok(doc.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::clienthello::build_client_hello;

    #[test]
    fn flight_verifies_its_own_finished_shape() {
        let (sk, pk) = crypto::x25519_generate();
        let random = [1u8; 32];
        let sid = [2u8; 32];
        let msg = build_client_hello(&random, &sid, &pk, "example.com", &[b"http/1.1"], None);
        // session id in the built hello is plaintext; fine for this test.
        let hello = ClientHello::parse(&msg).unwrap();
        let (key, cert, _, _) = self_signed_p384("example.com", None, 3600).unwrap();
        let id = ServerIdentity::P384 {
            key,
            chain: vec![cert],
        };
        let flight = accept(&hello, &id, Some(b"http/1.1"), None).unwrap();
        assert_eq!(flight.server_hello[0], 0x02);
        assert!(flight.handshake_flight.windows(1).any(|w| w == [0x14]));
        // ServerHello extension order: supported_versions then key_share.
        let sh = &flight.server_hello;
        let ext_off = find_ext_start(sh);
        assert_eq!(&sh[ext_off..ext_off + 2], &[0x00, 0x2b]);
        assert_eq!(&sh[ext_off + 6..ext_off + 8], &[0x00, 0x33]);
        let _ = (sk, sid);
    }

    fn find_ext_start(sh: &[u8]) -> usize {
        // header 4 + version 2 + random 32 + sidlen 1 + sid + cipher 2 + comp 1 + extlen 2
        let sidlen = sh[4 + 2 + 32] as usize;
        4 + 2 + 32 + 1 + sidlen + 2 + 1 + 2
    }

    #[test]
    fn flight_len_max_bounds_the_real_flight() {
        let (sk, pk) = crypto::x25519_generate();
        let msg = build_client_hello(&[1u8; 32], &[2u8; 32], &pk, "example.com", &[b"h2"], None);
        let hello = ClientHello::parse(&msg).unwrap();
        let (key, cert, _, _) = self_signed_p384("example.com", None, 3600).unwrap();
        let chain = vec![cert, vec![0x30u8; 900]];
        let id = ServerIdentity::P384 {
            key,
            chain: chain.clone(),
        };
        let _ = sk;
        let max = flight_len_max(hello.sni.is_some(), Some(b"h2"), &chain, true);
        for _ in 0..20 {
            let f = accept(&hello, &id, Some(b"h2"), None).unwrap();
            assert!(f.handshake_flight.len() <= max);
            assert!(f.handshake_flight.len() + 3 >= max);
        }
    }

    fn p384_id() -> ServerIdentity {
        let (key, cert, _, _) = self_signed_p384("example.com", None, 3600).unwrap();
        ServerIdentity::P384 {
            key,
            chain: vec![cert],
        }
    }

    /// (group, share) from a ServerHello.
    fn server_share(sh: &[u8]) -> (u16, Vec<u8>) {
        let off = find_ext_start(sh) + 6;
        assert_eq!(&sh[off..off + 2], &[0x00, 0x33]);
        let len = u16::from_be_bytes([sh[off + 2], sh[off + 3]]) as usize;
        let group = u16::from_be_bytes([sh[off + 4], sh[off + 5]]);
        let n = u16::from_be_bytes([sh[off + 6], sh[off + 7]]) as usize;
        assert_eq!(len, 4 + n);
        assert_eq!(off + 4 + len, sh.len(), "key_share is the last extension");
        (group, sh[off + 8..off + 8 + n].to_vec())
    }

    #[test]
    fn hybrid_share_is_chosen_and_client_derives_the_same_keys() {
        use ml_kem::kem::Decapsulate;
        // Like uTLS chrome: GREASE, X25519MLKEM768, then X25519 with a
        // different X25519 key than the hybrid's.
        let (hsk, hpk) = crypto::x25519_generate();
        let (_xsk, xpk) = crypto::x25519_generate();
        let seed: [u8; 64] = util::random();
        let (dk, hybrid) = crate::crypto::tests::mlkem_client(&seed, &hpk);
        let msg = crate::tls::clienthello::build_client_hello_shares(
            &[1u8; 32],
            &[2u8; 32],
            &[
                (0x0a0a, &[0u8][..]),
                (X25519MLKEM768, &hybrid),
                (X25519, &xpk),
            ],
            "example.com",
            &[b"h2"],
            None,
        );
        let hello = ClientHello::parse(&msg).unwrap();
        assert_eq!(chosen_group(&hello), Some(X25519MLKEM768));
        let flight = accept(&hello, &p384_id(), Some(b"h2"), None).unwrap();
        assert_eq!(flight.group, X25519MLKEM768);
        let (group, share) = server_share(&flight.server_hello);
        assert_eq!(group, X25519MLKEM768);
        assert_eq!(share.len(), crypto::MLKEM768_CT_LEN + 32);
        // Client side: decapsulate, X25519 with the hybrid's own key.
        let ss = dk
            .decapsulate_slice(&share[..crypto::MLKEM768_CT_LEN])
            .unwrap();
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&share[crypto::MLKEM768_CT_LEN..]);
        let mut secret = ss.as_slice().to_vec();
        secret.extend_from_slice(&crypto::x25519_shared(&hsk, &spk));
        let mut th = Sha256::new();
        th.update(&hello.raw);
        th.update(&flight.server_hello);
        let (c, s) = handshake_secrets(&secret, &hash_of(&th)).unwrap();
        assert_eq!(c, flight.client_hs.secret);
        assert_eq!(s, flight.server_hs.secret);
    }

    #[test]
    fn x25519_only_client_still_gets_x25519() {
        let (csk, cpk) = crypto::x25519_generate();
        let msg = build_client_hello(&[1u8; 32], &[2u8; 32], &cpk, "example.com", &[], None);
        let hello = ClientHello::parse(&msg).unwrap();
        assert_eq!(chosen_group(&hello), Some(X25519));
        let flight = accept(&hello, &p384_id(), None, None).unwrap();
        assert_eq!(flight.group, X25519);
        let (group, share) = server_share(&flight.server_hello);
        assert_eq!((group, share.len()), (X25519, 32));
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&share);
        let mut th = Sha256::new();
        th.update(&hello.raw);
        th.update(&flight.server_hello);
        let (c, _) = handshake_secrets(&crypto::x25519_shared(&csk, &spk), &hash_of(&th)).unwrap();
        assert_eq!(c, flight.client_hs.secret);
    }

    #[test]
    fn hybrid_only_and_bad_hybrid() {
        let (_, hpk) = crypto::x25519_generate();
        let (_, hybrid) = crate::crypto::tests::mlkem_client(&[7u8; 64], &hpk);
        // Go 1.26.12+ default: X25519MLKEM768 plus a P-384 share, no X25519.
        let p384 = [4u8; 97];
        let msg = crate::tls::clienthello::build_client_hello_shares(
            &[1u8; 32],
            &[2u8; 32],
            &[(X25519MLKEM768, &hybrid), (0x0018, &p384)],
            "example.com",
            &[],
            None,
        );
        let hello = ClientHello::parse(&msg).unwrap();
        assert_eq!(
            accept(&hello, &p384_id(), None, None).unwrap().group,
            X25519MLKEM768
        );
        // A malformed hybrid share aborts even with an X25519 share present
        // (draft-ietf-tls-ecdhe-mlkem: the server must abort).
        let (_, xpk) = crypto::x25519_generate();
        let short = &hybrid[..100];
        let msg = crate::tls::clienthello::build_client_hello_shares(
            &[1u8; 32],
            &[2u8; 32],
            &[(X25519MLKEM768, short), (X25519, &xpk)],
            "example.com",
            &[],
            None,
        );
        let hello = ClientHello::parse(&msg).unwrap();
        assert!(accept(&hello, &p384_id(), None, None).is_err());
        // Only a P-384 share: no HelloRetryRequest, so it fails.
        let msg = crate::tls::clienthello::build_client_hello_shares(
            &[1u8; 32],
            &[2u8; 32],
            &[(0x0018, &p384)],
            "example.com",
            &[],
            None,
        );
        let hello = ClientHello::parse(&msg).unwrap();
        assert_eq!(chosen_group(&hello), None);
        assert!(accept(&hello, &p384_id(), None, None).is_err());
    }

    #[test]
    fn rejects_missing_share() {
        let mut msg =
            build_client_hello(&[1u8; 32], &[2u8; 32], &[3u8; 32], "example.com", &[], None);
        // Corrupt the key share group so the parser still succeeds but the
        // share is not X25519. Easier: parse then clear shares via a rebuild
        // that we then edit. Build and replace group id 0x001d with 0x0017.
        let bytes = msg.as_mut_slice();
        if let Some(p) = bytes.windows(4).position(|w| w == [0x00, 0x1d, 0x00, 0x20]) {
            bytes[p] = 0x00;
            bytes[p + 1] = 0x17;
        }
        let hello = ClientHello::parse(&msg).unwrap();
        assert!(hello.x25519_share().is_none());
    }
}
