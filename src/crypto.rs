//! Thin wrappers over RustCrypto. TLS 1.3 and QUIC share one HKDF-Expand-Label.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::Result;

pub type HmacSha256 = Hmac<Sha256>;
pub type HmacSha512 = Hmac<Sha512>;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize().into()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut m = <HmacSha512 as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| err!("hkdf prk"))?;
    hk.expand(info, out).map_err(|_| err!("hkdf expand"))?;
    Ok(())
}

/// RFC 8446 HkdfLabel, also used by QUIC (RFC 9001).
pub fn hkdf_expand_label(secret: &[u8], label: &str, context: &[u8], out: &mut [u8]) -> Result<()> {
    let mut full = [0u8; 64];
    let prefix = b"tls13 ";
    let lb = label.as_bytes();
    if prefix.len() + lb.len() > full.len() {
        return Err(err!("label too long"));
    }
    full[..prefix.len()].copy_from_slice(prefix);
    full[prefix.len()..prefix.len() + lb.len()].copy_from_slice(lb);
    let full_len = prefix.len() + lb.len();

    let mut info = [0u8; 128];
    if 2 + 1 + full_len + 1 + context.len() > info.len() {
        return Err(err!("hkdf label too long"));
    }
    let n = out.len() as u16;
    info[0] = (n >> 8) as u8;
    info[1] = n as u8;
    info[2] = full_len as u8;
    info[3..3 + full_len].copy_from_slice(&full[..full_len]);
    let cpos = 3 + full_len;
    info[cpos] = context.len() as u8;
    info[cpos + 1..cpos + 1 + context.len()].copy_from_slice(context);
    let info_len = cpos + 1 + context.len();
    hkdf_expand_sha256(secret, &info[..info_len], out)
}

pub fn derive_secret(secret: &[u8], label: &str, transcript_hash: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out)?;
    Ok(out)
}

#[derive(Clone, Copy)]
pub struct TrafficKeys {
    pub secret: [u8; 32],
    pub key: [u8; 16],
    pub iv: [u8; 12],
    /// QUIC header-protection key. Unused by the TCP record layer.
    pub hp: [u8; 16],
}

impl TrafficKeys {
    pub fn from_secret(secret: [u8; 32], quic: bool) -> Result<Self> {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        if quic {
            hkdf_expand_label(&secret, "quic key", b"", &mut key)?;
            hkdf_expand_label(&secret, "quic iv", b"", &mut iv)?;
            hkdf_expand_label(&secret, "quic hp", b"", &mut hp)?;
        } else {
            hkdf_expand_label(&secret, "key", b"", &mut key)?;
            hkdf_expand_label(&secret, "iv", b"", &mut iv)?;
        }
        Ok(TrafficKeys {
            secret,
            key,
            iv,
            hp,
        })
    }
}

/// Next QUIC application-traffic generation. Header protection stays on the
/// original key; only the AEAD key and IV advance (RFC 9001 §6).
pub fn quic_key_update(keys: &TrafficKeys) -> Result<TrafficKeys> {
    let mut secret = [0u8; 32];
    hkdf_expand_label(&keys.secret, "quic ku", b"", &mut secret)?;
    let mut next = TrafficKeys::from_secret(secret, true)?;
    next.hp = keys.hp;
    Ok(next)
}

/// TLS 1.3 nonce: IV with the sequence number XORed into the last 8 bytes.
pub fn traffic_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    let s = seq.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= s[i];
    }
    n
}

pub fn aes128_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| err!("aes key"))?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf)
        .map_err(|_| err!("aes seal"))?;
    buf.extend_from_slice(tag.as_slice());
    Ok(())
}

pub fn aes128_seal_detached(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16]> {
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| err!("aes key"))?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf)
        .map_err(|_| err!("aes seal"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

pub fn aes128_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Result<usize> {
    if buf.len() < 16 {
        return Err(err!("ciphertext short"));
    }
    let (ct, tag) = buf.split_at_mut(buf.len() - 16);
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| err!("aes key"))?;
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, ct, Tag::from_slice(tag))
        .map_err(|_| err!("aes open"))?;
    Ok(ct.len())
}

/// Reality session_id. Ciphertext is 32 bytes (16 plaintext + 16 tag).
pub fn aes256_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(err!("ciphertext short"));
    }
    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let mut buf = ct.to_vec();
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| err!("aes key"))?;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            &mut buf,
            Tag::from_slice(tag),
        )
        .map_err(|_| err!("aes open"))?;
    Ok(buf)
}

pub fn aes256_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = plaintext.to_vec();
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| err!("aes key"))?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf)
        .map_err(|_| err!("aes seal"))?;
    buf.extend_from_slice(tag.as_slice());
    Ok(buf)
}

/// One-block AES-128 encrypt. QUIC header protection uses this as AES-ECB.
pub fn aes128_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes::Aes128::new(key.into());
    let mut b = aes::Block::from(*block);
    cipher.encrypt_block(&mut b);
    b.into()
}

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    let sk = x25519_dalek::StaticSecret::from(*secret);
    x25519_dalek::PublicKey::from(&sk).to_bytes()
}

pub fn x25519_shared(secret: &[u8; 32], peer: &[u8; 32]) -> [u8; 32] {
    let sk = x25519_dalek::StaticSecret::from(*secret);
    let pk = x25519_dalek::PublicKey::from(*peer);
    sk.diffie_hellman(&pk).to_bytes()
}

pub fn x25519_generate() -> ([u8; 32], [u8; 32]) {
    let sk = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let pk = x25519_dalek::PublicKey::from(&sk);
    (sk.to_bytes(), pk.to_bytes())
}

/// ML-KEM-768 encapsulation key, as the client sends it (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext, as the server returns it.
pub const MLKEM768_CT_LEN: usize = 1088;
/// X25519MLKEM768 client key share: ML-KEM-768 encapsulation key, then the
/// X25519 public key (draft-ietf-tls-ecdhe-mlkem).
pub const X25519MLKEM768_CLIENT_LEN: usize = MLKEM768_EK_LEN + 32;

/// X25519 with the RFC 8446 7.4.2 check: an all-zero result (a low-order
/// peer point) aborts the handshake.
pub fn x25519_agree(secret: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32]> {
    let ss = x25519_shared(secret, peer);
    if ss.iter().all(|b| *b == 0) {
        return Err(err!("x25519 shared secret is zero"));
    }
    Ok(ss)
}

/// Server half of X25519MLKEM768. `client` is the client's key share.
/// Returns (server key share, shared secret): the share is the ML-KEM
/// ciphertext followed by our X25519 public key, the secret is the ML-KEM
/// shared secret followed by the X25519 one. Both orders are the draft's:
/// ML-KEM first, unlike the older X25519Kyber768Draft00.
pub fn x25519mlkem768_server(client: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (sk, _) = x25519_generate();
    let m: [u8; 32] = crate::util::random();
    x25519mlkem768_server_with(client, &m, &sk)
}

/// Deterministic core of [`x25519mlkem768_server`]: `m` is the ML-KEM
/// encapsulation randomness and `sk` our X25519 secret.
pub fn x25519mlkem768_server_with(
    client: &[u8],
    m: &[u8; 32],
    sk: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    use ml_kem::ml_kem_768::EncapsulationKey;
    if client.len() != X25519MLKEM768_CLIENT_LEN {
        return Err(err!("X25519MLKEM768 key share has length {}", client.len()));
    }
    let (ek_bytes, x_peer) = client.split_at(MLKEM768_EK_LEN);
    let ek_arr =
        ml_kem::array::Array::try_from(ek_bytes).map_err(|_| err!("ML-KEM-768 key length"))?;
    // FIPS 203 7.2 input check (modulus): reject a key whose coefficients
    // are not reduced. The draft requires the server to abort.
    let ek = EncapsulationKey::new(&ek_arr).map_err(|_| err!("ML-KEM-768 key is not valid"))?;
    let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    let mut peer = [0u8; 32];
    peer.copy_from_slice(x_peer);
    let x_ss = x25519_agree(sk, &peer)?;
    let mut share = Vec::with_capacity(MLKEM768_CT_LEN + 32);
    share.extend_from_slice(ct.as_slice());
    share.extend_from_slice(&x25519_public(sk));
    let mut secret = Vec::with_capacity(64);
    secret.extend_from_slice(ss.as_slice());
    secret.extend_from_slice(&x_ss);
    Ok((share, secret))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn quic_initial_keys_rfc9001() {
        // RFC 9001 Appendix A.1. DCID 8394c8f03e515708.
        let cid = hex_to([0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let salt = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let initial = hkdf_extract_sha256(&salt, &cid);
        assert_eq!(
            hex(&initial),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        let client = derive_secret(&initial, "client in", b"").unwrap();
        assert_eq!(
            hex(&client),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        let keys = TrafficKeys::from_secret(client, true).unwrap();
        assert_eq!(hex(&keys.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&keys.hp), "9f50449e04a0e810283a1e9933adedd2");

        let server = derive_secret(&initial, "server in", b"").unwrap();
        assert_eq!(
            hex(&server),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );
        let sk = TrafficKeys::from_secret(server, true).unwrap();
        assert_eq!(hex(&sk.key), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(hex(&sk.iv), "0ac1493ca1905853b0bba03e");
        assert_eq!(hex(&sk.hp), "c206b8d9b9f0f37644430b490eeaa314");
    }

    #[test]
    fn aes_roundtrip() {
        let key = [7u8; 16];
        let nonce = [1u8; 12];
        let mut buf = b"hello tls".to_vec();
        aes128_seal(&key, &nonce, b"aad", &mut buf).unwrap();
        let n = aes128_open(&key, &nonce, b"aad", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello tls");
    }

    /// Test client for X25519MLKEM768: ML-KEM-768 key from a 64-byte seed
    /// (d || z) and the client share ek || x25519_pub.
    pub(crate) fn mlkem_client(
        seed: &[u8; 64],
        x_pub: &[u8; 32],
    ) -> (ml_kem::ml_kem_768::DecapsulationKey, Vec<u8>) {
        use ml_kem::kem::KeyExport;
        let dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(ml_kem::Seed::from(*seed));
        let mut share = dk.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(x_pub);
        (dk, share)
    }

    /// Known answer, generated with Go 1.27 crypto/mlkem
    /// (NewDecapsulationKey768, mlkemtest.Encapsulate768) and crypto/ecdh,
    /// an independent implementation: seed = 00..3f, m = 42 x 32, X25519
    /// keys from RFC 7748 6.1 (Alice = client, Bob = server).
    #[test]
    fn x25519mlkem768_known_answer_matches_go() {
        let mut seed = [0u8; 64];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let alice_pub: [u8; 32] =
            from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_sk: [u8; 32] =
            from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let (dk, client) = mlkem_client(&seed, &alice_pub);
        assert_eq!(client.len(), X25519MLKEM768_CLIENT_LEN);
        assert_eq!(
            hex(&sha256(&client[..MLKEM768_EK_LEN])),
            "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"
        );
        let (share, secret) = x25519mlkem768_server_with(&client, &[0x42; 32], &bob_sk).unwrap();
        assert_eq!(share.len(), MLKEM768_CT_LEN + 32);
        assert_eq!(
            hex(&sha256(&share[..MLKEM768_CT_LEN])),
            "9c7b2f8d05c70575ec03ed8f93b7bb298e1506b97e54e5e885748965b1466f1c"
        );
        assert_eq!(
            hex(&sha256(&share)),
            "e6748e9d1500e73fdd4e0734e87f04beb2d4b5d262dab61c7b40af3b960434c8"
        );
        // ML-KEM shared secret, then the RFC 7748 X25519 shared secret.
        assert_eq!(
            hex(&secret),
            "b83e7f23b33f909715c7a50b0d4b1f6684d53e1f4b9056f803b29f058ccb5566\
             4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        // The client recovers the same ML-KEM secret from the ciphertext.
        use ml_kem::kem::Decapsulate;
        let ss = dk.decapsulate_slice(&share[..MLKEM768_CT_LEN]).unwrap();
        assert_eq!(ss.as_slice(), &secret[..32]);
    }

    #[test]
    fn x25519mlkem768_random_roundtrip_and_rejects() {
        use ml_kem::kem::Decapsulate;
        let (csk, cpk) = x25519_generate();
        let seed: [u8; 64] = crate::util::random();
        let (dk, client) = mlkem_client(&seed, &cpk);
        let (share, secret) = x25519mlkem768_server(&client).unwrap();
        let ss = dk.decapsulate_slice(&share[..MLKEM768_CT_LEN]).unwrap();
        let mut spk = [0u8; 32];
        spk.copy_from_slice(&share[MLKEM768_CT_LEN..]);
        let mut expect = ss.as_slice().to_vec();
        expect.extend_from_slice(&x25519_shared(&csk, &spk));
        assert_eq!(secret, expect);
        // Wrong length.
        assert!(x25519mlkem768_server(&client[..client.len() - 1]).is_err());
        assert!(x25519mlkem768_server(&[]).is_err());
        // Encapsulation key with an unreduced coefficient (0xfff > q):
        // FIPS 203 modulus check.
        let mut bad = client.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(x25519mlkem768_server(&bad).is_err());
        // Low-order X25519 point: all-zero shared secret aborts.
        let mut zero = client;
        for b in &mut zero[MLKEM768_EK_LEN..] {
            *b = 0;
        }
        assert!(x25519mlkem768_server(&zero).is_err());
    }

    fn from_hex<const N: usize>(s: &str) -> [u8; N] {
        crate::util::hex_decode_array(s).unwrap()
    }

    fn hex(b: &[u8]) -> String {
        crate::util::hex_encode(b)
    }
    fn hex_to<const N: usize>(b: [u8; N]) -> [u8; N] {
        b
    }
}
