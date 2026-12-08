//! Thin wrappers over RustCrypto. TLS 1.3 and QUIC share one HKDF-Expand-Label.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as AeadKeyInit, Nonce, Tag};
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

#[cfg(test)]
mod tests {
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

    fn hex(b: &[u8]) -> String {
        crate::util::hex_encode(b)
    }
    fn hex_to<const N: usize>(b: [u8; N]) -> [u8; N] {
        b
    }
}
