// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Adapted from Xray-core (MPL-2.0) transport/internet/reality and the
// REALITY TLS server handshake: session_id AES-256-GCM and the temporary
// certificate whose signature is HMAC-SHA512(auth_key, ed25519 public key).

//! Reality authentication.
//!
//! `auth_key = HKDF-SHA256(ikm = ECDH(reality_static, client_share),
//! salt = ClientHello.random[0..20], info = "REALITY")`.
//! The 32-byte session_id is AES-256-GCM(key = auth_key,
//! nonce = random[20..32], aad = ClientHello with session_id zeroed).
//! Plaintext is 16 bytes: version[0..3], reserved[3], unix time[4..8],
//! short_id[8..16].

use std::collections::HashMap;

use ed25519_dalek::SigningKey;

use crate::crypto::{self, aes256_open};
use crate::tls::clienthello::ClientHello;
use crate::tls::der;
use crate::util::{self, ct_eq};

pub struct Identity {
    key: SigningKey,
    template: Vec<u8>,
}

impl Identity {
    pub fn generate() -> Self {
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let pk = key.verifying_key().to_bytes();
        let (nb, na) = der::now_window(30 * 24 * 3600);
        let template = der::ed25519_template(&pk, nb, na);
        Identity { key, template }
    }

    pub fn cert_for(&self, auth_key: &[u8; 32]) -> Vec<u8> {
        let mut cert = self.template.clone();
        let mac = crypto::hmac_sha512(auth_key, &self.key.verifying_key().to_bytes());
        let n = cert.len();
        cert[n - 64..].copy_from_slice(&mac);
        cert
    }

    /// Length of every certificate `cert_for` returns.
    pub fn cert_len(&self) -> usize {
        self.template.len()
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.key
    }
}

/// 120-second replay window, capped at 4096 entries. A hit forces fallback.
/// Expiries are kept in insertion order, so pruning pops from the front
/// instead of scanning the whole map on every hello (L1).
pub struct Replay {
    map: HashMap<[u8; 32], u64>,
    order: std::collections::VecDeque<(u64, [u8; 32])>,
}

impl Replay {
    pub fn new() -> Self {
        Replay {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    fn prune(&mut self, now: u64) {
        while let Some(&(exp, key)) = self.order.front() {
            if exp > now {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key) == Some(&exp) {
                self.map.remove(&key);
            }
        }
    }

    /// True when this session id was already accepted inside the window.
    pub fn contains(&mut self, id: &[u8], now: u64) -> bool {
        if id.len() != 32 {
            return false;
        }
        self.prune(now);
        let mut key = [0u8; 32];
        key.copy_from_slice(id);
        self.map.get(&key).map(|&exp| exp > now).unwrap_or(false)
    }

    /// Remember a session id that just authenticated. False when it was
    /// already seen (a replay) or the cache is full; the caller treats both
    /// as a replay.
    pub fn remember(&mut self, id: &[u8], now: u64) -> bool {
        if id.len() != 32 || self.contains(id, now) {
            return false;
        }
        if self.map.len() >= 4096 {
            return false;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(id);
        let exp = now.saturating_add(120);
        self.map.insert(key, exp);
        self.order.push_back((exp, key));
        true
    }
}

impl Default for Replay {
    fn default() -> Self {
        Self::new()
    }
}

/// `Some(auth_key)` when the ClientHello passes Reality checks.
pub fn authenticate(
    reality_sk: &[u8; 32],
    short_id: &[u8; 8],
    hello: &ClientHello,
    now: u64,
) -> Option<[u8; 32]> {
    if hello.session_id.len() != 32 {
        return None;
    }
    let share = hello.x25519_share()?;
    let shared = crypto::x25519_shared(reality_sk, &share);
    let prk = crypto::hkdf_extract_sha256(&hello.random[..20], &shared);
    let mut auth = [0u8; 32];
    crypto::hkdf_expand_sha256(&prk, b"REALITY", &mut auth).ok()?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hello.random[20..32]);
    let aad = hello.reality_aad();
    let plain = aes256_open(&auth, &nonce, &aad, &hello.session_id).ok()?;
    if plain.len() != 16 {
        return None;
    }
    let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as i64;
    let drift = (now as i64).saturating_sub(ts).abs();
    if drift > 60 {
        return None;
    }
    if !ct_eq(&plain[8..16], short_id) {
        return None;
    }
    let _ = util::now_unix();
    Some(auth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes256_seal;
    use crate::tls::clienthello::{build_client_hello, ClientHello};

    #[test]
    fn roundtrip_matches_xray_layout() {
        let (server_sk, server_pk) = crypto::x25519_generate();
        let (client_sk, client_pk) = crypto::x25519_generate();
        let random = util::random::<32>();
        let short_id = util::random::<8>();
        let now = 1_700_000_000u64;
        let mut plain = [0u8; 16];
        plain[0] = 25;
        plain[1] = 1;
        plain[2] = 1;
        plain[4..8].copy_from_slice(&(now as u32).to_be_bytes());
        plain[8..16].copy_from_slice(&short_id);

        let mut hello_raw = build_client_hello(
            &random,
            &[0u8; 32],
            &client_pk,
            "example.com",
            &[b"h2"],
            None,
        );
        let draft = ClientHello::parse(&hello_raw).unwrap();
        let aad = draft.reality_aad();
        let shared = crypto::x25519_shared(&client_sk, &server_pk);
        let prk = crypto::hkdf_extract_sha256(&random[..20], &shared);
        let mut auth = [0u8; 32];
        crypto::hkdf_expand_sha256(&prk, b"REALITY", &mut auth).unwrap();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&random[20..32]);
        let ct = aes256_seal(&auth, &nonce, &aad, &plain).unwrap();
        assert_eq!(ct.len(), 32);
        let off = draft.session_off;
        hello_raw[off..off + 32].copy_from_slice(&ct);
        let hello = ClientHello::parse(&hello_raw).unwrap();
        let got = authenticate(&server_sk, &short_id, &hello, now).expect("auth");
        assert_eq!(got, auth);

        let id = Identity::generate();
        let cert = id.cert_for(&got);
        let mac = crypto::hmac_sha512(&got, &id.signing_key().verifying_key().to_bytes());
        assert_eq!(&cert[cert.len() - 64..], &mac);
    }

    /// sing-box/uTLS chrome: X25519MLKEM768 (its own X25519 key) and a
    /// standalone X25519 share; the Reality auth key comes from the
    /// standalone one (uTLS `KeyShareKeys.Ecdhe`). The TLS key exchange then
    /// still picks the hybrid group.
    #[test]
    fn auth_uses_standalone_x25519_next_to_a_hybrid_share() {
        use crate::tls::clienthello::{build_client_hello_shares, X25519, X25519MLKEM768};
        let (server_sk, server_pk) = crypto::x25519_generate();
        let (hybrid_sk, hybrid_pk) = crypto::x25519_generate();
        let (client_sk, client_pk) = crypto::x25519_generate();
        let (_, hybrid) = crate::crypto::tests::mlkem_client(&[9u8; 64], &hybrid_pk);
        let random = util::random::<32>();
        let short_id = util::random::<8>();
        let now = 1_700_000_000u64;
        let mut plain = [0u8; 16];
        plain[4..8].copy_from_slice(&(now as u32).to_be_bytes());
        plain[8..16].copy_from_slice(&short_id);
        let mut hello_raw = build_client_hello_shares(
            &random,
            &[0u8; 32],
            &[(X25519MLKEM768, &hybrid), (X25519, &client_pk)],
            "example.com",
            &[b"h2"],
            None,
        );
        let draft = ClientHello::parse(&hello_raw).unwrap();
        let shared = crypto::x25519_shared(&client_sk, &server_pk);
        let prk = crypto::hkdf_extract_sha256(&random[..20], &shared);
        let mut auth = [0u8; 32];
        crypto::hkdf_expand_sha256(&prk, b"REALITY", &mut auth).unwrap();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&random[20..32]);
        let ct = aes256_seal(&auth, &nonce, &draft.reality_aad(), &plain).unwrap();
        let off = draft.session_off;
        hello_raw[off..off + 32].copy_from_slice(&ct);
        let hello = ClientHello::parse(&hello_raw).unwrap();
        assert_eq!(authenticate(&server_sk, &short_id, &hello, now), Some(auth));
        assert_eq!(
            crate::tls::handshake::chosen_group(&hello),
            Some(X25519MLKEM768)
        );
        // Signed with the hybrid's X25519 key instead: no standalone share
        // would be needed, but with one present it is the one used, so this
        // fails (as in Xray's REALITY server).
        let wrong = crypto::x25519_shared(&hybrid_sk, &server_pk);
        let prk = crypto::hkdf_extract_sha256(&random[..20], &wrong);
        let mut auth2 = [0u8; 32];
        crypto::hkdf_expand_sha256(&prk, b"REALITY", &mut auth2).unwrap();
        let ct2 = aes256_seal(&auth2, &nonce, &draft.reality_aad(), &plain).unwrap();
        hello_raw[off..off + 32].copy_from_slice(&ct2);
        let hello = ClientHello::parse(&hello_raw).unwrap();
        assert_eq!(authenticate(&server_sk, &short_id, &hello, now), None);
    }

    #[test]
    fn replay_and_clock() {
        let mut r = Replay::new();
        let id = [1u8; 32];
        assert!(!r.contains(&id, 1000));
        assert!(r.remember(&id, 1000));
        assert!(r.contains(&id, 1000));
        assert!(!r.contains(&id, 1000 + 121));
    }
}
