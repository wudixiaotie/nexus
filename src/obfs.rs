//! Hysteria 2 "salamander" UDP obfuscation.
//!
//! Wire format of one datagram: an 8-byte random salt, then the QUIC packet
//! XORed with a keystream. The keystream is `BLAKE2b-256(psk || salt)`
//! (32 bytes) repeated to the packet length. The password is at least four
//! bytes. Both directions use the same construction, so the client sends a
//! salt of its own with every packet and the server answers with fresh ones.
//!
//! Both operations work in place on the buffer the caller already has: one
//! hash of at most one BLAKE2b block per packet and a byte-wise XOR that the
//! compiler vectorizes. Nothing is allocated per packet.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use crate::Result;

/// Salt bytes in front of every obfuscated datagram.
pub const SALT_LEN: usize = 8;
/// Shortest password the protocol accepts.
pub const MIN_PSK: usize = 4;
const KEY_LEN: usize = 32;

#[derive(Clone)]
pub struct Salamander {
    psk: Vec<u8>,
}

impl Salamander {
    pub fn new(psk: &[u8]) -> Result<Self> {
        if psk.len() < MIN_PSK {
            return Err(err!("obfs password must be at least {MIN_PSK} bytes"));
        }
        Ok(Salamander { psk: psk.to_vec() })
    }

    fn key(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        let mut h = Blake2b::<U32>::new();
        h.update(&self.psk);
        h.update(salt);
        h.finalize().into()
    }

    fn xor(key: &[u8; KEY_LEN], data: &mut [u8]) {
        for chunk in data.chunks_mut(KEY_LEN) {
            for (b, k) in chunk.iter_mut().zip(key.iter()) {
                *b ^= *k;
            }
        }
    }

    /// Turn a received datagram into the plain packet, in place. Returns the
    /// offset of the packet inside `buf` (always [`SALT_LEN`]), or `None` when
    /// the datagram is too short to carry a salt and a packet.
    pub fn deobfuscate(&self, buf: &mut [u8]) -> Option<usize> {
        if buf.len() <= SALT_LEN {
            return None;
        }
        let (salt, body) = buf.split_at_mut(SALT_LEN);
        let key = self.key(salt);
        Self::xor(&key, body);
        Some(SALT_LEN)
    }

    /// Obfuscate `packet` into `out` (cleared first): salt, then the XORed
    /// packet. `out` keeps its capacity between calls, so the send path
    /// allocates once.
    pub fn obfuscate_into(&self, rng: &mut SaltRng, packet: &[u8], out: &mut Vec<u8>) {
        out.clear();
        let salt = rng.next_salt();
        out.extend_from_slice(&salt);
        out.extend_from_slice(packet);
        let key = self.key(&salt);
        Self::xor(&key, &mut out[SALT_LEN..]);
    }
}

/// Salt generator: xoshiro256** seeded once from the OS. Salts are public on
/// the wire, they only have to be fresh and look random, so a getrandom call
/// per packet is not needed.
pub struct SaltRng {
    s: [u64; 4],
}

impl SaltRng {
    pub fn new() -> Self {
        let seed: [u8; 32] = crate::util::random();
        let mut s = [0u64; 4];
        for (i, w) in s.iter_mut().enumerate() {
            *w = u64::from_le_bytes(seed[i * 8..i * 8 + 8].try_into().unwrap());
        }
        if s == [0; 4] {
            s[0] = 0x9e37_79b9_7f4a_7c15;
        }
        SaltRng { s }
    }

    pub fn next_salt(&mut self) -> [u8; SALT_LEN] {
        let r = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        r.to_le_bytes()
    }
}

impl Default for SaltRng {
    fn default() -> Self {
        Self::new()
    }
}

/// A fresh random password for `config set obfs on`: 24 random bytes as
/// unpadded base64url, 32 characters.
pub fn generate_password() -> String {
    crate::util::b64url_encode(&crate::util::random::<24>())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: &[u8] = b"hello world";
    const SALT: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

    #[test]
    fn keystream_is_blake2b_256_of_psk_then_salt() {
        let s = Salamander::new(PSK).unwrap();
        // Computed independently with Python hashlib.blake2b(digest_size=32).
        let want = "5108107667396b8c555bde6b5d19f90c75c62c92c75d09b77ffc8e1d12efc54e";
        let got: String = s.key(&SALT).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, want);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    // Vectors printed by the official Hysteria Go code (see README, "How the
    // obfuscation was checked"): psk "hello world".
    #[test]
    fn matches_official_go_vectors() {
        let s = Salamander::new(PSK).unwrap();
        // Fixed wire packets: salt 0..7, body bytes i*3. Go's Deobfuscate gave:
        let mut wire = unhex(
            "0001020304050607000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d606366696c6f7275",
        );
        let off = s.deobfuscate(&mut wire).unwrap();
        assert_eq!(
            &wire[off..],
            &unhex(
                "510b167f6b3679994d40c04a793ed32145f51aabfb624bf237b7c04c46b89f13316b761f0b5619f9"
            )[..]
        );
        let mut one = unhex("000102030405060700");
        let off = s.deobfuscate(&mut one).unwrap();
        assert_eq!(&one[off..], &[0x51]);
        // A packet Go obfuscated with a random salt: we must read it.
        let mut wire = unhex(
            "48546d768ed440c6a0406553233a2ce8c02a9da6a972a1f48dd45ba87554083b315e92f6327a84d780604573031a0cc8e00abd86895281d4adf4",
        );
        let off = s.deobfuscate(&mut wire).unwrap();
        let want: Vec<u8> = (0..50u8).map(|i| 255 - i).collect();
        assert_eq!(&wire[off..], &want[..]);
    }

    #[test]
    fn roundtrip_in_place_for_every_length() {
        let s = Salamander::new(b"correct horse").unwrap();
        let mut rng = SaltRng::new();
        let mut out = Vec::new();
        for len in [1usize, 2, 31, 32, 33, 63, 64, 65, 1200, 1252] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            s.obfuscate_into(&mut rng, &plain, &mut out);
            assert_eq!(out.len(), len + SALT_LEN);
            if len >= 16 {
                assert_ne!(&out[SALT_LEN..], &plain[..], "len {len} not obfuscated");
            }
            let off = s.deobfuscate(&mut out).unwrap();
            assert_eq!(&out[off..], &plain[..], "len {len}");
        }
    }

    #[test]
    fn short_datagrams_and_short_passwords_are_refused() {
        let s = Salamander::new(b"abcd").unwrap();
        assert!(Salamander::new(b"abc").is_err());
        assert!(Salamander::new(b"").is_err());
        for n in 0..=SALT_LEN {
            assert!(s.deobfuscate(&mut vec![0u8; n]).is_none(), "{n}");
        }
        assert!(s.deobfuscate(&mut [0u8; 9]).is_some());
    }

    #[test]
    fn wrong_password_does_not_recover_the_packet() {
        let a = Salamander::new(b"password-one").unwrap();
        let b = Salamander::new(b"password-two").unwrap();
        let mut rng = SaltRng::new();
        let mut out = Vec::new();
        let plain = vec![0xC0u8; 100];
        a.obfuscate_into(&mut rng, &plain, &mut out);
        b.deobfuscate(&mut out).unwrap();
        assert_ne!(&out[SALT_LEN..], &plain[..]);
    }

    #[test]
    fn salts_are_fresh_and_passwords_generated_are_long_and_url_safe() {
        let mut rng = SaltRng::new();
        let salts: std::collections::HashSet<[u8; 8]> =
            (0..10_000).map(|_| rng.next_salt()).collect();
        assert_eq!(salts.len(), 10_000);
        let p = generate_password();
        assert_eq!(p.len(), 32);
        assert!(p
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(p, generate_password());
    }
}
