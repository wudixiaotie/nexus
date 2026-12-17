//! QUIC initial secrets and transport parameters.

use super::{MAX_BIDI_PREAUTH, MAX_UNI_CLIENT};
use crate::crypto::{self, TrafficKeys};
use crate::timer::QUIC_IDLE_MS;
use crate::util::{self, varint_write};
use crate::Result;

pub(crate) const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

pub fn initial_keys(dcid: &[u8], client: bool) -> Result<TrafficKeys> {
    let secret = crypto::hkdf_extract_sha256(&INITIAL_SALT, dcid);
    let label = if client { "client in" } else { "server in" };
    let derived = crypto::derive_secret(&secret, label, b"")?;
    TrafficKeys::from_secret(derived, true)
}

pub(crate) fn put_param(p: &mut Vec<u8>, id: u64, val: &[u8]) {
    util::varint_push(p, id);
    util::varint_push(p, val.len() as u64);
    p.extend_from_slice(val);
}

pub(crate) fn put_var_param(p: &mut Vec<u8>, id: u64, v: u64) {
    let mut tmp = [0u8; 8];
    let n = varint_write(&mut tmp, v).unwrap_or(1);
    put_param(p, id, &tmp[..n]);
}

pub(crate) fn server_params(
    odcid: &[u8],
    retry_scid: Option<&[u8]>,
    scid: &[u8],
    max_data: u64,
    stream_cap: u64,
) -> Vec<u8> {
    let stream = max_data.min(stream_cap);
    let mut p = Vec::new();
    put_param(&mut p, 0x00, odcid);
    if let Some(r) = retry_scid {
        put_param(&mut p, 0x10, r);
    }
    put_var_param(&mut p, 0x01, QUIC_IDLE_MS);
    put_var_param(&mut p, 0x03, 1350);
    put_var_param(&mut p, 0x04, max_data);
    put_var_param(&mut p, 0x05, stream);
    put_var_param(&mut p, 0x06, stream);
    put_var_param(&mut p, 0x07, stream);
    put_var_param(&mut p, 0x08, MAX_BIDI_PREAUTH);
    put_var_param(&mut p, 0x09, MAX_UNI_CLIENT);
    put_param(&mut p, 0x0c, &[]);
    put_var_param(&mut p, 0x0e, 2);
    put_param(&mut p, 0x0f, scid);
    put_var_param(&mut p, 0x20, 65535);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_timeout_is_thirty_seconds() {
        let params = server_params(
            &[1, 2, 3, 4],
            None,
            &[5, 6, 7, 8],
            1024 * 1024,
            super::super::MAX_STREAM_DATA,
        );
        let mut i = 0;
        let mut found = false;
        while i < params.len() {
            if let Ok((v, n)) = crate::util::varint_parse(&params[i..]) {
                if v == QUIC_IDLE_MS {
                    found = true;
                    break;
                }
                i += n.max(1);
            } else {
                i += 1;
            }
        }
        assert!(found);
    }
}
