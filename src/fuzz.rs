//! One entry point for every parser. Random input must return an error or a
//! value, never panic. The unit test and `fuzz/fuzz_targets` both call
//! [`exercise`].

use std::time::Instant;

use crate::tls::clienthello::ClientHello;
use crate::vision::Unpad;

fn cap(data: &[u8]) -> &[u8] {
    if data.len() > 4096 {
        &data[..4096]
    } else {
        data
    }
}

pub fn client_hello(data: &[u8]) {
    let _ = ClientHello::parse(cap(data));
}

pub fn quic_packet(data: &[u8]) {
    crate::quic::fuzz_packet(cap(data));
}

pub fn h3_qpack(data: &[u8]) {
    let data = cap(data);
    let _ = crate::h3::parse_frame(data);
    let _ = crate::h3::parse_headers(data);
    let _ = crate::hpack::decode_qpack(data);
}

pub fn hpack(data: &[u8]) {
    let data = cap(data);
    let _ = crate::hpack::decode_hpack(data);
    let _ = crate::hpack::huffman_decode(data);
}

pub fn hy2(data: &[u8]) {
    let data = cap(data);
    let _ = crate::hy2::parse_tcp_request(data);
    if let Ok(msg) = crate::hy2::parse_udp(data) {
        let _ = crate::hy2::Reassembly::new().push(msg, Instant::now());
    }
}

pub fn vless(data: &[u8]) {
    let _ = crate::vless::parse(cap(data));
}

pub fn vision(data: &[u8]) {
    let mut unpad = Unpad::new([0u8; 16]);
    let _ = unpad.push(cap(data));
}

/// Feed `data` to each parser. The slice is capped so a length field cannot
/// ask the fuzzer to build a multi-megabyte object.
pub fn exercise(data: &[u8]) {
    let data = if data.len() > 4096 {
        &data[..4096]
    } else {
        data
    };
    let _ = crate::vless::parse(data);
    let _ = crate::hy2::parse_tcp_request(data);
    if let Ok(msg) = crate::hy2::parse_udp(data) {
        let _ = crate::hy2::Reassembly::new().push(msg, Instant::now());
    }
    let _ = crate::h3::parse_frame(data);
    let _ = crate::h3::parse_headers(data);
    let _ = crate::hpack::decode_hpack(data);
    let _ = crate::hpack::decode_qpack(data);
    let _ = crate::hpack::huffman_decode(data);
    let _ = crate::dns::parse_response(data, 1, 1);
    let _ = crate::config::Config::decode(data);
    let _ = ClientHello::parse(data);
    let _ = crate::util::varint_parse(data);
    let _ = crate::util::hex_decode(&String::from_utf8_lossy(data));
    let _ = crate::util::b64_decode(&String::from_utf8_lossy(data));
    let _ = crate::quic::fuzz_frames(data);
    let mut unpad = Unpad::new([0u8; 16]);
    let _ = unpad.push(data);
    if data.len() >= 32 {
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&data[..32]);
        if let Ok(keys) = crate::crypto::TrafficKeys::from_secret(secret, false) {
            let mut buf = data.to_vec();
            let _ = crate::tls::record::open_record(&keys, 0, &mut buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_random_runs_do_not_panic() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..200 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (state as usize) % 300;
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = state as u8;
            }
            exercise(&buf);
        }
        exercise(&[]);
        exercise(&[0xff; 64]);
    }
}
