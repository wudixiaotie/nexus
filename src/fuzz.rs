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

pub fn h3_qpack(data: &[u8]) {
    let data = cap(data);
    hy2_auth(data);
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
    // TCPRequest arrives in pieces: every prefix is "need more" or a
    // request that ends inside the prefix.
    for cut in [1, data.len() / 3, data.len() / 2, data.len()] {
        let part = &data[..cut.min(data.len())];
        if let Ok(Some(req)) = crate::hy2::parse_tcp_request(part) {
            assert!(req.consumed <= part.len());
            let _ = crate::hy2::split_host_port(&req.addr);
        }
    }
    // A run of UDP messages (each length-prefixed by one byte) through one
    // reassembler, a little later each time.
    let mut r = crate::hy2::Reassembly::new();
    let t0 = Instant::now();
    let mut rest = data;
    let mut i = 0u64;
    while rest.len() > 1 {
        let n = (rest[0] as usize).min(rest.len() - 1);
        if let Ok(msg) = crate::hy2::parse_udp(&rest[1..1 + n]) {
            let _ = crate::hy2::split_host_port(&msg.addr);
            let _ = r.push(msg, t0 + std::time::Duration::from_millis(i * 250));
        }
        assert!(r.buffered_bytes() <= 64 * 1024 * 1024);
        rest = &rest[1 + n..];
        i += 1;
    }
}

/// Hy2 auth: an HTTP/3 HEADERS frame (QPACK) to the auth fields.
pub fn hy2_auth(data: &[u8]) {
    let data = cap(data);
    if let Ok(Some(h)) = crate::h3::parse_headers(data) {
        assert!(h.consumed <= data.len());
        let a = crate::hy2::auth_request(&h.headers);
        let _ = (a.is_auth, a.name.len(), a.pass.len(), a.cc_rx);
    }
}

#[cfg(any(test, fuzzing))]
/// The TCP/443 path up to the VLESS request: ClientHello records read in
/// fuzzer-chosen chunk sizes, Reality authentication, the decoy TLS
/// handshake for clients that do not authenticate, then the bytes after
/// the hello as a VLESS header and Vision padding.
pub fn tcp_hello(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let chunk = 1 + data[0] as usize;
    let input = cap(&data[1..]);
    let pool = crate::pool::Pool::new(256 * 1024);
    let got = harness_rt().block_on(async {
        let mut r = Chunked {
            data: input,
            step: chunk,
        };
        crate::tls::clienthello::read_records(&mut r, &pool).await
    });
    let Ok((hello, prefix)) = got else { return };
    let _ =
        crate::reality::authenticate(&[7u8; 32], &[1, 2, 3, 4, 5, 6, 7, 8], &hello, 1_700_000_000);
    let _ = hello.offers_alpn(b"h2");
    if hello.x25519_share().is_some() {
        let id = decoy_identity();
        let _ = crate::tls::handshake::accept(&hello, id, Some(b"http/1.1"), None);
    }
    let _ = crate::vless::parse(&prefix);
    let mut unpad = Unpad::new([0u8; 16]);
    let _ = unpad.push(&prefix);
}

#[cfg(any(test, fuzzing))]
struct Chunked<'a> {
    data: &'a [u8],
    step: usize,
}

#[cfg(any(test, fuzzing))]
impl tokio::io::AsyncRead for Chunked<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let n = self.step.min(self.data.len()).min(buf.remaining());
        buf.put_slice(&self.data[..n]);
        self.data = &self.data[n..];
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(any(test, fuzzing))]
fn harness_rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    })
}

#[cfg(any(test, fuzzing))]
fn decoy_identity() -> &'static crate::tls::handshake::ServerIdentity {
    static ID: std::sync::OnceLock<crate::tls::handshake::ServerIdentity> =
        std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let (key, cert, _, _) =
            crate::tls::handshake::self_signed_p384("fuzz.example", None, 3600).expect("cert");
        crate::tls::handshake::ServerIdentity::P384 {
            key,
            chain: vec![cert],
        }
    })
}

#[cfg(any(test, fuzzing))]
/// QUIC: header parsing, header protection and decryption.
pub fn quic_packet_v2(data: &[u8]) {
    crate::quic::fuzzing::packet(data);
}

#[cfg(any(test, fuzzing))]
/// QUIC frame codec round trip.
pub fn quic_frames(data: &[u8]) {
    crate::quic::fuzzing::frames(data);
}

#[cfg(any(test, fuzzing))]
/// One server connection driven by a sequence of operations.
pub fn quic_conn(data: &[u8]) {
    crate::quic::fuzzing::conn(data);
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

    /// `fuzz/seeds/<target>.txt` and `fuzz/regressions/<target>.txt`
    /// hold one input per line: a name, a space, then the bytes in hex.
    fn read_hex_inputs(dir: &str) -> Vec<(String, String, Vec<u8>)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut out = Vec::new();
        for f in std::fs::read_dir(&root).unwrap() {
            let path = f.unwrap().path();
            let target = path.file_stem().unwrap().to_string_lossy().to_string();
            for line in std::fs::read_to_string(&path).unwrap().lines() {
                let (name, hex) = line.split_once(' ').unwrap_or((line, ""));
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                out.push((target.clone(), name.to_string(), bytes));
            }
        }
        out
    }

    /// Regenerate `fuzz/seeds/*.txt` and unpack them into
    /// `fuzz/corpus/<target>/`, where `cargo fuzz run` looks:
    /// `cargo test write_fuzz_seeds -- --ignored`.
    #[test]
    #[ignore]
    fn write_fuzz_seeds() {
        use crate::tls::clienthello::build_client_hello;
        let seeds = std::cell::RefCell::new(std::collections::BTreeMap::<String, String>::new());
        let put = |target: &str, name: &str, bytes: &[u8]| {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            seeds
                .borrow_mut()
                .entry(target.to_string())
                .or_default()
                .push_str(&format!("{name} {hex}\n"));
        };
        let hello = build_client_hello(
            &[1; 32],
            &[2; 32],
            &[3; 32],
            "fuzz.example",
            &[b"h2", b"http/1.1"],
            None,
        );
        let qhello = build_client_hello(
            &[1; 32],
            &[],
            &[3; 32],
            "fuzz.example",
            &[b"h3"],
            Some(&[0x0f, 2, 1, 2, 0x04, 2, 0x44, 0]),
        );
        put("clienthello", "tcp", &hello);
        put("clienthello", "quic", &qhello);
        // TCP: one record; two records; hello followed by a VLESS request.
        let rec = |b: &[u8]| {
            let mut r = vec![0x16, 3, 1, (b.len() >> 8) as u8, b.len() as u8];
            r.extend_from_slice(b);
            r
        };
        let mut vless = vec![0u8];
        vless.extend_from_slice(&[0x11; 16]);
        vless.push(0);
        vless.extend_from_slice(&[1, 0x01, 0xbb, 2, 11]);
        vless.extend_from_slice(b"example.com");
        let mut one = vec![255];
        one.extend(rec(&hello));
        put("tcp_hello", "one_record", &one);
        let mut two = vec![7];
        two.extend(rec(&hello[..40]));
        two.extend(rec(&hello[40..]));
        put("tcp_hello", "two_records", &two);
        let mut tail = one.clone();
        tail.extend_from_slice(&vless);
        put("tcp_hello", "with_vless", &tail);
        put("vless", "request", &vless);
        let mut pad = crate::vision::Pad::new([0x11; 16]);
        put("vision", "padded", &pad.wrap(b"hello", false).unwrap());
        // Hy2.
        let mut tcp = Vec::new();
        crate::util::varint_push(&mut tcp, crate::hy2::TCP_REQUEST);
        crate::util::varint_push(&mut tcp, 16);
        tcp.extend_from_slice(b"example.com:443\0"[..16].as_ref());
        crate::util::varint_push(&mut tcp, 3);
        tcp.extend_from_slice(b"pad");
        put("hy2", "tcp_request", &tcp);
        let mut udp = Vec::new();
        for m in crate::hy2::fragment_udp(1, 2, "1.2.3.4:53", &[9u8; 3000]) {
            udp.push(m.len().min(255) as u8);
            udp.extend_from_slice(&m[..m.len().min(255)]);
        }
        put("hy2", "udp_fragments", &udp);
        let auth = crate::h3::headers_frame(&[
            (b":method", b"POST"),
            (b":path", b"/auth"),
            (b":authority", b"hysteria"),
            (b"hysteria-auth", b"user:pass"),
            (b"hysteria-cc-rx", b"12500000"),
        ]);
        put("h3_qpack", "auth", &auth);
        put("h3_qpack", "settings", &crate::h3::settings_frame());
        put(
            "hpack",
            "rfc7541_c4_1",
            &[
                0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
                0x90, 0xf4, 0xff,
            ],
        );
        crate::quic::fuzzing::write_seeds(&put, &qhello);
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
        std::fs::create_dir_all(base.join("seeds")).unwrap();
        for (target, text) in seeds.borrow().iter() {
            std::fs::write(base.join("seeds").join(format!("{target}.txt")), text).unwrap();
        }
        for (target, name, bytes) in read_hex_inputs("fuzz/seeds") {
            let d = base.join("corpus").join(&target);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(name), bytes).unwrap();
        }
    }

    /// Every input a fuzzer once crashed on, kept in
    /// `fuzz/regressions/<target>.txt`, must now run cleanly.
    #[test]
    fn fuzz_regressions() {
        let mut n = 0;
        for (target, _, data) in read_hex_inputs("fuzz/regressions") {
            match target.as_str() {
                "quic_frames" => quic_frames(&data),
                "quic_packet" => quic_packet_v2(&data),
                "quic_conn" => quic_conn(&data),
                "tcp_hello" => tcp_hello(&data),
                "clienthello" => client_hello(&data),
                "h3_qpack" => h3_qpack(&data),
                "hpack" => hpack(&data),
                "hy2" => hy2(&data),
                "vless" => vless(&data),
                "vision" => vision(&data),
                t => panic!("unknown fuzz target {t}"),
            }
            n += 1;
        }
        assert!(n > 0);
    }
}
