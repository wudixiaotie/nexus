//! Fuzz harnesses that need the private QUIC types. Built only for tests
//! and `cargo fuzz` (`--cfg fuzzing`); the server binary never links them.
//!
//! [`packet`] checks header parsing, header protection and decryption both
//! on raw bytes and as a seal-then-open round trip. [`frames`] checks the
//! frame codec round trip. [`conn`] drives one server connection with a
//! sequence of operations (raw datagrams, sealed Initial / Handshake /
//! 1-RTT packets, a real ClientHello, the client Finished, timers, app
//! writes, key updates, migration) and checks the invariants that must hold
//! whatever the peer sends.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};

use super::conn::{Conn, Hs};
use super::crypto_keys::initial_keys;
use super::frame::{encode_frames, parse_frames, Frame};
use super::packet::{
    long_len, open_datagram, peek_dcid, protect_long, protect_short, short_key_phase, Cid,
};
use super::{CertSnap, Ingress, StreamOut};
use crate::bw::Bandwidth;
use crate::crypto::{self, TrafficKeys};
use crate::pool::Pool;

fn fixed_keys(b: u8) -> TrafficKeys {
    TrafficKeys::from_secret([b; 32], true).expect("keys")
}

/// Raw datagram parsing plus a seal/open round trip.
pub fn packet(data: &[u8]) {
    let data = &data[..data.len().min(2048)];
    let _ = peek_dcid(data);
    let _ = super::retry::parse_initial(data);
    let _ = long_len(data);
    let app = fixed_keys(2);
    let _ = short_key_phase(data, &app.hp, 8);
    let mut keys = [None, Some(fixed_keys(1)), Some(app.clone())];
    if let Some(d) = peek_dcid(data) {
        keys[0] = initial_keys(d.as_slice(), true).ok();
    }
    let expect = if data.len() >= 8 {
        u64::from_le_bytes(data[..8].try_into().unwrap()) >> 2
    } else {
        0
    };
    let _ = open_datagram(data, &keys, &[expect; 3], 8);

    // Round trip: whatever we seal must open to the same packet number and
    // payload, for each packet type and packet-number length.
    if data.len() < 6 {
        return;
    }
    let sel = data[0];
    let pn_len = 1 + (sel & 3) as usize;
    let ty = (sel >> 2) % 3;
    let pn = (u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as u64) >> 2;
    let dcid_len = 8;
    let dcid = &[0x5au8; 20][..dcid_len];
    let mut payload = data[5..].to_vec();
    while payload.len() < 4 {
        payload.push(0);
    }
    let ikeys = initial_keys(dcid, true).expect("initial keys");
    let sealed = match ty {
        0 => protect_long(&ikeys, 0, dcid, &[1, 2, 3], &[], pn, pn_len, &payload),
        1 => protect_long(
            &keys[1].clone().unwrap(),
            2,
            dcid,
            &[1, 2, 3],
            &[],
            pn,
            pn_len,
            &payload,
        ),
        _ => protect_short(&app, dcid, pn, pn_len, &payload, sel & 0x80 != 0),
    }
    .expect("seal");
    let open_keys = [Some(ikeys), keys[1].clone(), Some(app)];
    let opened = open_datagram(&sealed, &open_keys, &[pn; 3], dcid_len).expect("open own packet");
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].pn, pn);
    assert_eq!(opened[0].payload, payload);
    let _ = parse_frames(&opened[0].payload);
}

/// Frame codec: parse, and every frame we can parse re-encodes to bytes
/// that parse to the same frames.
pub fn frames(data: &[u8]) {
    let data = &data[..data.len().min(4096)];
    let _ = super::frame::parse_ack(data);
    let _ = super::frame::skip_varints(data, 3);
    let Ok(frames) = parse_frames(data) else {
        return;
    };
    if frames.iter().any(|f| matches!(f, Frame::Other(_))) {
        return;
    }
    let again = parse_frames(&encode_frames(&frames)).expect("re-encoded frames parse");
    assert_eq!(format!("{frames:?}"), format!("{again:?}"));
    for f in &frames {
        let _ = f.allowed_in_long();
    }
}

thread_local! {
    static RT: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
}

fn certs() -> &'static RwLock<Option<CertSnap>> {
    static C: OnceLock<RwLock<Option<CertSnap>>> = OnceLock::new();
    C.get_or_init(|| {
        use p384::pkcs8::EncodePrivateKey;
        let (key, cert, _, _) =
            crate::tls::handshake::self_signed_p384("fuzz.example", None, 3600).expect("cert");
        let der = key.to_pkcs8_der().expect("pkcs8").as_bytes().to_vec();
        RwLock::new(Some(CertSnap::new(der, vec![cert])))
    })
}

const ODCID: [u8; 8] = [0x11; 8];
const SCID: [u8; 8] = [9; 8];
const CLIENT_CID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const MAX_OPS: usize = 96;

struct Client {
    pn: [u64; 3],
    clock: Instant,
    streams: Vec<StreamOut>,
    rx: mpsc::Receiver<Ingress>,
    max_out: usize,
}

/// Stateful connection target. `data` is a sequence of operations:
/// `op, len_hi, len_lo, body[len]`.
pub fn conn(data: &[u8]) {
    RT.with(|rt| rt.block_on(conn_session(data)));
}

/// Whether the session ended with the handshake complete and the
/// connection open (for the harness's own test).
fn conn_done(data: &[u8]) -> bool {
    RT.with(|rt| rt.block_on(conn_session(data)))
}

fn new_conn(established: bool) -> (Conn, mpsc::Receiver<Ingress>) {
    let (tx, rx) = mpsc::channel(4096);
    let pool = Pool::new(8 * 1024 * 1024);
    let bw = Bandwidth::new(10_000_000, 10_000_000);
    let peer: SocketAddr = "192.0.2.1:4433".parse().unwrap();
    let mut c = Conn::new(peer, Cid::new(&SCID).unwrap(), ODCID.to_vec(), tx, pool, bw);
    if established {
        c.hs = Hs::Done;
        c.validated = true;
        c.peer_cid = CLIENT_CID.to_vec();
        c.peer_max_data = 1 << 20;
        c.peer_bidi_remote = 1 << 18;
        c.peer_bidi_local = 1 << 18;
        c.peer_uni = 1 << 18;
        c.server_ap_keys = Some(fixed_keys(3));
        c.spaces[2].keys = Some(fixed_keys(2));
        c.on_established();
    }
    (c, rx)
}

fn take(data: &mut &[u8]) -> Option<(u8, Vec<u8>)> {
    if data.len() < 3 {
        return None;
    }
    let op = data[0];
    let len = (((data[1] as usize) << 8) | data[2] as usize) % 1500;
    let len = len.min(data.len() - 3);
    let body = data[3..3 + len].to_vec();
    *data = &data[3 + len..];
    Some((op, body))
}

fn pad(mut v: Vec<u8>, n: usize) -> Vec<u8> {
    while v.len() < n {
        v.push(0);
    }
    v
}

fn crypto_frame(offset: u64, data: Vec<u8>) -> Vec<u8> {
    encode_frames(&[Frame::Crypto { offset, data }])
}

fn client_hello(params_tail: &[u8], with_isrc: bool) -> Vec<u8> {
    let mut params = Vec::new();
    if with_isrc {
        params.extend_from_slice(&[0x0f, CLIENT_CID.len() as u8]);
        params.extend_from_slice(&CLIENT_CID);
    }
    params.extend_from_slice(params_tail);
    let (_sk, pk) = crypto::x25519_generate();
    crate::tls::clienthello::build_client_hello(
        &[7u8; 32],
        &[],
        &pk,
        "fuzz.example",
        &[b"h3"],
        Some(&params),
    )
}

async fn conn_session(mut data: &[u8]) -> bool {
    let established = data.first().is_some_and(|b| b & 1 == 1);
    if !data.is_empty() {
        data = &data[1..];
    }
    let (mut c, rx) = new_conn(established);
    let mut cl = Client {
        pn: [0; 3],
        clock: Instant::now(),
        streams: Vec::new(),
        rx,
        max_out: 0,
    };
    let certs = certs();
    let mut ops = 0;
    while let Some((op, body)) = take(&mut data) {
        ops += 1;
        if ops > MAX_OPS {
            break;
        }
        let from: SocketAddr = if op & 0x80 != 0 {
            "198.51.100.7:5555".parse().unwrap()
        } else {
            c.peer
        };
        let gap = body.first().copied().unwrap_or(0) as u64 % 8;
        let dgram: Option<Vec<u8>> = match op & 0x0f {
            0 => Some(body),
            1 => {
                // Initial with fuzzed frames.
                cl.pn[0] += 1 + gap;
                let k = initial_keys(&ODCID, true).unwrap();
                protect_long(&k, 0, &ODCID, &CLIENT_CID, &[], cl.pn[0], 4, &pad(body, 4))
                    .ok()
                    .map(|p| pad(p, 1200))
            }
            2 => {
                // Initial carrying a real ClientHello, split at a fuzzed
                // point, with fuzzed extra transport parameters.
                let tail = body.get(1..).unwrap_or(&[]);
                let hello = client_hello(tail, gap != 7);
                let cut = (body.first().copied().unwrap_or(255) as usize * 4).min(hello.len());
                let mut payload = crypto_frame(0, hello[..cut].to_vec());
                if cut < hello.len() {
                    payload.extend(crypto_frame(cut as u64, hello[cut..].to_vec()));
                }
                cl.pn[0] += 1;
                let k = initial_keys(&ODCID, true).unwrap();
                protect_long(&k, 0, &ODCID, &CLIENT_CID, &[], cl.pn[0], 4, &payload)
                    .ok()
                    .map(|p| pad(p, 1200))
            }
            3 | 4 => {
                // Handshake packet: fuzzed frames, or the real Finished.
                let payload = if op & 0x0f == 4 {
                    match c.hs {
                        Hs::WaitFin {
                            hash,
                            client_secret,
                            ..
                        } => {
                            let v = crate::tls::handshake::finished_verify(&client_secret, &hash)
                                .unwrap();
                            let mut m = vec![20, 0, 0, 32];
                            m.extend_from_slice(&v);
                            crypto_frame(0, m)
                        }
                        _ => body,
                    }
                } else {
                    body
                };
                match c.spaces[1].keys.clone() {
                    Some(k) => {
                        cl.pn[1] += 1 + gap;
                        protect_long(
                            &k,
                            2,
                            &SCID,
                            &CLIENT_CID,
                            &[],
                            cl.pn[1],
                            4,
                            &pad(payload, 4),
                        )
                        .ok()
                    }
                    None => None,
                }
            }
            5 | 6 => {
                // 1-RTT with fuzzed frames; 6 flips the key phase with the
                // next generation of keys (a key update).
                match c.spaces[2].keys.clone() {
                    Some(k) => {
                        let (k, phase) = if op & 0x0f == 6 {
                            (crypto::quic_key_update(&k).unwrap(), !c.key_phase)
                        } else {
                            (k, c.key_phase)
                        };
                        cl.pn[2] += 1 + gap;
                        protect_short(&k, &SCID, cl.pn[2], 4, &pad(body, 4), phase).ok()
                    }
                    None => None,
                }
            }
            7 => {
                // Let time pass: run the timers at a later instant.
                let ms = u16::from_be_bytes([
                    body.first().copied().unwrap_or(0),
                    body.get(1).copied().unwrap_or(0),
                ]) as u64;
                cl.clock = cl.clock.max(Instant::now()) + Duration::from_millis(ms);
                c.on_timers(cl.clock);
                None
            }
            8 => {
                // Application writes, as the Hy2 relay would.
                let id = (body.first().copied().unwrap_or(0) as u64) & !1 & 0x3f;
                match body.get(1).copied().unwrap_or(0) % 5 {
                    0 => c.enqueue_stream(id, body.clone(), false),
                    1 => c.enqueue_stream(id, body.clone(), true),
                    2 => c.abort_stream(id),
                    3 => c.set_rate(u32::from_le_bytes(
                        pad(body.clone(), 4)[..4].try_into().unwrap(),
                    ) as u64),
                    _ => c.sendq.push_back(Frame::Datagram(body.clone())),
                }
                None
            }
            9 => {
                // Take what the application was handed.
                while let Ok(i) = cl.rx.try_recv() {
                    if let Ingress::Bidi(s) | Ingress::Uni(s) = i {
                        cl.streams.push(s);
                    }
                }
                for s in &mut cl.streams {
                    while s.recv.try_recv().is_ok() {}
                }
                None
            }
            _ => None,
        };
        if let Some(d) = dgram {
            let _ = c.input_from(&d, from, certs).await;
            let _ = c.maybe_start_hs(certs).await;
            let _ = c.maybe_finish_hs();
        }
        c.flush_inbound();
        for p in c.drain_output() {
            cl.max_out = cl.max_out.max(p.len());
        }
        check(&c, &cl);
    }
    matches!(c.hs, Hs::Done) && c.close_code.is_none()
}

/// Invariants that hold whatever the peer sent.
fn check(c: &Conn, cl: &Client) {
    // Datagrams fit a 1500-byte path (RFC 9000 14).
    assert!(cl.max_out <= 1452 + 48, "datagram of {} bytes", cl.max_out);
    // 3x anti-amplification before the address is validated (RFC 9000 8.1).
    if !c.validated {
        assert!(
            c.bytes_tx <= 3 * c.bytes_rx + 1500,
            "amplification: sent {} for {} received",
            c.bytes_tx,
            c.bytes_rx
        );
    }
    // Bounded state.
    assert!(c.streams.len() <= 4096, "{} streams", c.streams.len());
    for s in &c.spaces {
        assert!(s.recvd.len() <= 1024, "{} ack ranges", s.recvd.len());
        assert!(
            s.crypto_buf.len() <= 64 * 1024,
            "crypto buffer {}",
            s.crypto_buf.len()
        );
    }
}

/// Seeds for the QUIC targets (called from the corpus writer test).
#[cfg(test)]
pub(crate) fn write_seeds(put: &dyn Fn(&str, &str, &[u8]), hello: &[u8]) {
    let frames = vec![
        Frame::Ping,
        Frame::Ack {
            ranges: vec![(10, 12), (3, 5), (0, 1)],
            delay: 7,
        },
        Frame::Crypto {
            offset: 5,
            data: b"crypto".to_vec(),
        },
        Frame::Stream {
            id: 4,
            offset: 1000,
            data: b"stream".to_vec(),
            fin: true,
        },
        Frame::MaxData(1 << 20),
        Frame::MaxStreamData { id: 0, max: 4096 },
        Frame::Datagram(b"dgram".to_vec()),
        Frame::ResetStream {
            id: 8,
            final_size: 3,
        },
        Frame::StopSending { id: 0 },
        Frame::MaxStreamsBidi(100),
        Frame::PathChallenge([1; 8]),
        Frame::Close {
            code: 0x0a,
            app: false,
        },
    ];
    for (i, f) in frames.iter().enumerate() {
        put(
            "quic_frames",
            &format!("f{i}"),
            &encode_frames(std::slice::from_ref(f)),
        );
    }
    put("quic_frames", "all", &encode_frames(&frames));
    let k = initial_keys(&ODCID, true).unwrap();
    let mut init = crypto_frame(0, hello.to_vec());
    init.extend(encode_frames(&[Frame::Ping]));
    let pkt = pad(
        protect_long(&k, 0, &ODCID, &CLIENT_CID, &[], 0, 4, &init).unwrap(),
        1200,
    );
    put("quic_packet", "client_initial", &pkt);
    put(
        "quic_packet",
        "sealed_short",
        &[0x0b, 0, 0, 1, 0, 1, 0, 0, 0],
    );
    put(
        "quic_packet",
        "sealed_long",
        &[0x04, 0, 0, 0, 4, 6, 0, 1, 2],
    );
    // Conn: handshake, Finished, then streams, acks, timers, app writes.
    let op = |v: &mut Vec<u8>, op: u8, body: &[u8]| {
        v.push(op);
        v.push((body.len() >> 8) as u8);
        v.push(body.len() as u8);
        v.extend_from_slice(body);
    };
    let mut hs = vec![0u8];
    op(&mut hs, 2, &[254]);
    op(&mut hs, 4, &[]);
    let mut app = hs.clone();
    op(
        &mut app,
        5,
        &encode_frames(&[Frame::Stream {
            id: 0,
            offset: 0,
            data: vec![0x44, 0x01, 0x0b],
            fin: false,
        }]),
    );
    op(&mut app, 9, &[]);
    op(&mut app, 8, &[0, 0, b'x']);
    op(
        &mut app,
        5,
        &encode_frames(&[Frame::Ack {
            ranges: vec![(0, 3)],
            delay: 1,
        }]),
    );
    op(&mut app, 7, &[1, 0]);
    op(&mut app, 6, &encode_frames(&[Frame::Ping]));
    op(
        &mut app,
        0x85,
        &encode_frames(&[Frame::PathChallenge([2; 8])]),
    );
    put("quic_conn", "handshake", &hs);
    put("quic_conn", "app", &app);
    let mut est = vec![1u8];
    op(
        &mut est,
        5,
        &encode_frames(&[Frame::Stream {
            id: 0,
            offset: 0,
            data: b"hi".to_vec(),
            fin: true,
        }]),
    );
    op(&mut est, 8, &[0, 1, b'y']);
    op(&mut est, 7, &[0, 200]);
    op(
        &mut est,
        5,
        &encode_frames(&[Frame::Ack {
            ranges: vec![(5, 9), (0, 2)],
            delay: 3,
        }]),
    );
    put("quic_conn", "established", &est);
}

#[cfg(test)]
mod tests {
    #[test]
    fn harnesses_run_on_simple_inputs() {
        super::packet(&[0x05, 0, 0, 0, 9, 1, 2, 3, 4, 5]);
        super::frames(&[0x01, 0x02, 0x05, 0x00, 0x00, 0x00]);
        // A full handshake: ClientHello, then the Finished, then 1-RTT.
        let mut ops = vec![0u8];
        ops.extend_from_slice(&[2, 0, 1, 254]);
        ops.extend_from_slice(&[4, 0, 0]);
        ops.extend_from_slice(&[5, 0, 1, 1]);
        ops.extend_from_slice(&[7, 0, 2, 10, 0]);
        assert!(super::conn_done(&ops), "handshake completes");
    }
}
