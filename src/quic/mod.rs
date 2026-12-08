//! QUIC server subset: Initial, Handshake, 1-RTT, ACK, loss recovery,
//! flow control, 3x anti-amplification, and datagrams.
//!
//! 0-RTT and connection migration are disabled. Congestion is NewReno unless
//! the Hysteria2 layer installs a Brutal rate. Client unidirectional streams
//! are limited to the three HTTP/3 requires (control, QPACK encoder, QPACK
//! decoder). `max_idle_timeout` is 30 seconds.

use tokio::sync::mpsc;

mod cc;
mod conn;
mod crypto_keys;
mod endpoint;
mod frame;
mod packet;
mod recovery;

pub use endpoint::endpoint;

/// Parser entry used by the short fuzz runs. Errors are the expected result
/// for random bytes; a panic is not.
pub fn fuzz_frames(data: &[u8]) {
    let _ = frame::parse_frames(data);
}

pub const MAX_DATA: u64 = 1024 * 1024;
pub const MAX_STREAM_DATA: u64 = 256 * 1024;
pub const MAX_BIDI: u64 = 64;
pub const MAX_UNI_CLIENT: u64 = 3;

#[derive(Clone, Debug)]
pub struct CertSnap {
    pub key_pkcs8: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct BytesIn {
    pub data: Vec<u8>,
    pub fin: bool,
}

pub struct StreamOut {
    pub id: u64,
    pub recv: mpsc::Receiver<BytesIn>,
}

pub enum Ingress {
    Bidi(StreamOut),
    Uni(StreamOut),
    Datagram(Vec<u8>),
}

pub enum Egress {
    Stream {
        id: u64,
        data: Vec<u8>,
        fin: bool,
    },
    Datagram(Vec<u8>),
    /// Switch the sender to Brutal at `bytes_per_sec`. Zero keeps NewReno.
    Rate(u64),
    Close,
}

pub struct QuicSession {
    pub ingress: mpsc::Receiver<Ingress>,
    pub egress: mpsc::Sender<Egress>,
}
