//! QUIC server subset: Initial, Handshake, 1-RTT, ACK, loss recovery,
//! flow control, 3x anti-amplification, and datagrams.
//!
//! 0-RTT and connection migration are disabled. Congestion is BBR unless
//! the Hysteria2 layer installs a Brutal rate. Client unidirectional streams
//! are limited to the three HTTP/3 requires (control, QPACK encoder, QPACK
//! decoder). `max_idle_timeout` is 30 seconds.

use tokio::sync::mpsc;

mod bbr;
mod cc;
mod conn;
mod crypto_keys;
mod endpoint;
mod frame;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
mod packet;
mod recovery;
mod retry;

pub use endpoint::endpoint;

/// Parser entry used by the short fuzz runs. Errors are the expected result
/// for random bytes; a panic is not.
pub fn fuzz_frames(data: &[u8]) {
    let _ = frame::parse_frames(data);
}

pub const MAX_DATA: u64 = 1024 * 1024;
pub const MAX_STREAM_DATA: u64 = 256 * 1024;
/// Concurrent client-initiated bidi streams (= Hy2 TCP/UDP requests) per
/// connection. Hysteria's server default is 1024; a browser behind sing-box
/// opens a stream per request and 64 ran out within seconds. Per-stream
/// state is a few KiB (two tasks, one StreamState); buffered data is bounded
/// by MAX_DATA per connection and charged to the global pool.
pub const MAX_BIDI: u64 = 1024;
pub const MAX_UNI_CLIENT: u64 = 3;

#[derive(Clone, Debug)]
pub struct CertSnap {
    pub key_pkcs8: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    /// Parsed once on first use; every handshake used to re-parse PKCS#8.
    key: std::sync::OnceLock<p384::ecdsa::SigningKey>,
}

impl CertSnap {
    pub fn new(key_pkcs8: Vec<u8>, chain: Vec<Vec<u8>>) -> Self {
        CertSnap {
            key_pkcs8,
            chain,
            key: std::sync::OnceLock::new(),
        }
    }

    pub fn signing_key(&self) -> crate::Result<p384::ecdsa::SigningKey> {
        if let Some(k) = self.key.get() {
            return Ok(k.clone());
        }
        let k = crate::tls::handshake::p384_from_pkcs8(&self.key_pkcs8)?;
        Ok(self.key.get_or_init(|| k).clone())
    }
}

#[derive(Debug)]
pub struct BytesIn {
    pub data: Vec<u8>,
    pub fin: bool,
}

pub struct StreamOut {
    pub id: u64,
    pub recv: mpsc::Receiver<BytesIn>,
    /// Bytes the application handed to this stream that are not packetized
    /// yet. The relay waits on it so a fast origin cannot grow the send
    /// queue without bound (quic-go's Stream.Write blocks the same way).
    pub backlog: std::sync::Arc<Backlog>,
}

/// Per-stream send backlog shared by the connection task and the relay.
#[derive(Default)]
pub struct Backlog {
    unsent: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
    stopped: std::sync::atomic::AtomicBool,
}

impl Backlog {
    pub fn unsent(&self) -> usize {
        self.unsent.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn add(&self, n: usize) {
        self.unsent
            .fetch_add(n, std::sync::atomic::Ordering::AcqRel);
    }

    pub(crate) fn sent(&self, n: usize) {
        let _ = self.unsent.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |v| Some(v.saturating_sub(n)),
        );
        self.notify.notify_one();
    }

    /// The peer sent STOP_SENDING or the stream was closed: stop producing.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }

    /// Resolve once the stream is stopped (STOP_SENDING, reset, or the
    /// connection closing). Shares the wakeup with [`Backlog::wait_below`]:
    /// a spurious wake only costs one more check.
    pub async fn stopped(&self) {
        while !self.is_stopped() {
            self.notify.notified().await;
        }
    }

    /// Wait until the backlog is below `limit` or the stream is stopped.
    /// `notify_one` stores a permit, so a wakeup between the check and the
    /// await is not lost.
    pub async fn wait_below(&self, limit: usize) {
        while self.unsent() >= limit && !self.is_stopped() {
            self.notify.notified().await;
        }
    }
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
    /// Switch the sender to Brutal at `bytes_per_sec`. Zero keeps BBR.
    Rate(u64),
    /// Abandon a stream both ways: RESET_STREAM plus STOP_SENDING, so it is
    /// reaped even if the client never sends its FIN.
    Abort {
        id: u64,
    },
    Close,
    /// Close with an application error code (CONNECTION_CLOSE type 0x1d).
    CloseApp(u64),
}

pub struct QuicSession {
    pub ingress: mpsc::Receiver<Ingress>,
    pub egress: mpsc::Sender<Egress>,
    /// Client address at connection start (for per-IP auth backoff).
    pub peer: std::net::SocketAddr,
    /// [`crate::util::mono_ms`] of the last authenticated packet from the
    /// client, kept current by the connection task. The device limit reads it
    /// to tell a live client from one that went silent.
    pub last_rx: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
