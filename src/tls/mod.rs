//! TLS 1.3 server pieces shared by Reality, the fallback page, ACME
//! tls-alpn-01, and QUIC.
//!
//! One handshake engine, one record layer. QUIC reuses the handshake
//! messages and skips the record layer.

pub mod clienthello;
pub mod der;
pub mod handshake;
pub mod record;

pub use clienthello::ClientHello;
pub use handshake::{accept, verify_client_finished, ServerFlight, ServerIdentity};
pub use record::{seal_records, seal_records_padded, TlsRead, TlsWrite, FALLBACK_FLIGHT_TARGET};
