//! Nexus: one static binary that serves VLESS + XTLS-Vision + Reality on TCP
//! 443, Hysteria2 on UDP 443, and an ACME tls-alpn-01 fallback page.
//!
//! Hot-path buffers come from [`pool`]. Parsers are pure and live next to the
//! state machines that consume them.

#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: heapcount::CountingMiMalloc = heapcount::CountingMiMalloc;

#[macro_use]
pub mod error;
pub mod acme;
pub mod bw;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod devices;
pub mod dial;
pub mod dns;
pub mod fuzz;
pub mod guard;
pub mod h3;
pub mod hpack;
pub mod http;
pub mod hy2;
pub mod limit;
pub mod log;
pub mod obfs;
pub mod pool;
pub mod quic;
pub mod reality;
pub mod server;
pub mod service;
pub mod stats;
pub mod timer;
pub mod tls;
pub mod upgrade;
pub mod util;
pub mod vision;
pub mod vless;

pub use error::{Error, Result};
