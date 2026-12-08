//! Deadlines used across the server.
//!
//! Tokio's hashed timer wheel is the single timer facility. A connection is
//! capped at 128 VLESS + 32 Hysteria2 sessions, plus at most 32 handshakes in
//! flight, so the wheel holds a few hundred deadlines. That is the same
//! structure a hand-rolled wheel would implement, without a second clock.

use std::time::Duration;

/// QUIC `max_idle_timeout`. Hysteria's default is 30 s and the client
/// sends keepalives. This is not the 300 s tunnel idle timeout.
pub const QUIC_IDLE: Duration = Duration::from_secs(30);
pub const QUIC_IDLE_MS: u64 = 30_000;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const REASSEMBLY_TTL: Duration = Duration::from_millis(500);
pub const ACME_CHECK: Duration = Duration::from_secs(6 * 60 * 60);
pub const REPLAY_TTL_SECS: u64 = 120;

/// Backoff after a failed ACME order: 1h, 2h, 4h, 8h, then 12h repeating.
/// True when the wall clock is before this binary was compiled. Reality's
/// ±60 s check and ACME both fail closed on a clock that far off.
pub fn clock_looks_wrong(now: u64) -> bool {
    let built = option_env!("NEXUS_BUILD_UNIX").unwrap_or("0");
    let built = built.parse::<u64>().unwrap_or(0);
    now < built
}

pub fn acme_backoff(failures: u32) -> Duration {
    let hours = match failures {
        0 | 1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        _ => 12,
    };
    Duration::from_secs(hours * 60 * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_sequence() {
        assert_eq!(acme_backoff(1).as_secs(), 3600);
        assert_eq!(acme_backoff(2).as_secs(), 7200);
        assert_eq!(acme_backoff(3).as_secs(), 14400);
        assert_eq!(acme_backoff(4).as_secs(), 28800);
        assert_eq!(acme_backoff(5).as_secs(), 43200);
        assert_eq!(acme_backoff(9).as_secs(), 43200);
    }

    #[test]
    fn clock_before_the_build_is_wrong() {
        assert!(clock_looks_wrong(0));
        assert!(!clock_looks_wrong(u64::MAX));
    }
}
