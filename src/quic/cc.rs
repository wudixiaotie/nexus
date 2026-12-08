//! Brutal congestion control.
//!
//! The default sender is BBR (`super::bbr`). When the client sends a
//! positive `Hysteria-CC-RX` rate the sender switches to Brutal, a token
//! bucket at that many bytes per second. Brutal ignores loss, which is
//! Hysteria's behaviour for a declared rate.

use std::time::{Duration, Instant};

pub(crate) const MSS: usize = 1200;

/// In-flight cap for a Brutal sender. Hysteria refuses an ack-rate sample
/// below 0.8 and waits for several samples; we do not estimate ack rate at
/// all. The cap is `rate × RTT`, and a missing or zero RTT stays at 64 packets
/// rather than collapsing to an empty window.
pub(crate) fn brutal_window(rate: f64, rtt: Duration, sampled: bool) -> usize {
    if !sampled || rtt.is_zero() || rate <= 0.0 {
        return 64 * MSS;
    }
    let bdp = (rate * rtt.as_secs_f64() * 2.0) as usize;
    bdp.clamp(64 * MSS, 2 * 1024 * 1024)
}

pub(crate) struct Brutal {
    pub(crate) rate: f64,
    pub(crate) tokens: f64,
    pub(crate) last: Instant,
}

impl Brutal {
    pub(crate) fn new(rate: u64) -> Self {
        Brutal {
            rate: rate as f64,
            // At least one packet, so a zero rate still has a first burst.
            tokens: (rate as f64 / 20.0).max(MSS as f64),
            last: Instant::now(),
        }
    }

    pub(crate) fn allow(&mut self, now: Instant, nbytes: usize) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        // A zero declared rate must not freeze the bucket. Two packets per
        // second is the same floor as the congestion window.
        let rate = self.rate.max((2 * MSS) as f64);
        self.tokens = (self.tokens + dt * rate).min(rate / 10.0 + 1200.0);
        if self.tokens < nbytes as f64 {
            return false;
        }
        self.tokens -= nbytes as f64;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_does_not_divide_by_a_zero_rtt_or_a_zero_rate() {
        assert_eq!(brutal_window(0.0, Duration::ZERO, false), 64 * MSS);
        assert_eq!(brutal_window(1_000_000.0, Duration::ZERO, true), 64 * MSS);
        assert!(brutal_window(1_000_000.0, Duration::from_millis(1), true) >= 64 * MSS);
        let mut b = Brutal::new(0);
        assert!(b.allow(Instant::now(), MSS));
    }

    #[test]
    fn brutal_paces_at_the_declared_rate() {
        let mut b = Brutal::new(10_000);
        let t = Instant::now();
        assert!(b.allow(t, 100));
        assert!(!b.allow(t, 100_000));
    }
}
