//! Congestion control.
//!
//! NewReno is the default: the window grows by one packet per ACK in slow
//! start and by one packet per RTT afterwards. When the client sends a
//! positive `Hysteria-CC-RX` rate, the sender switches to Brutal, a token
//! bucket at that many bytes per second with a 100 ms burst cap. Brutal
//! ignores loss for the rate, which is Hysteria's server behaviour.

use std::time::Instant;

pub(crate) struct Brutal {
    pub(crate) rate: f64,
    pub(crate) tokens: f64,
    pub(crate) last: Instant,
}

impl Brutal {
    pub(crate) fn new(rate: u64) -> Self {
        Brutal {
            rate: rate as f64,
            tokens: rate as f64 / 20.0,
            last: Instant::now(),
        }
    }

    pub(crate) fn allow(&mut self, now: Instant, nbytes: usize) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.rate / 10.0 + 1200.0);
        if self.tokens < nbytes as f64 {
            return false;
        }
        self.tokens -= nbytes as f64;
        true
    }
}

pub(crate) struct NewReno {
    pub(crate) cwnd: usize,
    pub(crate) ssthresh: usize,
}

impl NewReno {
    pub(crate) fn new() -> Self {
        NewReno {
            cwnd: 10 * 1200,
            ssthresh: usize::MAX,
        }
    }

    pub(crate) fn on_ack(&mut self, n: usize) {
        for _ in 0..n {
            if self.cwnd < self.ssthresh {
                self.cwnd += 1200;
            } else {
                self.cwnd += 1200 * 1200 / self.cwnd.max(1200);
            }
        }
    }

    pub(crate) fn allow(&self, in_flight: usize, nbytes: usize) -> bool {
        in_flight + nbytes <= self.cwnd
    }
}
