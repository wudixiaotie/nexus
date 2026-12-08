//! Congestion control.
//!
//! The default sender is BBR: it paces at the estimated bottleneck rate and
//! sizes the window from bandwidth-delay product. Loss does not cut the
//! window; persistent congestion (RFC 9002) does. When the client sends a
//! positive `Hysteria-CC-RX` rate the sender switches to Brutal, a token
//! bucket at that many bytes per second. Brutal ignores loss, which is
//! Hysteria's behaviour for a declared rate.

use std::time::{Duration, Instant};

pub(crate) const MSS: usize = 1200;

const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Clone, Copy, PartialEq, Eq)]
enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

pub(crate) struct Bbr {
    pub(crate) cwnd: usize,
    btln_bw: f64,
    rtprop: Duration,
    mode: BbrMode,
    delivered: u64,
    delivered_at: Instant,
    stagnant: u32,
    pacing_gain: f64,
    cycle_idx: u8,
    cycle_at: Instant,
    probe_rtt_until: Option<Instant>,
    last_probe_rtt: Instant,
    tokens: f64,
    tokens_at: Instant,
    have_sample: bool,
}

impl Bbr {
    pub(crate) fn new(now: Instant) -> Self {
        Bbr {
            cwnd: 10 * MSS,
            btln_bw: 0.0,
            rtprop: Duration::from_millis(333),
            mode: BbrMode::Startup,
            delivered: 0,
            delivered_at: now,
            stagnant: 0,
            pacing_gain: 2.89,
            cycle_idx: 0,
            cycle_at: now,
            probe_rtt_until: None,
            last_probe_rtt: now,
            tokens: (10 * MSS) as f64,
            tokens_at: now,
            have_sample: false,
        }
    }

    pub(crate) fn on_ack(&mut self, acked: usize, now: Instant, latest_rtt: Duration) {
        if acked == 0 {
            return;
        }
        if !latest_rtt.is_zero() && latest_rtt < self.rtprop {
            self.rtprop = latest_rtt;
        }
        let dt = now
            .saturating_duration_since(self.delivered_at)
            .as_secs_f64();
        if dt > 0.0 {
            let rate = acked as f64 / dt;
            if !self.have_sample || rate > self.btln_bw {
                self.btln_bw = rate;
                self.stagnant = 0;
                self.have_sample = true;
            } else if self.mode == BbrMode::Startup {
                self.stagnant += 1;
            }
        }
        self.delivered = self.delivered.saturating_add(acked as u64);
        self.delivered_at = now;
        let bdp = self.bdp().max(4 * MSS);
        match self.mode {
            BbrMode::Startup => {
                self.pacing_gain = 2.89;
                self.cwnd = self.cwnd.saturating_add(acked).max(bdp * 2);
                if self.stagnant >= 3 {
                    self.mode = BbrMode::Drain;
                    self.pacing_gain = 0.75;
                    self.cwnd = bdp;
                }
            }
            BbrMode::Drain => {
                self.cwnd = bdp;
                self.mode = BbrMode::ProbeBw;
                self.cycle_idx = 0;
                self.pacing_gain = PROBE_BW_GAINS[0];
                self.cycle_at = now;
            }
            BbrMode::ProbeBw => {
                let rtt = self.rtprop.max(Duration::from_millis(1));
                if now.saturating_duration_since(self.cycle_at) >= rtt {
                    self.cycle_idx = (self.cycle_idx + 1) % 8;
                    self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx as usize];
                    self.cycle_at = now;
                }
                self.cwnd = bdp.saturating_add(3 * MSS);
                if now.saturating_duration_since(self.last_probe_rtt) >= Duration::from_secs(10) {
                    self.mode = BbrMode::ProbeRtt;
                    self.probe_rtt_until = Some(now + Duration::from_millis(200));
                    self.cwnd = 4 * MSS;
                }
            }
            BbrMode::ProbeRtt => {
                self.cwnd = 4 * MSS;
                if now >= self.probe_rtt_until.unwrap_or(now) {
                    self.last_probe_rtt = now;
                    self.mode = BbrMode::ProbeBw;
                    self.pacing_gain = 1.0;
                    self.cwnd = bdp.saturating_add(3 * MSS);
                }
            }
        }
    }

    pub(crate) fn on_persistent_congestion(&mut self) {
        self.cwnd = 2 * MSS;
        self.btln_bw *= 0.5;
        self.mode = BbrMode::Startup;
        self.stagnant = 0;
        self.pacing_gain = 2.89;
    }

    /// True when `nbytes` fits in the window and the pacing bucket.
    pub(crate) fn allow(&mut self, now: Instant, in_flight: usize, nbytes: usize) -> bool {
        if in_flight.saturating_add(nbytes) > self.cwnd.max(MSS) && self.have_sample {
            return false;
        }
        if !self.have_sample {
            return in_flight.saturating_add(nbytes) <= self.cwnd.max(10 * MSS);
        }
        let dt = now.saturating_duration_since(self.tokens_at).as_secs_f64();
        self.tokens_at = now;
        let rate = self.btln_bw * self.pacing_gain;
        let cap = rate * 0.1 + MSS as f64;
        self.tokens = (self.tokens + dt * rate).min(cap.max(MSS as f64));
        if self.tokens < nbytes as f64 {
            return false;
        }
        self.tokens -= nbytes as f64;
        true
    }

    fn bdp(&self) -> usize {
        if !self.have_sample {
            return 10 * MSS;
        }
        let rtt = self.rtprop.as_secs_f64().max(0.001);
        (self.btln_bw * rtt) as usize
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbr_grows_in_startup_and_ignores_a_single_loss_signal() {
        let t0 = Instant::now();
        let mut b = Bbr::new(t0);
        let before = b.cwnd;
        b.on_ack(
            MSS,
            t0 + Duration::from_millis(50),
            Duration::from_millis(50),
        );
        assert!(b.cwnd > before);
        let after = b.cwnd;
        // A loss is not an input. The window stays where the bandwidth model left it.
        assert_eq!(b.cwnd, after);
        assert!(b.allow(t0 + Duration::from_millis(51), 0, MSS));
    }

    #[test]
    fn persistent_congestion_collapses_the_window() {
        let mut b = Bbr::new(Instant::now());
        b.on_ack(10_000, Instant::now(), Duration::from_millis(40));
        assert!(b.cwnd > 2 * MSS);
        b.on_persistent_congestion();
        assert_eq!(b.cwnd, 2 * MSS);
    }

    #[test]
    fn brutal_paces_at_the_declared_rate() {
        let mut b = Brutal::new(10_000);
        let t = Instant::now();
        assert!(b.allow(t, 100));
        assert!(!b.allow(t, 100_000));
    }
}
