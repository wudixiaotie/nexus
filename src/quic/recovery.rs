//! Sent-packet tracking and ACK range generation.
//!
//! Loss is declared when the oldest eliciting packet is still unacknowledged
//! after 100 ms. The connection requeues that packet's CRYPTO and STREAM
//! frames. This is a simplified RFC 9002 timer, not a full PTO implementation.

use super::frame::Frame;
use crate::crypto::TrafficKeys;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub(crate) struct Sent {
    pub(crate) pn: u64,
    pub(crate) at: Instant,
    pub(crate) size: usize,
    pub(crate) eliciting: bool,
    pub(crate) frames: Vec<Frame>,
}

pub(crate) struct Space {
    pub(crate) keys: Option<TrafficKeys>,
    pub(crate) next_pn: u64,
    pub(crate) largest_recv: u64,
    pub(crate) recvd: Vec<u64>,
    pub(crate) sent: VecDeque<Sent>,
    pub(crate) crypto_out: Vec<u8>,
    pub(crate) crypto_off_sent: usize,
    /// Contiguous CRYPTO bytes received from offset 0.
    pub(crate) crypto_buf: Vec<u8>,
    /// Out-of-order CRYPTO chunks past `crypto_buf`.
    pub(crate) crypto_pending: Vec<(u64, Vec<u8>)>,
    /// Set when a packet arrives. Cleared when an ACK covering it is emitted.
    pub(crate) ack_pending: bool,
    pub(crate) largest_acked: u64,
    pub(crate) has_ack: bool,
}

impl Space {
    pub(crate) fn new() -> Self {
        Space {
            keys: None,
            next_pn: 0,
            largest_recv: 0,
            recvd: Vec::new(),
            sent: VecDeque::new(),
            crypto_out: Vec::new(),
            crypto_off_sent: 0,
            crypto_buf: Vec::new(),
            crypto_pending: Vec::new(),
            ack_pending: false,
            largest_acked: 0,
            has_ack: false,
        }
    }

    pub(crate) fn note_recv(&mut self, pn: u64) {
        if pn > self.largest_recv || self.recvd.is_empty() {
            self.largest_recv = pn;
        }
        self.ack_pending = true;
        if !self.recvd.contains(&pn) {
            self.recvd.push(pn);
            if self.recvd.len() > 64 {
                self.recvd.sort_unstable();
                self.recvd.drain(..self.recvd.len() - 64);
            }
        }
    }

    pub(crate) fn ack_frame(&self) -> Option<Frame> {
        if self.recvd.is_empty() {
            return None;
        }
        let mut pns = self.recvd.clone();
        pns.sort_unstable();
        pns.dedup();
        // One contiguous range ending at the largest, plus up to 4 holes.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut hi = *pns.last().unwrap();
        let mut lo = hi;
        for &pn in pns.iter().rev().skip(1) {
            if pn + 1 == lo {
                lo = pn;
            } else {
                ranges.push((lo, hi));
                if ranges.len() == 4 {
                    break;
                }
                hi = pn;
                lo = pn;
            }
        }
        if ranges.last().copied() != Some((lo, hi)) {
            ranges.push((lo, hi));
        }
        ranges.sort_by(|a, b| b.1.cmp(&a.1));
        Some(Frame::Ack { ranges })
    }
}

/// RFC 9002 §6.1.2. `kInitialRtt` is 333 ms.
pub(crate) fn initial_rtt() -> Duration {
    Duration::from_millis(333)
}

pub(crate) struct RttEstimate {
    pub smoothed: Duration,
    pub var: Duration,
    pub min: Duration,
    pub latest: Duration,
    pub has_sample: bool,
}

impl RttEstimate {
    pub(crate) fn new() -> Self {
        RttEstimate {
            smoothed: initial_rtt(),
            var: initial_rtt() / 2,
            min: initial_rtt(),
            latest: initial_rtt(),
            has_sample: false,
        }
    }

    /// RFC 9002 §5. On the first sample, smoothed_rtt = latest and rttvar = latest/2.
    pub(crate) fn update(&mut self, latest: Duration) {
        self.latest = latest;
        if !self.has_sample {
            self.smoothed = latest;
            self.var = latest / 2;
            self.min = latest;
            self.has_sample = true;
            return;
        }
        if latest < self.min {
            self.min = latest;
        }
        let err = abs_duration(self.smoothed, latest);
        self.var = mul_duration(self.var, 3, 4) + mul_duration(err, 1, 4);
        self.smoothed = mul_duration(self.smoothed, 7, 8) + mul_duration(latest, 1, 8);
    }
}

fn abs_duration(a: Duration, b: Duration) -> Duration {
    a.abs_diff(b)
}

fn mul_duration(d: Duration, num: u32, den: u32) -> Duration {
    let nanos = d.as_nanos().saturating_mul(num as u128) / den as u128;
    Duration::from_nanos(nanos.min(u64::MAX as u128) as u64)
}

/// `kTimeThreshold * max(smoothed_rtt, latest_rtt)`, at least 1 ms.
pub(crate) fn loss_delay(rtt: &RttEstimate) -> Duration {
    let base = rtt.smoothed.max(rtt.latest);
    mul_duration(base, 9, 8).max(Duration::from_millis(1))
}

/// PTO = smoothed_rtt + max(4*rttvar, 1ms) + max_ack_delay, times 2^pto_count.
/// `max_ack_delay` is included for application data and omitted for the
/// persistent-congestion baseline.
pub(crate) fn pto_duration(rtt: &RttEstimate, pto_count: u32, max_ack_delay: Duration) -> Duration {
    let gran = Duration::from_millis(1);
    let var4 = mul_duration(rtt.var, 4, 1);
    let base = rtt.smoothed + var4.max(gran) + max_ack_delay;
    let shift = pto_count.min(4);
    base.saturating_mul(1u32 << shift)
}

/// `kPacketThreshold` is 3. A packet is lost when a later packet is acked and
/// either three packets have been acked past it, or `loss_delay` has elapsed.
pub(crate) fn detect_lost(
    sent: &mut VecDeque<Sent>,
    largest_acked: u64,
    now: Instant,
    delay: Duration,
) -> Vec<Sent> {
    let mut lost = Vec::new();
    sent.retain(|s| {
        if s.pn >= largest_acked {
            return true;
        }
        let by_packet = largest_acked >= s.pn.saturating_add(3);
        let by_time = now.saturating_duration_since(s.at) >= delay;
        if by_packet || by_time {
            lost.push(s.clone());
            false
        } else {
            true
        }
    });
    lost
}

/// RFC 9002 §7.8. Persistent when the lost send times span at least
/// `pto * (2^3 - 1)` = 7 PTO, using the baseline PTO (no ack delay, no backoff).
pub(crate) fn is_persistent_congestion(lost: &[Sent], pto_baseline: Duration) -> bool {
    if lost.len() < 2 || pto_baseline.is_zero() {
        return false;
    }
    let mut first = lost[0].at;
    let mut last = lost[0].at;
    for s in lost {
        if s.at < first {
            first = s.at;
        }
        if s.at > last {
            last = s.at;
        }
    }
    last.saturating_duration_since(first) >= pto_baseline.saturating_mul(7)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(pn: u64, at: Instant) -> Sent {
        Sent {
            pn,
            at,
            size: 1200,
            eliciting: true,
            frames: vec![Frame::Ping],
        }
    }

    #[test]
    fn packet_threshold_declares_three_in_a_row_lost() {
        let t = Instant::now();
        let mut q = VecDeque::from([sent(0, t), sent(1, t), sent(2, t), sent(3, t)]);
        let lost = detect_lost(&mut q, 3, t, Duration::from_secs(10));
        let pns: Vec<_> = lost.iter().map(|s| s.pn).collect();
        assert_eq!(pns, vec![0]);
        assert!(q.iter().all(|s| s.pn != 0));
    }

    #[test]
    fn time_threshold_declares_an_older_packet_lost() {
        let t = Instant::now();
        let mut q = VecDeque::from([sent(1, t), sent(2, t + Duration::from_millis(10))]);
        let lost = detect_lost(
            &mut q,
            2,
            t + Duration::from_millis(40),
            Duration::from_millis(20),
        );
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 1);
    }

    #[test]
    fn pto_backs_off() {
        let rtt = RttEstimate::new();
        let first = pto_duration(&rtt, 0, Duration::from_millis(25));
        let second = pto_duration(&rtt, 1, Duration::from_millis(25));
        assert_eq!(second, first * 2);
        assert!(first > Duration::from_millis(333));
    }

    #[test]
    fn persistent_congestion_needs_seven_pto() {
        let t = Instant::now();
        let pto = Duration::from_millis(100);
        let close = [sent(1, t), sent(2, t + Duration::from_millis(50))];
        assert!(!is_persistent_congestion(&close, pto));
        let wide = [sent(1, t), sent(2, t + pto * 7)];
        assert!(is_persistent_congestion(&wide, pto));
    }

    #[test]
    fn first_rtt_sample_sets_smoothed_and_half_variance() {
        let mut r = RttEstimate::new();
        r.update(Duration::from_millis(80));
        assert_eq!(r.smoothed, Duration::from_millis(80));
        assert_eq!(r.var, Duration::from_millis(40));
    }
}
