//! Sent-packet tracking, ACK generation and RFC 9002 loss recovery helpers.
//!
//! Received packet numbers are kept as merged ranges (at most
//! `MAX_ACK_RANGES`, oldest dropped first), like quic-go's
//! receivedPacketHistory. ACKs go out after every second ack-eliciting
//! packet, at once for reordering and for Initial/Handshake, otherwise
//! after `MAX_ACK_DELAY`. Packets carrying only ACKs are never acknowledged.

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

/// Received ranges kept for ACK frames.
pub(crate) const MAX_ACK_RANGES: usize = 32;
/// Our max_ack_delay (the transport parameter default, 25 ms).
pub(crate) const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// ack_delay_exponent we use when encoding (the default, 3).
pub(crate) const ACK_DELAY_EXPONENT: u32 = 3;

pub(crate) struct Space {
    pub(crate) keys: Option<TrafficKeys>,
    pub(crate) next_pn: u64,
    pub(crate) largest_recv: u64,
    largest_recv_at: Option<Instant>,
    /// Received packet numbers as (low, high), ascending, merged.
    pub(crate) recvd: Vec<(u64, u64)>,
    /// Ack-eliciting packets received since the last ACK we sent.
    unacked_eliciting: u32,
    /// Send an ACK by this time even if nothing else is sent.
    pub(crate) ack_deadline: Option<Instant>,
    /// Earliest time a packet in `sent` crosses the time threshold.
    pub(crate) loss_time: Option<Instant>,
    /// Send time of the newest ack-eliciting packet (PTO base).
    pub(crate) last_eliciting_at: Option<Instant>,
    /// Send a PING in this space on the next emit (PTO probe).
    pub(crate) probe_ping: bool,
    pub(crate) sent: VecDeque<Sent>,
    pub(crate) crypto_out: Vec<u8>,
    pub(crate) crypto_off_sent: usize,
    /// Contiguous CRYPTO bytes received from offset 0.
    pub(crate) crypto_buf: Vec<u8>,
    /// Out-of-order CRYPTO chunks past `crypto_buf`.
    pub(crate) crypto_pending: Vec<super::conn::Chunk>,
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
            largest_recv_at: None,
            recvd: Vec::new(),
            unacked_eliciting: 0,
            ack_deadline: None,
            loss_time: None,
            last_eliciting_at: None,
            probe_ping: false,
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

    /// Record a received packet. False for a duplicate (or one too old to
    /// tell), which the caller drops without processing.
    pub(crate) fn note_recv(
        &mut self,
        pn: u64,
        eliciting: bool,
        immediate: bool,
        now: Instant,
    ) -> bool {
        if self.recvd.iter().any(|&(lo, hi)| pn >= lo && pn <= hi) {
            return false;
        }
        if self.recvd.len() >= MAX_ACK_RANGES && pn < self.recvd[0].0 {
            return false;
        }
        let have = !self.recvd.is_empty();
        // A gap opened above the largest, or a packet filling an old hole:
        // either way the peer should hear about it now (quic-go).
        let reordered = have && (pn < self.largest_recv || pn > self.largest_recv + 1);
        if !have || pn > self.largest_recv {
            self.largest_recv = pn;
            self.largest_recv_at = Some(now);
        }
        // Insert and merge.
        let pos = self.recvd.partition_point(|&(lo, _)| lo <= pn);
        self.recvd.insert(pos, (pn, pn));
        let mut k = pos;
        if k > 0 && self.recvd[k - 1].1 + 1 >= pn {
            self.recvd[k - 1].1 = self.recvd[k - 1].1.max(pn);
            self.recvd.remove(k);
            k -= 1;
        }
        if k + 1 < self.recvd.len() && self.recvd[k].1 + 1 >= self.recvd[k + 1].0 {
            self.recvd[k].1 = self.recvd[k].1.max(self.recvd[k + 1].1);
            self.recvd.remove(k + 1);
        }
        if self.recvd.len() > MAX_ACK_RANGES {
            self.recvd.remove(0);
        }
        if !eliciting {
            return true;
        }
        self.unacked_eliciting += 1;
        if immediate || reordered || self.unacked_eliciting >= 2 {
            self.ack_pending = true;
        } else if self.ack_deadline.is_none() {
            self.ack_deadline = Some(now + MAX_ACK_DELAY);
        }
        true
    }

    /// Promote an expired delayed ACK to "send now".
    pub(crate) fn ack_timer(&mut self, now: Instant) {
        if self.ack_deadline.map(|d| now >= d).unwrap_or(false) {
            self.ack_pending = true;
        }
    }

    /// An ACK frame went out: reset the delayed-ACK state.
    pub(crate) fn ack_sent(&mut self) {
        self.ack_pending = false;
        self.ack_deadline = None;
        self.unacked_eliciting = 0;
    }

    pub(crate) fn ack_frame(&self, now: Instant) -> Option<Frame> {
        if self.recvd.is_empty() {
            return None;
        }
        let ranges: Vec<(u64, u64)> = self.recvd.iter().rev().copied().collect();
        let delay = self
            .largest_recv_at
            .map(|t| (now.saturating_duration_since(t).as_micros() as u64) >> ACK_DELAY_EXPONENT)
            .unwrap_or(0);
        Some(Frame::Ack { ranges, delay })
    }

    pub(crate) fn has_eliciting_in_flight(&self) -> bool {
        self.sent.iter().any(|s| s.eliciting)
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

    /// RFC 9002 §5. On the first sample, smoothed_rtt = latest and
    /// rttvar = latest/2. Later samples subtract the peer's ACK delay (capped
    /// at its max_ack_delay once the handshake is confirmed) unless that
    /// would go below min_rtt.
    pub(crate) fn update(
        &mut self,
        latest: Duration,
        ack_delay: Duration,
        max_ack_delay: Option<Duration>,
    ) {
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
        let delay = match max_ack_delay {
            Some(m) => ack_delay.min(m),
            None => ack_delay,
        };
        let adjusted = if latest >= self.min + delay {
            latest - delay
        } else {
            latest
        };
        let err = abs_duration(self.smoothed, adjusted);
        self.var = mul_duration(self.var, 3, 4) + mul_duration(err, 1, 4);
        self.smoothed = mul_duration(self.smoothed, 7, 8) + mul_duration(adjusted, 1, 8);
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
pub(crate) fn loss_delay(rtt: &RttEstimate, eighths: u32) -> Duration {
    let base = rtt.smoothed.max(rtt.latest);
    mul_duration(base, eighths, 8).max(Duration::from_millis(1))
}

/// Most packets a reordered packet may trail before it is called lost.
pub(crate) const MAX_REORDER_PACKETS: u64 = 2048;

/// Loss thresholds. They start at RFC 9002's kPacketThreshold (3) and
/// kTimeThreshold (9/8 RTT) and grow when the peer acknowledges a packet
/// already declared lost, i.e. the path reorders (6.1.1 and 6.1.2 allow
/// adaptive thresholds; this is what Linux RACK and Chromium's QUIC do).
/// Without it, jitter or a reordering link makes the sender declare most
/// of its window lost every round trip and send it again.
pub(crate) struct Reordering {
    pub(crate) packets: u64,
    /// Time threshold in eighths of an RTT: 9, then 10, 12, 16.
    pub(crate) time_eighths: u32,
    adapted_at: Option<Instant>,
    /// Longest send-to-ACK time of a packet that was declared lost but
    /// arrived. On a path where some packets skip a queue, the RTT samples
    /// (taken on the newest, i.e. fastest, packets) understate how long
    /// the others take; the time threshold must cover those too.
    pub(crate) slow_rtt: Duration,
}

/// Upper bound on `Reordering::slow_rtt`.
const MAX_SLOW_RTT: Duration = Duration::from_secs(2);

impl Reordering {
    pub(crate) fn new() -> Self {
        Reordering {
            packets: 3,
            time_eighths: 9,
            adapted_at: None,
            slow_rtt: Duration::ZERO,
        }
    }

    /// Time after which an unacknowledged packet below the largest acked
    /// is lost: the RFC 9002 time threshold, widened by what reordering
    /// was seen to need.
    pub(crate) fn loss_delay(&self, rtt: &RttEstimate) -> Duration {
        loss_delay(rtt, self.time_eighths).max(mul_duration(self.slow_rtt, 9, 8))
    }

    /// A packet declared lost `distance` packets below the largest acked
    /// arrived after all. The packet threshold moves past that distance
    /// at once; the time threshold steps up at most once per RTT.
    pub(crate) fn on_spurious(
        &mut self,
        distance: u64,
        took: Duration,
        now: Instant,
        srtt: Duration,
    ) {
        self.slow_rtt = self.slow_rtt.max(took).min(MAX_SLOW_RTT);
        self.packets = self
            .packets
            .max(distance.saturating_add(1))
            .min(MAX_REORDER_PACKETS);
        if self
            .adapted_at
            .is_none_or(|t| now.saturating_duration_since(t) >= srtt)
        {
            self.time_eighths = match self.time_eighths {
                9 => 10,
                10 => 12,
                _ => 16,
            };
            self.adapted_at = Some(now);
        }
    }
}

/// Longest PTO after backoff (quic-go maxPTODuration).
pub(crate) const MAX_PTO: Duration = Duration::from_secs(60);

/// PTO = smoothed_rtt + max(4*rttvar, 1ms) + max_ack_delay, times
/// 2^pto_count, at most `MAX_PTO`. `max_ack_delay` is included for
/// application data only.
pub(crate) fn pto_duration(rtt: &RttEstimate, pto_count: u32, max_ack_delay: Duration) -> Duration {
    let gran = Duration::from_millis(1);
    let var4 = mul_duration(rtt.var, 4, 1);
    let base = rtt.smoothed + var4.max(gran) + max_ack_delay;
    let shift = pto_count.min(20);
    base.saturating_mul(1u32 << shift).min(MAX_PTO)
}

/// A packet below the largest acked is lost when `threshold` later packets
/// (3 unless the path was seen to reorder) were acked past it, or when
/// `delay` has elapsed since it was sent. Returns the lost packets and, for those not yet lost, the
/// earliest time one will be (RFC 9002 6.1.2 loss timer).
pub(crate) fn detect_lost(
    sent: &mut VecDeque<Sent>,
    largest_acked: u64,
    now: Instant,
    delay: Duration,
    threshold: u64,
) -> (Vec<Sent>, Option<Instant>) {
    let mut lost = Vec::new();
    let mut loss_time: Option<Instant> = None;
    sent.retain(|s| {
        if s.pn >= largest_acked {
            return true;
        }
        let by_packet = largest_acked >= s.pn.saturating_add(threshold);
        let by_time = now.saturating_duration_since(s.at) >= delay;
        if by_packet || by_time {
            lost.push(s.clone());
            false
        } else {
            let t = s.at + delay;
            loss_time = Some(loss_time.map_or(t, |l| l.min(t)));
            true
        }
    });
    (lost, loss_time)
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
        let (lost, timer) = detect_lost(&mut q, 3, t, Duration::from_secs(10), 3);
        let pns: Vec<_> = lost.iter().map(|s| s.pn).collect();
        assert_eq!(pns, vec![0]);
        assert!(q.iter().all(|s| s.pn != 0));
        // 1 and 2 are below the largest but not yet lost: the loss timer runs.
        assert_eq!(timer, Some(t + Duration::from_secs(10)));
    }

    #[test]
    fn time_threshold_declares_an_older_packet_lost() {
        let t = Instant::now();
        let mut q = VecDeque::from([sent(1, t), sent(2, t + Duration::from_millis(10))]);
        let (lost, _) = detect_lost(
            &mut q,
            2,
            t + Duration::from_millis(40),
            Duration::from_millis(20),
            3,
        );
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 1);
    }

    #[test]
    fn reordering_raises_the_thresholds() {
        let t = Instant::now();
        let mut r = Reordering::new();
        let srtt = Duration::from_millis(100);
        r.on_spurious(40, Duration::from_millis(250), t, srtt);
        assert_eq!(r.slow_rtt, Duration::from_millis(250));
        assert_eq!(r.packets, 41);
        assert_eq!(r.time_eighths, 10);
        // Same RTT: the packet threshold follows, the time threshold waits.
        r.on_spurious(60, Duration::ZERO, t + Duration::from_millis(10), srtt);
        assert_eq!((r.packets, r.time_eighths), (61, 10));
        r.on_spurious(5, Duration::ZERO, t + Duration::from_millis(200), srtt);
        assert_eq!((r.packets, r.time_eighths), (61, 12));
        r.on_spurious(
            10_000,
            Duration::from_secs(9),
            t + Duration::from_millis(400),
            srtt,
        );
        r.on_spurious(1, Duration::ZERO, t + Duration::from_millis(600), srtt);
        assert_eq!(r.slow_rtt, MAX_SLOW_RTT);
        // Small RTT samples no longer shrink the time threshold below it.
        let mut rtt = RttEstimate::new();
        rtt.update(Duration::from_millis(2), Duration::ZERO, None);
        assert!(r.loss_delay(&rtt) >= MAX_SLOW_RTT);
        assert_eq!((r.packets, r.time_eighths), (MAX_REORDER_PACKETS, 16));
        // A packet 40 below the largest is not lost by count any more.
        let mut q = VecDeque::from([sent(0, t), sent(41, t)]);
        let (lost, _) = detect_lost(&mut q, 41, t, Duration::from_secs(1), r.packets);
        assert!(lost.is_empty());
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
    fn first_rtt_sample_sets_smoothed_and_half_variance() {
        let mut r = RttEstimate::new();
        r.update(Duration::from_millis(80), Duration::ZERO, None);
        assert_eq!(r.smoothed, Duration::from_millis(80));
        assert_eq!(r.var, Duration::from_millis(40));
    }

    #[test]
    fn ack_delay_is_subtracted_but_not_below_min_rtt() {
        let mut r = RttEstimate::new();
        r.update(Duration::from_millis(50), Duration::ZERO, None);
        // 90 ms sample with 40 ms of peer delay is a 50 ms path.
        r.update(
            Duration::from_millis(90),
            Duration::from_millis(40),
            Some(Duration::from_millis(25)),
        );
        // Capped at max_ack_delay: adjusted 65 ms.
        let want = Duration::from_millis(50) * 7 / 8 + Duration::from_millis(65) / 8;
        assert_eq!(r.smoothed, want);
        // A delay that would go below min_rtt is ignored.
        let mut r = RttEstimate::new();
        r.update(Duration::from_millis(50), Duration::ZERO, None);
        r.update(Duration::from_millis(60), Duration::from_millis(30), None);
        assert_eq!(
            r.smoothed,
            Duration::from_millis(50) * 7 / 8 + Duration::from_millis(60) / 8
        );
    }

    #[test]
    fn pto_backoff_is_capped_at_sixty_seconds() {
        let rtt = RttEstimate::new();
        assert_eq!(pto_duration(&rtt, 30, Duration::ZERO), MAX_PTO);
        assert!(pto_duration(&rtt, 5, Duration::ZERO) > Duration::from_secs(10));
    }

    #[test]
    fn received_ranges_merge_and_cap() {
        let t = Instant::now();
        let mut s = Space::new();
        for pn in [0, 1, 2, 5, 4, 7] {
            assert!(s.note_recv(pn, true, false, t));
        }
        assert_eq!(s.recvd, vec![(0, 2), (4, 5), (7, 7)]);
        assert!(!s.note_recv(4, true, false, t), "duplicate");
        for k in 0..40u64 {
            s.note_recv(100 + 2 * k, false, false, t);
        }
        assert_eq!(s.recvd.len(), MAX_ACK_RANGES);
        match s.ack_frame(t + Duration::from_millis(8)).unwrap() {
            Frame::Ack { ranges, delay } => {
                assert_eq!(ranges[0], (178, 178));
                assert_eq!(ranges.len(), MAX_ACK_RANGES);
                assert_eq!(delay, 8000 >> ACK_DELAY_EXPONENT);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn acks_every_second_eliciting_packet_and_never_ack_only() {
        let t = Instant::now();
        let mut s = Space::new();
        s.note_recv(0, false, false, t);
        assert!(
            !s.ack_pending && s.ack_deadline.is_none(),
            "ACK-only packets are not acked"
        );
        s.note_recv(1, true, false, t);
        assert!(!s.ack_pending);
        assert_eq!(s.ack_deadline, Some(t + MAX_ACK_DELAY));
        s.note_recv(2, true, false, t);
        assert!(s.ack_pending);
        s.ack_sent();
        // Reordering: immediate.
        s.note_recv(5, true, false, t);
        assert!(s.ack_pending);
        s.ack_sent();
        s.note_recv(6, true, false, t);
        assert!(!s.ack_pending);
        s.ack_timer(t + MAX_ACK_DELAY);
        assert!(s.ack_pending);
    }
}
