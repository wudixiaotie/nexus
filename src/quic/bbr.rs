//! BBR (v1) congestion control.
//!
//! Ported from apernet/hysteria `core/internal/congestion/bbr`
//! (bbr_sender.go, bandwidth_sampler.go, windowed_filter.go), which is
//! itself a port of Chromium's QUIC BBR sender. Only hysteria's "standard"
//! profile is kept: no overestimate avoidance, no overshoot detection, no
//! drain-to-target, no ack aggregation in STARTUP. Bandwidth is in bytes per
//! second here (hysteria uses bits per second).
//!
//! Original notice for the ported code:
//!
//! Copyright 2023 Toby
//!
//! Permission is hereby granted, free of charge, to any person obtaining a
//! copy of this software and associated documentation files (the
//! "Software"), to deal in the Software without restriction, including
//! without limitation the rights to use, copy, modify, merge, publish,
//! distribute, sublicense, and/or sell copies of the Software, and to permit
//! persons to whom the Software is furnished to do so, subject to the
//! following conditions:
//!
//! The above copyright notice and this permission notice shall be included
//! in all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
//! OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
//! NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
//! DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
//! OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
//! USE OR OTHER DEALINGS IN THE SOFTWARE.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::util;

/// Datagram size the windows are counted in.
pub(crate) const MAX_DATAGRAM: usize = 1200;
/// The pacer never goes below 64 KB/s (hysteria minBps).
const MIN_BPS: u64 = 65_536;
const INITIAL_CWND_PACKETS: usize = 32;
const MIN_CWND_PACKETS: usize = 4;
/// quic-go MaxCongestionWindowPackets.
const MAX_CWND_PACKETS: usize = 10_000;
/// STARTUP pacing gain, 2/ln(2).
const HIGH_GAIN: f64 = 2.885;
const HIGH_CWND_GAIN: f64 = 2.0;
const CWND_GAIN: f64 = 2.0;
const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// Bandwidth filter window, in round trips (gain cycle length + 2).
const BW_WINDOW: u64 = PACING_GAIN.len() as u64 + 2;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u64 = 3;
const STARTUP_FULL_LOSS_COUNT: u64 = 8;
const LOSS_THRESHOLD: f64 = 0.02;

fn bw_from_delta(bytes: u64, delta: Duration) -> u64 {
    let ns = delta.as_nanos().max(1);
    (bytes as u128 * 1_000_000_000 / ns).min(u64::MAX as u128) as u64
}

fn bytes_from_bw_delta(bw: u64, delta: Duration) -> u64 {
    (bw as u128 * delta.as_nanos() / 1_000_000_000).min(u64::MAX as u128) as u64
}

/// Kathleen Nichols' windowed max filter: best, second and third best
/// samples, each newer than the one before.
#[derive(Clone)]
struct MaxFilter {
    window: u64,
    est: [(u64, u64); 3],
}

impl MaxFilter {
    fn new(window: u64) -> Self {
        MaxFilter {
            window,
            est: [(0, 0); 3],
        }
    }

    fn best(&self) -> u64 {
        self.est[0].0
    }

    fn reset(&mut self, v: u64, t: u64) {
        self.est = [(v, t); 3];
    }

    fn update(&mut self, v: u64, t: u64) {
        if self.est[0].0 == 0 || v >= self.est[0].0 || t.saturating_sub(self.est[2].1) > self.window
        {
            self.reset(v, t);
            return;
        }
        if v >= self.est[1].0 {
            self.est[1] = (v, t);
            self.est[2] = self.est[1];
        } else if v >= self.est[2].0 {
            self.est[2] = (v, t);
        }
        if t.saturating_sub(self.est[0].1) > self.window {
            self.est[0] = self.est[1];
            self.est[1] = self.est[2];
            self.est[2] = (v, t);
            if t.saturating_sub(self.est[0].1) > self.window {
                self.est[0] = self.est[1];
                self.est[1] = self.est[2];
            }
            return;
        }
        if self.est[1].0 == self.est[0].0 && t.saturating_sub(self.est[1].1) > self.window / 4 {
            self.est[1] = (v, t);
            self.est[2] = self.est[1];
            return;
        }
        if self.est[2].0 == self.est[1].0 && t.saturating_sub(self.est[2].1) > self.window / 2 {
            self.est[2] = (v, t);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct SendTimeState {
    valid: bool,
    app_limited: bool,
    total_sent: u64,
    total_acked: u64,
    total_lost: u64,
    in_flight: u64,
}

#[derive(Clone, Copy)]
struct SentState {
    sent_time: Instant,
    size: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent_time: Option<Instant>,
    last_acked_ack_time: Option<Instant>,
    state: SendTimeState,
}

/// Per-packet send state indexed by packet number (packet_number_indexed_queue).
#[derive(Default)]
struct StateMap {
    first: u64,
    q: VecDeque<Option<SentState>>,
}

impl StateMap {
    fn emplace(&mut self, pn: u64, st: SentState) {
        if self.q.is_empty() {
            self.first = pn;
        }
        let next = self.first + self.q.len() as u64;
        if pn < next {
            return;
        }
        for _ in next..pn {
            self.q.push_back(None);
        }
        self.q.push_back(Some(st));
    }

    fn get(&self, pn: u64) -> Option<&SentState> {
        if pn < self.first {
            return None;
        }
        self.q.get((pn - self.first) as usize)?.as_ref()
    }

    fn remove_up_to(&mut self, least: u64) {
        while !self.q.is_empty() && self.first < least {
            self.q.pop_front();
            self.first += 1;
        }
        while let Some(None) = self.q.front() {
            self.q.pop_front();
            self.first += 1;
        }
    }
}

/// Tracks bytes acknowledged faster than the bandwidth estimate (ack height).
struct AckHeight {
    filter: MaxFilter,
    epoch_start: Option<Instant>,
    epoch_bytes: u64,
}

impl AckHeight {
    fn update(&mut self, bw: u64, round: u64, ack_time: Instant, acked: u64) -> u64 {
        let Some(start) = self.epoch_start else {
            self.epoch_bytes = acked;
            self.epoch_start = Some(ack_time);
            return 0;
        };
        let delta = ack_time.saturating_duration_since(start);
        let expected = bytes_from_bw_delta(bw, delta);
        if self.epoch_bytes <= expected {
            self.epoch_bytes = acked;
            self.epoch_start = Some(ack_time);
            return 0;
        }
        self.epoch_bytes += acked;
        let extra = self.epoch_bytes - expected;
        self.filter.update(extra, round);
        extra
    }
}

struct EventSample {
    max_bw: u64,
    max_bw_app_limited: bool,
    rtt: Option<Duration>,
    last_state: SendTimeState,
    extra_acked: u64,
}

/// Bandwidth sampler: send and ack rate slopes per acknowledged packet.
struct Sampler {
    total_sent: u64,
    total_acked: u64,
    total_lost: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent_time: Option<Instant>,
    last_acked_ack_time: Option<Instant>,
    last_sent: Option<u64>,
    app_limited: bool,
    end_of_app_limited: Option<u64>,
    map: StateMap,
    height: AckHeight,
    acked_after_last_event: u64,
}

impl Sampler {
    fn new() -> Self {
        Sampler {
            total_sent: 0,
            total_acked: 0,
            total_lost: 0,
            total_sent_at_last_acked: 0,
            last_acked_sent_time: None,
            last_acked_ack_time: None,
            last_sent: None,
            app_limited: false,
            end_of_app_limited: None,
            map: StateMap::default(),
            height: AckHeight {
                filter: MaxFilter::new(BW_WINDOW),
                epoch_start: None,
                epoch_bytes: 0,
            },
            acked_after_last_event: 0,
        }
    }

    fn on_sent(&mut self, t: Instant, pn: u64, bytes: u64, in_flight: u64, eliciting: bool) {
        self.last_sent = Some(pn);
        if !eliciting {
            return;
        }
        self.total_sent += bytes;
        if in_flight == 0 {
            // An empty pipe is a fresh A0 point: no ack compression to fear.
            self.last_acked_ack_time = Some(t);
            self.total_sent_at_last_acked = self.total_sent;
            self.last_acked_sent_time = Some(t);
        }
        self.map.emplace(
            pn,
            SentState {
                sent_time: t,
                size: bytes,
                total_sent_at_last_acked: self.total_sent_at_last_acked,
                last_acked_sent_time: self.last_acked_sent_time,
                last_acked_ack_time: self.last_acked_ack_time,
                state: SendTimeState {
                    valid: true,
                    app_limited: self.app_limited,
                    total_sent: self.total_sent,
                    total_acked: self.total_acked,
                    total_lost: self.total_lost,
                    in_flight: in_flight + bytes,
                },
            },
        );
    }

    fn on_app_limited(&mut self) {
        self.app_limited = true;
        self.end_of_app_limited = self.last_sent;
    }

    /// Returns (bandwidth, rtt, send rate, state at send).
    fn on_acked(&mut self, ack_time: Instant, pn: u64) -> Option<(u64, Duration, SendTimeState)> {
        let sent = *self.map.get(pn)?;
        self.total_acked += sent.size;
        self.total_sent_at_last_acked = sent.state.total_sent;
        self.last_acked_sent_time = Some(sent.sent_time);
        self.last_acked_ack_time = Some(ack_time);
        if self.app_limited && self.end_of_app_limited.map(|e| pn > e).unwrap_or(true) {
            self.app_limited = false;
        }
        let a0_sent = sent.last_acked_sent_time?;
        let send_rate = if sent.sent_time > a0_sent {
            bw_from_delta(
                sent.state.total_sent - sent.total_sent_at_last_acked,
                sent.sent_time - a0_sent,
            )
        } else {
            u64::MAX
        };
        let a0_time = sent.last_acked_ack_time?;
        if ack_time <= a0_time {
            return None;
        }
        let ack_rate = bw_from_delta(
            self.total_acked - sent.state.total_acked,
            ack_time - a0_time,
        );
        let rtt = ack_time.saturating_duration_since(sent.sent_time);
        Some((send_rate.min(ack_rate), rtt, sent.state))
    }

    fn on_event(
        &mut self,
        ack_time: Instant,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        max_bw: u64,
        round: u64,
    ) -> EventSample {
        let mut ev = EventSample {
            max_bw: 0,
            max_bw_app_limited: false,
            rtt: None,
            last_state: SendTimeState::default(),
            extra_acked: 0,
        };
        let mut last_lost = SendTimeState::default();
        for &(pn, bytes) in lost {
            self.total_lost += bytes;
            if let Some(s) = self.map.get(pn) {
                last_lost = s.state;
            }
        }
        if acked.is_empty() {
            ev.last_state = last_lost;
            return ev;
        }
        let mut last_acked = SendTimeState::default();
        for &(pn, _) in acked {
            let Some((bw, rtt, state)) = self.on_acked(ack_time, pn) else {
                continue;
            };
            last_acked = state;
            if !rtt.is_zero() {
                ev.rtt = Some(ev.rtt.map_or(rtt, |r| r.min(rtt)));
            }
            if bw > ev.max_bw {
                ev.max_bw = bw;
                ev.max_bw_app_limited = state.app_limited;
            }
        }
        ev.last_state = if !last_lost.valid {
            last_acked
        } else if !last_acked.valid {
            last_lost
        } else if lost.last().map(|l| l.0) > acked.last().map(|a| a.0) {
            last_lost
        } else {
            last_acked
        };
        let bw = max_bw.max(ev.max_bw);
        let newly = self.total_acked - self.acked_after_last_event;
        if newly > 0 {
            self.acked_after_last_event = self.total_acked;
            let at = self.last_acked_ack_time.unwrap_or(ack_time);
            ev.extra_acked = self.height.update(bw, round, at, newly);
        }
        ev
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    None,
    Conservation,
    Growth,
}

pub(crate) struct Bbr {
    sampler: Sampler,
    pub(crate) mode: Mode,
    round: u64,
    last_sent: Option<u64>,
    round_end: Option<u64>,
    loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    max_bw: MaxFilter,
    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    stats_min_rtt: Option<Duration>,
    /// Lower bound on the min RTT used for the window (not part of the
    /// hysteria port): on a path that lets some packets skip the queue the
    /// measured minimum is near zero, which would pin the window at four
    /// packets while most packets take the long way. Zero unless the
    /// connection has seen reordering (see `Reordering::slow_rtt`).
    rtt_floor: Duration,
    cwnd: u64,
    initial_cwnd: u64,
    max_cwnd: u64,
    min_cwnd: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    cycle: usize,
    cycle_start: Instant,
    full_bw: bool,
    rounds_without_growth: u64,
    bw_at_last_round: u64,
    exiting_quiescence: bool,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_round_passed: bool,
    last_sample_app_limited: bool,
    recovery: Recovery,
    end_recovery_at: Option<u64>,
    recovery_window: u64,
    in_flight: u64,
}

impl Bbr {
    pub(crate) fn new(now: Instant) -> Self {
        let mds = MAX_DATAGRAM as u64;
        Bbr {
            sampler: Sampler::new(),
            mode: Mode::Startup,
            round: 0,
            last_sent: None,
            round_end: None,
            loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bw: MaxFilter::new(BW_WINDOW),
            min_rtt: None,
            min_rtt_at: now,
            stats_min_rtt: None,
            rtt_floor: Duration::ZERO,
            cwnd: INITIAL_CWND_PACKETS as u64 * mds,
            initial_cwnd: INITIAL_CWND_PACKETS as u64 * mds,
            max_cwnd: MAX_CWND_PACKETS as u64 * mds,
            min_cwnd: MIN_CWND_PACKETS as u64 * mds,
            pacing_rate: 0,
            pacing_gain: HIGH_GAIN,
            cwnd_gain: HIGH_CWND_GAIN,
            cycle: 0,
            cycle_start: now,
            full_bw: false,
            rounds_without_growth: 0,
            bw_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            last_sample_app_limited: false,
            recovery: Recovery::None,
            end_recovery_at: None,
            recovery_window: MAX_CWND_PACKETS as u64 * mds,
            in_flight: 0,
        }
    }

    /// `in_flight` is the count before this packet.
    pub(crate) fn on_sent(
        &mut self,
        now: Instant,
        in_flight: usize,
        pn: u64,
        bytes: usize,
        eliciting: bool,
    ) {
        self.last_sent = Some(pn);
        self.in_flight = in_flight as u64;
        if in_flight == 0 {
            self.exiting_quiescence = true;
        }
        self.sampler
            .on_sent(now, pn, bytes as u64, in_flight as u64, eliciting);
    }

    pub(crate) fn cwnd(&self) -> usize {
        let w = if self.mode == Mode::ProbeRtt {
            self.min_cwnd
        } else if self.recovery != Recovery::None {
            self.cwnd.min(self.recovery_window)
        } else {
            self.cwnd
        };
        w as usize
    }

    /// Pacing rate in bytes per second, at least 64 KB/s.
    pub(crate) fn pacing_rate(&self) -> u64 {
        let r = if self.pacing_rate == 0 {
            (HIGH_GAIN * bw_from_delta(self.initial_cwnd, self.min_rtt()) as f64) as u64
        } else {
            self.pacing_rate
        };
        r.max(MIN_BPS)
    }

    pub(crate) fn bandwidth(&self) -> u64 {
        self.max_bw.best()
    }

    fn min_rtt(&self) -> Duration {
        self.min_rtt
            .or(self.stats_min_rtt)
            .unwrap_or(Duration::from_millis(100))
            .max(self.rtt_floor)
    }

    pub(crate) fn set_rtt_floor(&mut self, floor: Duration) {
        self.rtt_floor = floor;
    }

    fn target_cwnd(&self, gain: f64) -> u64 {
        let bdp = bytes_from_bw_delta(self.bandwidth(), self.min_rtt());
        let mut w = (gain * bdp as f64) as u64;
        if w == 0 {
            w = (gain * self.initial_cwnd as f64) as u64;
        }
        w.max(self.min_cwnd)
    }

    /// One ACK frame's worth of newly acked and newly lost packets (both in
    /// ascending packet-number order). `prior_in_flight` is before the ACK.
    pub(crate) fn on_congestion_event(
        &mut self,
        prior_in_flight: usize,
        now: Instant,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        rtt_min: Option<Duration>,
    ) {
        if acked.is_empty() && lost.is_empty() {
            return;
        }
        if rtt_min.is_some() {
            self.stats_min_rtt = rtt_min;
        }
        let prior = prior_in_flight as u64;
        let acked_before = self.sampler.total_acked;
        let lost_before = self.sampler.total_lost;
        let mut round_start = false;
        let mut min_rtt_expired = false;
        if prior < self.target_cwnd(1.0) {
            self.sampler.on_app_limited();
        }
        let gone: u64 =
            acked.iter().map(|a| a.1).sum::<u64>() + lost.iter().map(|l| l.1).sum::<u64>();
        self.in_flight = prior.saturating_sub(gone);
        if let Some(&(last_acked, _)) = acked.last() {
            round_start = self.update_round(last_acked);
            self.update_recovery(last_acked, !lost.is_empty(), round_start);
        }
        let ev = self
            .sampler
            .on_event(now, acked, lost, self.max_bw.best(), self.round);
        if ev.last_state.valid {
            self.last_sample_app_limited = ev.last_state.app_limited;
        }
        if acked_before != self.sampler.total_acked
            && (!ev.max_bw_app_limited || ev.max_bw > self.max_bw.best())
        {
            self.max_bw.update(ev.max_bw, self.round);
        }
        if let Some(rtt) = ev.rtt {
            min_rtt_expired = self.update_min_rtt(now, rtt);
        }
        let bytes_lost = self.sampler.total_lost - lost_before;
        if !lost.is_empty() {
            self.loss_events_in_round += 1;
            self.bytes_lost_in_round += bytes_lost;
        }
        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle(now, prior, !lost.is_empty());
        }
        if round_start && !self.full_bw {
            self.check_full_bw(&ev.last_state);
        }
        self.maybe_exit_startup_or_drain(now);
        self.maybe_probe_rtt(now, round_start, min_rtt_expired);
        let bytes_acked = self.sampler.total_acked - acked_before;
        self.calc_pacing_rate();
        self.calc_cwnd(bytes_acked);
        self.calc_recovery_window(bytes_acked, bytes_lost);
        let least = match acked.last() {
            Some(&(pn, _)) => pn.saturating_sub(2),
            None => lost.last().map(|l| l.0 + 1).unwrap_or(0),
        };
        self.sampler.map.remove_up_to(least);
        if round_start {
            self.loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
    }

    fn update_round(&mut self, last_acked: u64) -> bool {
        if self.round_end.map(|e| last_acked > e).unwrap_or(true) {
            self.round += 1;
            self.round_end = self.last_sent;
            return true;
        }
        false
    }

    fn update_min_rtt(&mut self, now: Instant, sample: Duration) -> bool {
        let expired = self.min_rtt.is_some() && now > self.min_rtt_at + MIN_RTT_EXPIRY;
        if expired || self.min_rtt.map(|m| sample < m).unwrap_or(true) {
            self.min_rtt = Some(sample);
            self.min_rtt_at = now;
        }
        expired
    }

    fn enter_startup(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = HIGH_GAIN;
        self.cwnd_gain = HIGH_CWND_GAIN;
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = CWND_GAIN;
        // Random start in {0, 2..7}: offset 1 would put the drain phase
        // before the probe phase.
        let mut c = util::random::<1>()[0] as usize % (PACING_GAIN.len() - 1);
        if c >= 1 {
            c += 1;
        }
        self.cycle = c;
        self.cycle_start = now;
        self.pacing_gain = PACING_GAIN[c];
    }

    fn update_gain_cycle(&mut self, now: Instant, prior: u64, losses: bool) {
        let mut advance = now > self.cycle_start + self.min_rtt();
        if self.pacing_gain > 1.0 && !losses && prior < self.target_cwnd(self.pacing_gain) {
            advance = false;
        }
        if self.pacing_gain < 1.0 && self.in_flight <= self.target_cwnd(1.0) {
            advance = true;
        }
        if advance {
            self.cycle = (self.cycle + 1) % PACING_GAIN.len();
            self.cycle_start = now;
            self.pacing_gain = PACING_GAIN[self.cycle];
        }
    }

    fn check_full_bw(&mut self, last: &SendTimeState) {
        if self.last_sample_app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * STARTUP_GROWTH_TARGET) as u64;
        if self.bandwidth() >= target {
            self.bw_at_last_round = self.bandwidth();
            self.rounds_without_growth = 0;
            return;
        }
        self.rounds_without_growth += 1;
        if self.rounds_without_growth >= STARTUP_ROUNDS_WITHOUT_GROWTH
            || self.exit_startup_on_loss(last)
        {
            self.full_bw = true;
        }
    }

    fn exit_startup_on_loss(&self, last: &SendTimeState) -> bool {
        if self.loss_events_in_round < STARTUP_FULL_LOSS_COUNT || !last.valid {
            return false;
        }
        last.in_flight > 0
            && self.bytes_lost_in_round > 0
            && self.bytes_lost_in_round as f64 > last.in_flight as f64 * LOSS_THRESHOLD
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant) {
        if self.mode == Mode::Startup && self.full_bw {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / HIGH_GAIN;
            self.cwnd_gain = HIGH_CWND_GAIN;
        }
        if self.mode == Mode::Drain && self.in_flight <= self.target_cwnd(1.0) {
            self.enter_probe_bw(now);
        }
    }

    fn maybe_probe_rtt(&mut self, now: Instant, round_start: bool, expired: bool) {
        if expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            match self.exit_probe_rtt_at {
                None => {
                    if self.in_flight < self.min_cwnd + MAX_DATAGRAM as u64 {
                        self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                        self.probe_rtt_round_passed = false;
                    }
                }
                Some(at) => {
                    if round_start {
                        self.probe_rtt_round_passed = true;
                    }
                    if now >= at && self.probe_rtt_round_passed {
                        self.min_rtt_at = now;
                        if !self.full_bw {
                            self.enter_startup();
                        } else {
                            self.enter_probe_bw(now);
                        }
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_recovery(&mut self, last_acked: u64, losses: bool, round_start: bool) {
        if !self.full_bw {
            return;
        }
        if losses {
            self.end_recovery_at = self.last_sent;
        }
        match self.recovery {
            Recovery::None => {
                if losses {
                    self.recovery = Recovery::Conservation;
                    self.recovery_window = 0;
                    self.round_end = self.last_sent;
                }
            }
            Recovery::Conservation | Recovery::Growth => {
                if self.recovery == Recovery::Conservation && round_start {
                    self.recovery = Recovery::Growth;
                }
                if !losses && self.end_recovery_at.map(|e| last_acked > e).unwrap_or(true) {
                    self.recovery = Recovery::None;
                }
            }
        }
    }

    fn calc_pacing_rate(&mut self) {
        if self.bandwidth() == 0 {
            return;
        }
        let target = (self.pacing_gain * self.bandwidth() as f64) as u64;
        if self.full_bw {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0 {
            if let Some(m) = self.stats_min_rtt {
                self.pacing_rate = bw_from_delta(self.initial_cwnd, m);
                return;
            }
        }
        // Never lower the pacing rate in STARTUP.
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn calc_cwnd(&mut self, bytes_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self.target_cwnd(self.cwnd_gain);
        if self.full_bw {
            target += self.sampler.height.filter.best();
        }
        if self.full_bw {
            self.cwnd = target.min(self.cwnd + bytes_acked);
        } else if self.cwnd < target || self.sampler.total_acked < self.initial_cwnd {
            self.cwnd += bytes_acked;
        }
        self.cwnd = self.cwnd.clamp(self.min_cwnd, self.max_cwnd);
    }

    fn calc_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if self.recovery == Recovery::None {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = (self.in_flight + bytes_acked).max(self.min_cwnd);
            return;
        }
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            self.recovery_window = MAX_DATAGRAM as u64;
        }
        if self.recovery == Recovery::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.in_flight + bytes_acked)
            .max(self.min_cwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed-rate bottleneck: `rate` bytes/s, `rtt` round trip, the sender
    /// keeps the window full. Returns the BBR state after `secs` seconds.
    fn simulate(rate: u64, rtt: Duration, secs: u64, loss_every: u64) -> Bbr {
        let t0 = Instant::now();
        let mut b = Bbr::new(t0);
        let mut now = t0;
        let mut pn = 0u64;
        let mut in_flight = 0usize;
        // (pn, size, delivered_at)
        let mut pipe: VecDeque<(u64, usize, Instant)> = VecDeque::new();
        let mut link_free = t0;
        let step = Duration::from_millis(1);
        let end = t0 + Duration::from_secs(secs);
        let mut next_send = t0;
        while now < end {
            // Send while the window and pacer allow.
            while in_flight + MAX_DATAGRAM <= b.cwnd() && next_send <= now {
                b.on_sent(now, in_flight, pn, MAX_DATAGRAM, true);
                in_flight += MAX_DATAGRAM;
                let tx = Duration::from_nanos(MAX_DATAGRAM as u64 * 1_000_000_000 / rate);
                link_free = link_free.max(now) + tx;
                pipe.push_back((pn, MAX_DATAGRAM, link_free + rtt));
                pn += 1;
                let gap =
                    Duration::from_nanos(MAX_DATAGRAM as u64 * 1_000_000_000 / b.pacing_rate());
                next_send = next_send.max(now - Duration::from_millis(2)) + gap;
            }
            let mut acked = Vec::new();
            let mut lost = Vec::new();
            while let Some(&(p, sz, at)) = pipe.front() {
                if at > now {
                    break;
                }
                pipe.pop_front();
                if loss_every > 0 && p % loss_every == 7 {
                    lost.push((p, sz as u64));
                } else {
                    acked.push((p, sz as u64));
                }
            }
            if !acked.is_empty() || !lost.is_empty() {
                let prior = in_flight;
                in_flight -= (acked.len() + lost.len()) * MAX_DATAGRAM;
                b.on_congestion_event(prior, now, &acked, &lost, Some(rtt));
            }
            now += step;
        }
        b
    }

    #[test]
    fn converges_to_the_bottleneck_rate() {
        let rate = 2_500_000; // 20 Mbit/s
        let b = simulate(rate, Duration::from_millis(100), 8, 0);
        assert_eq!(b.mode, Mode::ProbeBw);
        let bw = b.bandwidth();
        assert!(bw > rate * 8 / 10 && bw < rate * 12 / 10, "bw {bw}");
        // cwnd ~ 2 x BDP (+ ack height).
        let bdp = rate / 10;
        assert!(
            b.cwnd() as u64 >= bdp && (b.cwnd() as u64) < bdp * 4,
            "cwnd {}",
            b.cwnd()
        );
    }

    #[test]
    fn random_loss_does_not_collapse_the_rate() {
        let rate = 2_500_000;
        let b = simulate(rate, Duration::from_millis(100), 8, 20);
        let bw = b.bandwidth();
        assert!(bw > rate / 2, "bw {bw} under 5% loss");
        assert!(b.pacing_rate() >= MIN_BPS);
    }

    #[test]
    fn windowed_max_expires_old_samples() {
        let mut f = MaxFilter::new(10);
        f.update(100, 1);
        f.update(50, 5);
        assert_eq!(f.best(), 100);
        for t in 6..20 {
            f.update(50, t);
        }
        assert_eq!(f.best(), 50);
    }

    #[test]
    fn starts_with_initial_window_and_min_pacing() {
        let b = Bbr::new(Instant::now());
        assert_eq!(b.cwnd(), INITIAL_CWND_PACKETS * MAX_DATAGRAM);
        assert!(b.pacing_rate() >= MIN_BPS);
    }
}
