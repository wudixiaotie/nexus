//! Process-wide bandwidth cap.
//!
//! `down` is bytes per second from nexus out to clients (egress). `up` is
//! bytes per second from clients into nexus (ingress). The token bucket is
//! the total. A flow is counted in the fair share only while it is trying to
//! send, so an idle, finished, or pool-blocked connection does not keep a
//! slice it is not using. The share is read again on every chunk, and a
//! pacing sleep is capped at 5 ms, so a deadline computed while many flows
//! were active does not keep the last flow slow after the others leave.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct TokenBucket {
    rate: f64,
    burst: f64,
    state: Mutex<BucketState>,
}

struct BucketState {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate: u64) -> Self {
        let rate = rate as f64;
        let burst = (rate * 0.05).max(8.0 * 1024.0);
        TokenBucket {
            rate,
            burst,
            state: Mutex::new(BucketState {
                // Start full. A 16 KiB ceiling made every flow queue behind
                // the same empty bucket at the beginning of a transfer.
                tokens: burst,
                last: Instant::now(),
            }),
        }
    }

    /// Tokens available at `now`, after refill, without taking any.
    pub fn can_fit_at(&self, n: usize, now: Instant) -> bool {
        if n == 0 {
            return true;
        }
        if self.rate <= 0.0 {
            return false;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dt = now.saturating_duration_since(st.last).as_secs_f64();
        let tokens = (st.tokens + dt * self.rate).min(self.burst);
        tokens >= n as f64
    }

    pub fn try_take_at(&self, n: usize, now: Instant) -> bool {
        if n == 0 {
            return true;
        }
        if self.rate <= 0.0 {
            return false;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dt = now.saturating_duration_since(st.last).as_secs_f64();
        st.last = now;
        st.tokens = (st.tokens + dt * self.rate).min(self.burst);
        if st.tokens < n as f64 {
            return false;
        }
        st.tokens -= n as f64;
        true
    }

    pub fn try_take(&self, n: usize) -> bool {
        self.try_take_at(n, Instant::now())
    }

    pub async fn take(&self, n: usize) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(4096);
            loop {
                if self.try_take(chunk) {
                    break;
                }
                let wait = ((chunk as f64) / self.rate.max(1.0)).clamp(0.001, 0.02);
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
            }
            left -= chunk;
        }
    }
}

/// Per-connection pacer. Not shared across tasks.
///
/// Same shape as quic-go's pacer: the budget is `budget_at_last_send` plus
/// bandwidth times the time since a packet was actually sent. Asking whether
/// a send is allowed does not move that clock, and [`Pacer::time_until_send`]
/// is the deadline the connection loop arms.
#[derive(Clone)]
pub struct Pacer {
    budget_at_last_send: f64,
    last_sent: Option<Instant>,
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pacer {
    pub fn new() -> Self {
        Pacer {
            budget_at_last_send: 0.0,
            last_sent: None,
        }
    }

    fn burst(rate: f64) -> f64 {
        // quic-go allows about 10 datagrams, and at least a short interval of bandwidth.
        (rate * 0.01).max(10.0 * 1200.0)
    }

    /// Bytes that may be sent at `now`. Does not move the clock.
    pub fn budget(&self, rate: u64, now: Instant) -> f64 {
        let rate = rate as f64;
        let burst = Self::burst(rate);
        let Some(last) = self.last_sent else {
            return burst;
        };
        let added = now.saturating_duration_since(last).as_secs_f64() * rate;
        (self.budget_at_last_send + added).min(burst)
    }

    pub fn can_send(&self, rate: u64, n: usize, now: Instant) -> bool {
        n == 0 || rate == 0 || self.budget(rate, now) >= n as f64
    }

    /// Record that `n` bytes were actually handed to the socket.
    pub fn on_sent(&mut self, rate: u64, n: usize, now: Instant) {
        if n == 0 {
            return;
        }
        let left = self.budget(rate, now) - n as f64;
        self.budget_at_last_send = left.max(0.0);
        self.last_sent = Some(now);
    }

    /// When the next `n`-byte packet may go out. `None` means immediately.
    pub fn time_until_send(&self, rate: u64, n: usize, now: Instant) -> Option<Duration> {
        if rate == 0 || self.can_send(rate, n, now) {
            return None;
        }
        let need = n as f64 - self.budget(rate, now);
        // Ceil to a millisecond so the timer does not fire a hair early.
        let ms = ((need / rate as f64) * 1000.0).ceil().clamp(1.0, 1_000.0);
        Some(Duration::from_millis(ms as u64))
    }

    pub fn allow(&mut self, rate: u64, n: usize, now: Instant) -> bool {
        if !self.can_send(rate, n, now) {
            return false;
        }
        self.on_sent(rate, n, now);
        true
    }

    pub fn tokens(&self) -> f64 {
        self.budget_at_last_send
    }

    pub fn refund(&mut self, n: usize) {
        self.budget_at_last_send += n as f64;
    }

    pub async fn take(&mut self, rate: u64, n: usize) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(4096);
            loop {
                let now = Instant::now();
                if self.allow(rate, chunk, now) {
                    break;
                }
                let wait = self
                    .time_until_send(rate, chunk, now)
                    .unwrap_or(Duration::from_millis(1))
                    .min(Duration::from_millis(5));
                tokio::time::sleep(wait).await;
            }
            left -= chunk;
        }
    }

    /// Pace `n` bytes at a share that is re-read every chunk, then wait for
    /// the process-wide bucket. The 5 ms cap is what lets a flow notice that
    /// it is now alone.
    pub async fn take_fair(&mut self, rate_of: impl Fn() -> u64, bucket: &TokenBucket, n: usize) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(4096);
            loop {
                let rate = rate_of();
                let now = Instant::now();
                if bucket.can_fit_at(chunk, now) && self.allow(rate, chunk, now) {
                    let _ = bucket.try_take_at(chunk, now);
                    break;
                }
                let wait = self
                    .time_until_send(rate, chunk, now)
                    .unwrap_or(Duration::from_millis(1))
                    .min(Duration::from_millis(5));
                tokio::time::sleep(wait).await;
            }
            left -= chunk;
        }
    }
}

pub struct Bandwidth {
    up_rate: u64,
    down_rate: u64,
    /// Flows currently trying to move bytes in that direction.
    up_demand: AtomicUsize,
    down_demand: AtomicUsize,
    pub up: TokenBucket,
    pub down: TokenBucket,
}

/// Held while this task has bytes it is trying to send or receive.
pub struct Demand {
    bw: Arc<Bandwidth>,
    down: bool,
}

impl Bandwidth {
    pub fn new(up: u64, down: u64) -> Arc<Self> {
        Arc::new(Bandwidth {
            up_rate: up,
            down_rate: down,
            up_demand: AtomicUsize::new(0),
            down_demand: AtomicUsize::new(0),
            up: TokenBucket::new(up),
            down: TokenBucket::new(down),
        })
    }

    pub fn want_down(self: &Arc<Self>) -> Demand {
        self.down_demand.fetch_add(1, Ordering::AcqRel);
        Demand {
            bw: Arc::clone(self),
            down: true,
        }
    }

    pub fn want_up(self: &Arc<Self>) -> Demand {
        self.up_demand.fetch_add(1, Ordering::AcqRel);
        Demand {
            bw: Arc::clone(self),
            down: false,
        }
    }

    pub fn down_demand(&self) -> usize {
        self.down_demand.load(Ordering::Relaxed)
    }

    /// Bytes/s one flow that is actually sending may use. Idle sessions are
    /// not in the denominator.
    pub fn down_share(&self) -> u64 {
        share(self.down_rate, self.down_demand())
    }

    /// Bytes/s one flow that is actually receiving may use.
    pub fn up_share(&self) -> u64 {
        share(self.up_rate, self.up_demand.load(Ordering::Relaxed))
    }
}

fn share(rate: u64, demand: usize) -> u64 {
    let n = (demand.max(1)) as u64;
    (rate / n).max(1)
}

impl Drop for Demand {
    fn drop(&mut self) {
        let slot = if self.down {
            &self.bw.down_demand
        } else {
            &self.bw.up_demand
        };
        slot.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fair_share_counts_only_flows_that_want_to_send() {
        let bw = Bandwidth::new(1_000_000, 1_000_000);
        // An open session that has not asked for bandwidth gets the full cap
        // when it is the only sender, and nothing is reserved for it before that.
        assert_eq!(bw.down_share(), 1_000_000);
        assert_eq!(bw.down_demand(), 0);
        let a = bw.want_down();
        let b = bw.want_down();
        let c = bw.want_down();
        assert_eq!(bw.down_share(), 1_000_000 / 3);
        assert!(3 * bw.down_share() <= 1_000_000);
        drop(b);
        assert_eq!(bw.down_demand(), 2);
        assert_eq!(bw.down_share(), 500_000);
        drop(a);
        drop(c);
        assert_eq!(bw.down_demand(), 0);
        assert_eq!(bw.down_share(), 1_000_000);
        // Ingress demand is independent of egress demand.
        let _up = bw.want_up();
        assert_eq!(bw.up_share(), 1_000_000);
        assert_eq!(bw.down_share(), 1_000_000);
    }

    #[tokio::test]
    async fn dropping_other_senders_ends_a_long_pacing_sleep() {
        let bw = Bandwidth::new(1_000_000, 1_000_000);
        let mut crowd = Vec::new();
        for _ in 0..99 {
            crowd.push(bw.want_down());
        }
        let sender = bw.want_down();
        assert_eq!(bw.down_share(), 10_000);
        let bw2 = Arc::clone(&bw);
        let task = tokio::spawn(async move {
            let _hold = sender;
            let mut pacer = Pacer::new();
            // At 10 KiB/s this is two seconds if the share stays frozen.
            pacer
                .take_fair(|| bw2.down_share(), &bw2.down, 20_000)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(crowd);
        let started = Instant::now();
        task.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "the last sender kept the share from when 100 flows were active"
        );
    }

    #[test]
    fn token_bucket_respects_a_virtual_clock() {
        let b = TokenBucket::new(1_000);
        let t0 = Instant::now();
        assert!(b.try_take_at(1_000, t0));
        while b.try_take_at(1, t0) {}
        assert!(!b.try_take_at(1, t0));
        let t1 = t0 + Duration::from_millis(500);
        assert!(b.try_take_at(500, t1));
        assert!(!b.try_take_at(1, t1));
        let t2 = t1 + Duration::from_millis(500);
        assert!(b.try_take_at(500, t2));
    }
}
