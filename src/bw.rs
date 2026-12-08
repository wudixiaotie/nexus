//! Process-wide bandwidth cap.
//!
//! `down` is bytes per second from nexus out to clients (egress). `up` is
//! bytes per second from clients into nexus (ingress). Every active
//! connection takes an equal share, rounded down so the shares sum to at
//! most the cap. A global token bucket is the hard ceiling on top of that.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
                tokens: burst.min(16.0 * 1024.0),
                last: Instant::now(),
            }),
        }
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
                    .unwrap_or(Duration::from_millis(1));
                tokio::time::sleep(wait).await;
            }
            left -= chunk;
        }
    }
}

pub struct Bandwidth {
    up_rate: u64,
    down_rate: u64,
    active: AtomicUsize,
    gen: AtomicU64,
    pub up: TokenBucket,
    pub down: TokenBucket,
}

pub struct Share {
    bw: Arc<Bandwidth>,
}

impl Bandwidth {
    pub fn new(up: u64, down: u64) -> Arc<Self> {
        Arc::new(Bandwidth {
            up_rate: up,
            down_rate: down,
            active: AtomicUsize::new(0),
            gen: AtomicU64::new(0),
            up: TokenBucket::new(up),
            down: TokenBucket::new(down),
        })
    }

    pub fn join(self: &Arc<Self>) -> Share {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.gen.fetch_add(1, Ordering::AcqRel);
        Share {
            bw: Arc::clone(self),
        }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn generation(&self) -> u64 {
        self.gen.load(Ordering::Relaxed)
    }

    /// Bytes/s this connection may send to its client. Sum of shares ≤ down.
    pub fn down_share(&self) -> u64 {
        share(self.down_rate, self.active())
    }

    /// Bytes/s this connection may receive. Reported as Hysteria-CC-RX.
    pub fn up_share(&self) -> u64 {
        share(self.up_rate, self.active())
    }
}

fn share(rate: u64, active: usize) -> u64 {
    let n = (active.max(1)) as u64;
    (rate / n).max(1)
}

impl Drop for Share {
    fn drop(&mut self) {
        self.bw.active.fetch_sub(1, Ordering::AcqRel);
        self.bw.gen.fetch_add(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fair_share_sums_to_at_most_the_cap() {
        let bw = Bandwidth::new(1_000, 10_000);
        assert_eq!(bw.down_share(), 10_000);
        assert_eq!(bw.up_share(), 1_000);
        let a = bw.join();
        let b = bw.join();
        let c = bw.join();
        let s = bw.down_share();
        assert_eq!(s, 10_000 / 3);
        assert!(3 * s <= 10_000);
        assert_eq!(bw.up_share(), 1_000 / 3);
        drop(b);
        assert_eq!(bw.active(), 2);
        assert_eq!(bw.down_share(), 5_000);
        drop(a);
        drop(c);
        assert_eq!(bw.active(), 0);
        assert_eq!(bw.down_share(), 10_000);
        assert!(bw.generation() >= 6);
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
