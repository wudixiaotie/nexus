//! Process-wide bandwidth cap.
//!
//! `down` is bytes per second from nexus out to clients (egress). `up` is
//! bytes per second from clients into nexus (ingress). The token bucket is
//! the total. A flow is counted in the fair share only while it is trying to
//! send, so an idle, finished, or pool-blocked connection does not keep a
//! slice it is not using. The share is read again on every chunk, and a
//! pacing sleep is capped at 5 ms, so a deadline computed while many flows
//! were active does not keep the last flow slow after the others leave.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

pub struct TokenBucket {
    rate: f64,
    burst: f64,
    state: Mutex<BucketState>,
    /// Waiters for an empty bucket, served first come first served.
    queue: Mutex<VecDeque<u64>>,
    next_id: AtomicU64,
    turn: Notify,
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
            queue: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(0),
            turn: Notify::new(),
        }
    }

    /// How long until `n` tokens are available: the deficit over the rate.
    pub fn time_until(&self, n: usize, now: Instant) -> Duration {
        if self.rate <= 0.0 {
            return Duration::from_millis(50);
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dt = now.saturating_duration_since(st.last).as_secs_f64();
        let tokens = (st.tokens + dt * self.rate).min(self.burst);
        let need = (n as f64).min(self.burst) - tokens;
        if need <= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(need / self.rate)
    }

    /// Wait for `n` tokens behind everyone already waiting (FIFO). The head
    /// of the queue sleeps for exactly its deficit instead of polling.
    pub async fn take_fifo(&self, n: usize) {
        let n = n.min(self.burst as usize).max(1);
        let empty = self
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if empty && self.try_take(n) {
            return;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(id);
        // Leaves the queue on return or cancellation and wakes the next.
        let _ticket = Ticket { bucket: self, id };
        loop {
            let turn = self.turn.notified();
            tokio::pin!(turn);
            turn.as_mut().enable();
            let head = self.queue.lock().unwrap_or_else(|e| e.into_inner()).front() == Some(&id);
            if head {
                let now = Instant::now();
                if self.try_take_at(n, now) {
                    return;
                }
                let wait = self
                    .time_until(n, now)
                    .clamp(Duration::from_millis(1), Duration::from_millis(50));
                tokio::time::sleep(wait).await;
                continue;
            }
            turn.await;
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
            self.take_fifo(chunk).await;
            left -= chunk;
        }
    }
}

struct Ticket<'a> {
    bucket: &'a TokenBucket,
    id: u64,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut q = self.bucket.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = q.iter().position(|&x| x == self.id) {
            q.remove(pos);
        }
        drop(q);
        self.bucket.turn.notify_waiters();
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

    /// Pace `n` bytes at a share that is re-read every chunk, then wait in
    /// line for the process-wide bucket. The flow's own wait is its exact
    /// pacer deficit, capped at 5 ms so a flow notices that it is now alone;
    /// the bucket wait is FIFO and sized from the bucket's deficit, so an
    /// empty bucket no longer means a 1 ms poll per waiter.
    pub async fn take_fair(&mut self, rate_of: impl Fn() -> u64, bucket: &TokenBucket, n: usize) {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(4096);
            loop {
                let rate = rate_of();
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
            bucket.take_fifo(chunk).await;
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

    /// The rate told to a new Hy2 client as Hysteria-CC-RX: a share that
    /// already counts the newcomer, so an idle server does not promise the
    /// whole cap to every client that connects (H15). Uploads are paced
    /// against `up` on the server side regardless.
    pub fn up_share_for_new(&self) -> u64 {
        share(self.up_rate, self.up_demand.load(Ordering::Relaxed) + 1)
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

    #[tokio::test]
    async fn empty_bucket_waiters_are_served_in_arrival_order() {
        let b = Arc::new(TokenBucket::new(100_000));
        // Drain the burst so every waiter has to wait for refill.
        while b.try_take(1000) {}
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..5 {
            let b = Arc::clone(&b);
            let order = Arc::clone(&order);
            tasks.push(tokio::spawn(async move {
                b.take_fifo(2000).await;
                order.lock().unwrap().push(i);
            }));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn a_cancelled_waiter_does_not_block_the_queue() {
        let b = Arc::new(TokenBucket::new(100_000));
        while b.try_take(1000) {}
        let b2 = Arc::clone(&b);
        let first = tokio::spawn(async move { b2.take_fifo(8000).await });
        tokio::time::sleep(Duration::from_millis(2)).await;
        first.abort();
        let _ = first.await;
        let t = Instant::now();
        tokio::time::timeout(Duration::from_millis(500), b.take_fifo(1000))
            .await
            .expect("queue stuck behind a cancelled waiter");
        assert!(t.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn time_until_is_the_deficit_over_the_rate() {
        let b = TokenBucket::new(10_000);
        let t0 = Instant::now();
        while b.try_take_at(100, t0) {}
        let w = b.time_until(1_000, t0);
        assert!(
            w >= Duration::from_millis(90) && w <= Duration::from_millis(101),
            "{w:?}"
        );
    }

    #[test]
    fn cc_rx_for_a_new_client_counts_it_among_the_uploaders() {
        let bw = Bandwidth::new(1_000_000, 1_000_000);
        assert_eq!(bw.up_share_for_new(), 1_000_000);
        let _a = bw.want_up();
        assert_eq!(bw.up_share_for_new(), 500_000);
    }
}
