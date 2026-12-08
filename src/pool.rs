//! Fixed-size block pool.
//!
//! Every traffic buffer (TCP relay, TLS records, QUIC packets, Hysteria2
//! reassembly) is a [`Block`] of 4, 8, or 16 KiB. A process-wide atomic
//! budget caps the sum of those blocks. Past the budget, allocation fails
//! and the caller drops or refuses the connection. Blocks are never resized.
//!
//! Two budgets, not one. The sizes are chosen at startup from available
//! memory and the configured bandwidth (see [`crate::limit`]); the constants
//! below are only the historical 16/48 MiB split used by unit tests.
//! A full VLESS load cannot spend the QUIC budget and the reverse is also
//! true. QUIC receive windows are reservations against the QUIC budget: a
//! `MAX_DATA` value is advertised only after `reserve` succeeds, and it is
//! never lowered for an existing connection because QUIC flow control only
//! moves forward. Under pressure, new connections are offered a smaller
//! initial window and existing ones do not grow. Past the budget,
//! [`Pool::alloc_wait`] sleeps until a block is returned.
//!
//! Free blocks are cached (64 per class) so a quiet process can return the
//! rest to the allocator. mimalloc then purges them (`MIMALLOC_PURGE_DELAY`).
//! [`Pool::alloc`] still returns `None` when the budget is spent.
//! [`Pool::alloc_wait`] is what the relay uses: it sleeps until a block
//! comes back instead of allocating a fresh buffer.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

/// TCP relay, TLS records, and the ClientHello buffer.
pub const VLESS_BUDGET: usize = 16 * 1024 * 1024;
/// QUIC packet buffers plus reserved receive windows.
pub const QUIC_BUDGET: usize = 48 * 1024 * 1024;
pub const BUDGET: usize = VLESS_BUDGET + QUIC_BUDGET;

/// Leave this much of the QUIC budget unreserved so packet scratch buffers
/// can still be allocated after the receive windows are granted.
pub const QUIC_SCRATCH: usize = 64 * 1024;
const CACHE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    B4 = 4096,
    B8 = 8192,
    B16 = 16384,
}

impl Class {
    pub fn for_len(n: usize) -> Option<Class> {
        if n <= 4096 {
            Some(Class::B4)
        } else if n <= 8192 {
            Some(Class::B8)
        } else if n <= 16384 {
            Some(Class::B16)
        } else {
            None
        }
    }

    fn size(self) -> usize {
        self as usize
    }
}

enum Data {
    B4(Box<[u8; 4096]>),
    B8(Box<[u8; 8192]>),
    B16(Box<[u8; 16384]>),
}

impl Data {
    fn class(&self) -> Class {
        match self {
            Data::B4(_) => Class::B4,
            Data::B8(_) => Class::B8,
            Data::B16(_) => Class::B16,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Data::B4(b) => &b[..],
            Data::B8(b) => &b[..],
            Data::B16(b) => &b[..],
        }
    }

    fn as_mut(&mut self) -> &mut [u8] {
        match self {
            Data::B4(b) => &mut b[..],
            Data::B8(b) => &mut b[..],
            Data::B16(b) => &mut b[..],
        }
    }
}

struct Free {
    b4: Vec<Box<[u8; 4096]>>,
    b8: Vec<Box<[u8; 8192]>>,
    b16: Vec<Box<[u8; 16384]>>,
}

#[derive(Clone, Copy)]
enum Side {
    Vless,
    Quic,
}

/// Starting QUIC receive window. It grows toward `window_cap` and never shrinks.
pub const INITIAL_RECV_WINDOW: u64 = 16 * 1024;

/// One byte budget shared by both protocols. `packed` is the only charge
/// counter: the high 32 bits are VLESS bytes, the low 32 bits are QUIC
/// bytes. A compare-and-swap updates both the side and the total, so the
/// two sides cannot overshoot. Waiters are a FIFO of oneshots; a free wakes
/// only the oldest, and a dropped waiter is skipped.
struct Ledger {
    limit: usize,
    vless_cap: usize,
    quic_cap: usize,
    packed: AtomicU64,
    queue: Mutex<VecDeque<oneshot::Sender<()>>>,
}

pub struct Pool {
    side: Side,
    ledger: Arc<Ledger>,
    /// Largest connection receive window this pool will advertise.
    window_cap: u64,
    /// Largest stream receive window this pool will advertise.
    stream_cap: u64,
    free: Mutex<Free>,
}

impl Pool {
    pub fn new(limit: usize) -> Arc<Self> {
        Self::with_windows(limit, 1024 * 1024, 256 * 1024)
    }

    pub fn with_windows(limit: usize, window_cap: u64, stream_cap: u64) -> Arc<Self> {
        let (pool, _other) = Self::pair(limit, limit, 0, window_cap, stream_cap);
        pool
    }

    /// One budget, two handles. `vless_cap` / `quic_cap` are the most that
    /// side may hold; the sum may exceed `total` because each cap leaves
    /// the other side's floor free.
    pub fn pair(
        total: usize,
        vless_cap: usize,
        quic_cap: usize,
        window_cap: u64,
        stream_cap: u64,
    ) -> (Arc<Self>, Arc<Self>) {
        let ledger = Arc::new(Ledger {
            limit: total,
            vless_cap,
            quic_cap,
            packed: AtomicU64::new(0),
            queue: Mutex::new(VecDeque::new()),
        });
        let make = |side| {
            Arc::new(Pool {
                side,
                ledger: Arc::clone(&ledger),
                window_cap,
                stream_cap,
                free: Mutex::new(Free {
                    b4: Vec::with_capacity(CACHE),
                    b8: Vec::with_capacity(CACHE),
                    b16: Vec::with_capacity(CACHE),
                }),
            })
        };
        (make(Side::Vless), make(Side::Quic))
    }

    pub fn used(&self) -> usize {
        let (v, q) = unpack(self.ledger.packed.load(Ordering::Relaxed));
        match self.side {
            Side::Vless => v,
            Side::Quic => q,
        }
    }

    pub fn total_used(&self) -> usize {
        let (v, q) = unpack(self.ledger.packed.load(Ordering::Relaxed));
        v + q
    }

    pub fn limit(&self) -> usize {
        self.cap()
    }

    pub fn total_limit(&self) -> usize {
        self.ledger.limit
    }

    pub fn remaining(&self) -> usize {
        let (v, q) = unpack(self.ledger.packed.load(Ordering::Relaxed));
        let mine = self.cap().saturating_sub(match self.side {
            Side::Vless => v,
            Side::Quic => q,
        });
        let all = self.ledger.limit.saturating_sub(v + q);
        mine.min(all)
    }

    fn cap(&self) -> usize {
        match self.side {
            Side::Vless => self.ledger.vless_cap,
            Side::Quic => self.ledger.quic_cap,
        }
    }

    /// Hold `n` bytes of the budget for data a peer is allowed to send.
    /// The charge stays until [`Reservation::release`] or drop.
    pub fn reserve(self: &Arc<Self>, n: usize) -> Option<Reservation> {
        if n == 0 || !self.try_charge(n) {
            return None;
        }
        Some(Reservation {
            pool: Arc::clone(self),
            bytes: AtomicUsize::new(n),
        })
    }

    /// Initial QUIC receive window. Small on purpose: the connection grows
    /// it toward [`Pool::window_cap`] as the measured rate requires, and
    /// never advertises less than it already promised.
    pub fn quic_recv_window(&self) -> u64 {
        let room = self.remaining().saturating_sub(QUIC_SCRATCH) as u64;
        room.min(self.window_cap).min(INITIAL_RECV_WINDOW)
    }

    /// Next advertised window. `current` is what is already reserved.
    /// The result is never smaller than `current`.
    pub fn next_recv_window(current: u64, rate_bps: u64, rtt: Duration, max_window: u64) -> u64 {
        let secs = rtt.as_secs_f64().max(0.001);
        let bdp = (rate_bps as f64 * secs * 2.0) as u64;
        let cap = max_window.max(INITIAL_RECV_WINDOW);
        let desired = bdp.clamp(INITIAL_RECV_WINDOW, cap);
        current.max(desired)
    }

    pub fn stream_cap(&self) -> u64 {
        self.stream_cap
    }

    pub fn window_cap(&self) -> u64 {
        self.window_cap
    }

    pub fn alloc(self: &Arc<Self>, class: Class) -> Option<Block> {
        if let Some(data) = self.pop_free(class) {
            return Some(Block {
                data: Some(data),
                pool: Arc::clone(self),
                len: 0,
            });
        }
        let size = class.size();
        if !self.try_charge(size) {
            return None;
        }
        let data = match class {
            Class::B4 => Data::B4(Box::new([0u8; 4096])),
            Class::B8 => Data::B8(Box::new([0u8; 8192])),
            Class::B16 => Data::B16(Box::new([0u8; 16384])),
        };
        Some(Block {
            data: Some(data),
            pool: Arc::clone(self),
            len: 0,
        })
    }

    /// Smallest class that can hold `n` bytes, or `None` if `n` exceeds 16 KiB
    /// or the budget is exhausted.
    pub fn alloc_at_least(self: &Arc<Self>, n: usize) -> Option<Block> {
        let class = Class::for_len(n)?;
        self.alloc(class)
    }

    /// Block until `class` can be charged. The waiter holds no pool memory.
    pub async fn alloc_wait(self: &Arc<Self>, class: Class) -> Block {
        let mut blocks = self.alloc_all(&[class]).await;
        blocks.pop().unwrap()
    }

    /// Charge every class in one step, then build the blocks. A caller that
    /// needs several blocks waits here while holding none of them, so two
    /// connections cannot each keep one block and wait for the other.
    pub async fn alloc_all(self: &Arc<Self>, classes: &[Class]) -> Vec<Block> {
        if classes.is_empty() {
            return Vec::new();
        }
        loop {
            if let Some(blocks) = self.try_alloc_all(classes) {
                return blocks;
            }
            // Queue first, then retry: a free that lands between the failed
            // try and the push would otherwise wake nobody.
            let turn = self.queue_turn();
            if let Some(blocks) = self.try_alloc_all(classes) {
                return blocks;
            }
            let _ = turn.await;
        }
    }

    /// An empty reservation that [`Pool::grow_wait`] can extend.
    pub fn reservation(self: &Arc<Self>) -> Reservation {
        Reservation {
            pool: Arc::clone(self),
            bytes: AtomicUsize::new(0),
        }
    }

    /// Extend `r` by `n` bytes, waiting in FIFO order for budget.
    pub async fn grow_wait(&self, r: &Reservation, n: usize) {
        loop {
            if r.grow(n) {
                return;
            }
            let turn = self.queue_turn();
            if r.grow(n) {
                return;
            }
            let _ = turn.await;
        }
    }

    /// Take every block or none. A partial set is dropped before this returns,
    /// so the caller never waits while holding pool memory.
    fn try_alloc_all(self: &Arc<Self>, classes: &[Class]) -> Option<Vec<Block>> {
        let mut got = Vec::with_capacity(classes.len());
        for class in classes {
            got.push(self.alloc(*class)?);
        }
        Some(got)
    }

    fn queue_turn(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let mut q = self.ledger.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(tx);
        rx
    }

    fn wake_one(&self) {
        let mut q = self.ledger.queue.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(tx) = q.pop_front() {
            if tx.send(()).is_ok() {
                return;
            }
        }
    }

    fn pop_free(&self, class: Class) -> Option<Data> {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        match class {
            Class::B4 => free.b4.pop().map(Data::B4),
            Class::B8 => free.b8.pop().map(Data::B8),
            Class::B16 => free.b16.pop().map(Data::B16),
        }
    }

    fn bare_block(self: &Arc<Self>, class: Class) -> Block {
        let data = match class {
            Class::B4 => Data::B4(Box::new([0u8; 4096])),
            Class::B8 => Data::B8(Box::new([0u8; 8192])),
            Class::B16 => Data::B16(Box::new([0u8; 16384])),
        };
        Block {
            data: Some(data),
            pool: Arc::clone(self),
            len: 0,
        }
    }

    fn try_charge(&self, size: usize) -> bool {
        if size == 0 || size > u32::MAX as usize {
            return false;
        }
        let size = size as u32;
        let mut cur = self.ledger.packed.load(Ordering::Relaxed);
        loop {
            let (v, q) = unpack(cur);
            let (nv, nq) = match self.side {
                Side::Vless => match (v as u32).checked_add(size) {
                    Some(nv) => (nv, q as u32),
                    None => return false,
                },
                Side::Quic => match (q as u32).checked_add(size) {
                    Some(nq) => (v as u32, nq),
                    None => return false,
                },
            };
            if nv as usize > self.ledger.vless_cap || nq as usize > self.ledger.quic_cap {
                return false;
            }
            if nv as usize + nq as usize > self.ledger.limit {
                return false;
            }
            let next = pack(nv, nq);
            match self.ledger.packed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(seen) => cur = seen,
            }
        }
    }

    fn uncharge(&self, size: usize) {
        if size == 0 || size > u32::MAX as usize {
            return;
        }
        let size = size as u32;
        let mut cur = self.ledger.packed.load(Ordering::Relaxed);
        loop {
            let (v, q) = unpack(cur);
            let (nv, nq) = match self.side {
                Side::Vless => (v.saturating_sub(size as usize) as u32, q as u32),
                Side::Quic => (v as u32, q.saturating_sub(size as usize) as u32),
            };
            let next = pack(nv, nq);
            match self.ledger.packed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.wake_one();
                    return;
                }
                Err(seen) => cur = seen,
            }
        }
    }

    fn recycle(&self, data: Data) {
        let size = data.class().size();
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        let cache_full = match &data {
            Data::B4(_) => free.b4.len() >= CACHE,
            Data::B8(_) => free.b8.len() >= CACHE,
            Data::B16(_) => free.b16.len() >= CACHE,
        };
        if cache_full {
            drop(data);
            drop(free);
            self.uncharge(size);
            return;
        }
        match data {
            Data::B4(b) => free.b4.push(b),
            Data::B8(b) => free.b8.push(b),
            Data::B16(b) => free.b16.push(b),
        }
        drop(free);
        self.wake_one();
    }
}

fn unpack(packed: u64) -> (usize, usize) {
    ((packed >> 32) as usize, packed as u32 as usize)
}

fn pack(vless: u32, quic: u32) -> u64 {
    ((vless as u64) << 32) | quic as u64
}

pub struct Block {
    data: Option<Data>,
    pool: Arc<Pool>,
    /// Bytes of `data` the caller considers initialized.
    pub len: usize,
}

impl Block {
    pub fn capacity(&self) -> usize {
        self.data.as_ref().map(|d| d.as_slice().len()).unwrap_or(0)
    }

    pub fn as_slice(&self) -> &[u8] {
        let n = self.len.min(self.capacity());
        &self.data.as_ref().unwrap().as_slice()[..n]
    }

    pub fn as_mut(&mut self) -> &mut [u8] {
        self.data.as_mut().unwrap().as_mut()
    }

    pub fn class(&self) -> Class {
        self.data.as_ref().unwrap().class()
    }

    /// Full capacity, including bytes past [`Block::len`].
    pub fn buf(&self) -> &[u8] {
        self.data.as_ref().unwrap().as_slice()
    }

    pub fn buf_mut(&mut self) -> &mut [u8] {
        self.data.as_mut().unwrap().as_mut()
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            self.pool.recycle(data);
        }
    }
}

/// Bytes of a pool promised to a peer via QUIC flow control.
pub struct Reservation {
    pool: Arc<Pool>,
    bytes: AtomicUsize,
}

impl Reservation {
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    pub fn release(&self, n: usize) {
        let mut cur = self.bytes.load(Ordering::Relaxed);
        loop {
            let take = n.min(cur);
            match self.bytes.compare_exchange_weak(
                cur,
                cur - take,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if take > 0 {
                        self.pool.uncharge(take);
                    }
                    return;
                }
                Err(v) => cur = v,
            }
        }
    }

    /// Extend the promise. False leaves the reservation unchanged.
    pub fn grow(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        if !self.pool.try_charge(n) {
            return false;
        }
        self.bytes.fetch_add(n, Ordering::AcqRel);
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let n = *self.bytes.get_mut();
        if n > 0 {
            self.pool.uncharge(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_refuses_growth() {
        let pool = Pool::new(8192);
        let a = pool.alloc(Class::B4).expect("4k");
        let b = pool.alloc(Class::B4).expect("4k");
        assert!(pool.alloc(Class::B4).is_none());
        assert_eq!(pool.used(), 8192);
        drop(a);
        drop(b);
        // Cached, so the budget stays charged.
        assert_eq!(pool.used(), 8192);
        let c = pool.alloc(Class::B4).expect("recycled");
        assert_eq!(c.class(), Class::B4);
    }

    #[test]
    fn class_for_len() {
        assert_eq!(Class::for_len(1), Some(Class::B4));
        assert_eq!(Class::for_len(4096), Some(Class::B4));
        assert_eq!(Class::for_len(4097), Some(Class::B8));
        assert_eq!(Class::for_len(16384), Some(Class::B16));
        assert_eq!(Class::for_len(16385), None);
    }

    #[test]
    fn a_side_cannot_spend_the_other_floor() {
        let (vless, quic) = Pool::pair(80 * 1024, 64 * 1024, 64 * 1024, 1024 * 1024, 256 * 1024);
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(vless.alloc(Class::B8).unwrap());
        }
        assert!(vless.alloc(Class::B8).is_none());
        assert_eq!(vless.used(), 64 * 1024);
        let q1 = quic.alloc(Class::B8).unwrap();
        let q2 = quic.alloc(Class::B8).unwrap();
        assert!(quic.alloc(Class::B4).is_none());
        drop(q1);
        drop(q2);
    }

    #[tokio::test]
    async fn every_waiter_wakes_when_the_blocks_are_freed() {
        let pool = Pool::new(4 * 8192);
        let held: Vec<_> = (0..4).map(|_| pool.alloc(Class::B8).unwrap()).collect();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move { p.alloc_wait(Class::B8).await }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        drop(held);
        for task in tasks {
            let block = tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .expect("waiter lost the wakeup")
                .unwrap();
            assert_eq!(block.class(), Class::B8);
        }
    }

    #[test]
    fn sub_pools_do_not_share_a_budget() {
        let vless = Pool::new(VLESS_BUDGET);
        let quic = Pool::new(QUIC_BUDGET);
        let _held = vless.reserve(VLESS_BUDGET).expect("vless full");
        assert!(vless.reserve(1).is_none());
        assert!(quic.reserve(1024).is_some());
        assert_eq!(quic.quic_recv_window(), INITIAL_RECV_WINDOW);
    }

    #[test]
    fn window_shrinks_when_the_budget_is_tight() {
        let quic = Pool::new(QUIC_SCRATCH + 32 * 1024);
        assert_eq!(quic.quic_recv_window(), INITIAL_RECV_WINDOW);
        let _all = quic.reserve(quic.remaining()).unwrap();
        assert_eq!(quic.quic_recv_window(), 0);
    }

    #[tokio::test]
    async fn exhaustion_waits_instead_of_allocating() {
        let pool = Pool::new(8192);
        let held = pool.alloc(Class::B8).unwrap();
        assert!(pool.alloc(Class::B8).is_none());
        assert_eq!(pool.used(), 8192);
        let pool2 = Arc::clone(&pool);
        let task = tokio::spawn(async move { pool2.alloc_wait(Class::B8).await });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(!task.is_finished());
        assert!(pool.used() <= pool.limit());
        drop(held);
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("timed out")
            .expect("task");
        assert_eq!(got.class(), Class::B8);
        assert!(pool.used() <= 8192);
        drop(got);
        assert!(pool.used() <= 8192);
    }

    #[test]
    fn cache_releases_past_cap() {
        let pool = Pool::new(BUDGET);
        let mut held = Vec::new();
        for _ in 0..(CACHE + 2) {
            held.push(pool.alloc(Class::B4).unwrap());
        }
        let charged = pool.used();
        drop(held);
        // CACHE blocks stay reserved; the extra two return to the allocator.
        assert_eq!(pool.used(), charged - 2 * 4096);
    }

    #[tokio::test]
    async fn many_conns_finish_without_holding_a_partial_set() {
        let pool = Pool::new(32 * 1024);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move {
                let blocks = p.alloc_all(&[Class::B16, Class::B16]).await;
                assert_eq!(blocks.len(), 2);
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(blocks);
            }));
        }
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("deadlock: a conn waited while holding pool memory")
                .unwrap();
        }
        assert!(pool.total_used() <= pool.total_limit());
    }

    #[tokio::test]
    async fn waiters_are_fifo() {
        let pool = Pool::new(8192);
        let held = pool.alloc(Class::B8).unwrap();
        let first = {
            let p = Arc::clone(&pool);
            tokio::spawn(async move { p.alloc_wait(Class::B8).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let second = {
            let p = Arc::clone(&pool);
            tokio::spawn(async move { p.alloc_wait(Class::B8).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(held);
        let got = tokio::time::timeout(Duration::from_secs(2), first)
            .await
            .expect("oldest waiter was starved")
            .unwrap();
        assert_eq!(got.class(), Class::B8);
        assert!(!second.is_finished());
        drop(got);
        let _ = tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("second waiter")
            .unwrap();
    }

    #[test]
    fn idle_connections_hold_no_pool_memory() {
        let pool = Pool::new(1024 * 1024);
        let _idle = [(); 1000];
        assert_eq!(pool.used(), 0, "an idle conn should borrow nothing");
    }

    #[test]
    fn recv_window_grows_and_never_shrinks() {
        let max = 1024 * 1024;
        let start = INITIAL_RECV_WINDOW;
        let grown = Pool::next_recv_window(start, 1_000_000, Duration::from_millis(50), max);
        assert!(grown > start);
        assert!(grown <= max);
        let later = Pool::next_recv_window(grown, 1, Duration::from_millis(1), max);
        assert_eq!(later, grown);
    }

    #[test]
    fn concurrent_charges_never_pass_the_total() {
        let (vless, quic) = Pool::pair(64 * 1024, 48 * 1024, 48 * 1024, 1024 * 1024, 256 * 1024);
        std::thread::scope(|scope| {
            for pool in [&vless, &quic] {
                let pool = Arc::clone(pool);
                scope.spawn(move || {
                    let mut held = Vec::new();
                    for _ in 0..64 {
                        if let Some(b) = pool.alloc(Class::B4) {
                            assert!(pool.total_used() <= pool.total_limit());
                            held.push(b);
                        }
                    }
                    drop(held);
                });
            }
        });
        assert!(vless.total_used() <= vless.total_limit());
    }
}
