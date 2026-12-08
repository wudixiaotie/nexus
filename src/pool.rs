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

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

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

/// One byte budget shared by both protocols. Each side has a cap so it
/// cannot spend the other's reserved floor.
struct Ledger {
    limit: usize,
    vless_cap: usize,
    quic_cap: usize,
    vless_used: AtomicUsize,
    quic_used: AtomicUsize,
    notify: Notify,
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
            vless_used: AtomicUsize::new(0),
            quic_used: AtomicUsize::new(0),
            notify: Notify::new(),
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
        self.counter().load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> usize {
        self.cap()
    }

    pub fn total_limit(&self) -> usize {
        self.ledger.limit
    }

    pub fn remaining(&self) -> usize {
        let mine = self.cap().saturating_sub(self.used());
        let all = self
            .ledger
            .limit
            .saturating_sub(self.ledger.vless_used.load(Ordering::Relaxed))
            .saturating_sub(self.ledger.quic_used.load(Ordering::Relaxed));
        mine.min(all)
    }

    fn counter(&self) -> &AtomicUsize {
        match self.side {
            Side::Vless => &self.ledger.vless_used,
            Side::Quic => &self.ledger.quic_used,
        }
    }

    fn other(&self) -> &AtomicUsize {
        match self.side {
            Side::Vless => &self.ledger.quic_used,
            Side::Quic => &self.ledger.vless_used,
        }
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

    /// Initial QUIC receive window. Capped at the derived max and shrunk
    /// when the QUIC budget is tight. Zero means the handshake should be refused.
    pub fn quic_recv_window(&self) -> u64 {
        let room = self.remaining().saturating_sub(QUIC_SCRATCH);
        room.min(self.window_cap as usize) as u64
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

    /// Block until `class` can be charged. Does not allocate outside the pool.
    /// The waiter is registered before the alloc attempt so a recycle that
    /// lands in between cannot be lost.
    pub async fn alloc_wait(self: &Arc<Self>, class: Class) -> Block {
        loop {
            let wait = self.ledger.notify.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            if let Some(b) = self.alloc(class) {
                return b;
            }
            wait.await;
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

    fn try_charge(&self, size: usize) -> bool {
        let mine = self.counter();
        let mut cur = mine.load(Ordering::Relaxed);
        loop {
            let other = self.other().load(Ordering::Relaxed);
            if cur.saturating_add(size) > self.cap() {
                return false;
            }
            if cur.saturating_add(other).saturating_add(size) > self.ledger.limit {
                return false;
            }
            match mine.compare_exchange_weak(cur, cur + size, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    fn uncharge(&self, size: usize) {
        if size > 0 {
            self.counter().fetch_sub(size, Ordering::AcqRel);
            self.ledger.notify.notify_waiters();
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
        self.ledger.notify.notify_waiters();
    }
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
        assert_eq!(quic.quic_recv_window(), 1024 * 1024);
    }

    #[test]
    fn window_shrinks_when_the_budget_is_tight() {
        let quic = Pool::new(QUIC_SCRATCH + 32 * 1024);
        assert_eq!(quic.quic_recv_window(), 32 * 1024);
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
}
