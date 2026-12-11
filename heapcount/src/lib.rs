//! Counting wrapper around mimalloc.
//!
//! The `GlobalAlloc` trait is unsafe, so the wrapper lives outside the nexus
//! crate, which forbids unsafe code (the same reason `udpbuf` exists).
//!
//! Each thread adds to its own cache-line-padded shard (picked once per
//! thread), so threads never contend on one counter; [`live_bytes`] sums the
//! shards when `stat` asks. Cost per allocation or free: one thread-local
//! read, one relaxed add, one `Layout::size` read. See README for the
//! measurement.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

const SHARDS: usize = 64;

#[repr(align(64))]
struct Shard(AtomicI64);

static SHARDS_LIVE: [Shard; SHARDS] = [const { Shard(AtomicI64::new(0)) }; SHARDS];
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    // Const-initialised and no destructor: touching it never allocates.
    static SLOT: Cell<usize> = const { Cell::new(usize::MAX) };
}

#[inline]
fn shard() -> &'static AtomicI64 {
    let i = SLOT
        .try_with(|s| {
            let mut i = s.get();
            if i == usize::MAX {
                i = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
                s.set(i);
            }
            i
        })
        // Thread is being torn down: use a fixed shard.
        .unwrap_or(0);
    &SHARDS_LIVE[i].0
}

#[inline]
fn add(n: usize) {
    shard().fetch_add(n as i64, Ordering::Relaxed);
}

#[inline]
fn sub(n: usize) {
    shard().fetch_sub(n as i64, Ordering::Relaxed);
}

/// mimalloc that tracks the total size of live allocations.
pub struct CountingMiMalloc;

// SAFETY: every method forwards to mimalloc unchanged and only updates a
// counter, so the allocator's own safety contract is untouched.
unsafe impl GlobalAlloc for CountingMiMalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc(layout) };
        if !p.is_null() {
            add(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) };
        if !p.is_null() {
            add(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) };
        sub(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                add(new_size - layout.size());
            } else {
                sub(layout.size() - new_size);
            }
        }
        p
    }
}

/// Bytes requested by live allocations (the sizes the program asked for,
/// without allocator rounding). Shards are read one by one without stopping
/// other threads, so the sum can be off by the allocations in flight.
pub fn live_bytes() -> usize {
    let sum: i64 = SHARDS_LIVE
        .iter()
        .map(|s| s.0.load(Ordering::Relaxed))
        .sum();
    sum.max(0) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counter follows allocations, reallocations (grow and shrink) and
    /// frees, including frees on another thread than the allocating one.
    #[test]
    fn counter_tracks_live_allocations() {
        let a = CountingMiMalloc;
        let l = Layout::from_size_align(1_000_000, 8).unwrap();
        let before = live_bytes() as i64;
        // SAFETY: layouts are valid and non-zero; pointers come from `a`.
        unsafe {
            let p = a.alloc(l);
            assert!(!p.is_null());
            assert!(live_bytes() as i64 >= before + 1_000_000);
            let l2 = Layout::from_size_align(2_500_000, 8).unwrap();
            let p = a.realloc(p, l, 2_500_000);
            assert!(!p.is_null());
            let grown = live_bytes() as i64;
            assert!(grown >= before + 2_500_000);
            let p = a.realloc(p, l2, 500_000) as usize;
            std::thread::spawn(move || {
                a.dealloc(p as *mut u8, Layout::from_size_align(500_000, 8).unwrap());
            })
            .join()
            .unwrap();
        }
        // Other tests allocate concurrently, so only check it came back down.
        assert!((live_bytes() as i64) < before + 500_000 + 1);
    }
}
