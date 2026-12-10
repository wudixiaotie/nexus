//! Per-user cap on concurrent authenticated Hysteria 2 client connections
//! ("devices").
//!
//! When a user is already at the cap and another connection authenticates,
//! the connection that has been silent the longest may be replaced, but only
//! if it really has gone quiet. A client that is alive is never evicted: the
//! always-on PC keeps its slot while a phone that changed networks waits for
//! the stale entry to age out.
//!
//! Silence threshold. sing-box's hysteria2 outbound (sing-quic, which NekoBox
//! embeds) and the official Hysteria client both run quic-go with
//! `KeepAlivePeriod` = 10 s and `MaxIdleTimeout` = 30 s
//! (sing-quic hysteria/protocol.go: `DefaultKeepAlivePeriod = 10 * time.Second`,
//! `DefaultMaxIdleTimeout = 30 * time.Second`). A live client therefore sends
//! at least one packet (a PING, or an ACK of our data) every ~10 s. We evict
//! only after twice that, 20 s, which means two keepalives in a row were
//! lost, and it stays under our own 30 s idle timeout: past 30 s the silent
//! connection would be dropped by the endpoint anyway, so waiting longer
//! than 20 s would buy nothing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

use crate::quic::Egress;

/// Default number of simultaneous Hy2 client connections per user.
pub const DEFAULT_LIMIT: u32 = 5;
/// Default VLESS sessions per user (`vless-sessions`).
pub const DEFAULT_VLESS_SESSIONS: u32 = 512;
/// Largest value `nexus config set vless-sessions` accepts.
pub const MAX_VLESS_SESSIONS: u32 = 65_535;
/// Largest value `nexus config set hy2-devices` accepts.
pub const MAX_LIMIT: u32 = 255;
/// A connection silent for longer than this may be replaced (see above).
pub const EVICT_SILENCE_MS: u64 = 20_000;
/// H3_EXCESSIVE_LOAD. Not 0x100 (H3_NO_ERROR), so a client log shows
/// "application error 0x107" instead of a clean close, and it cannot be read
/// as a failed login (a wrong password gets the decoy page, no close).
pub const DEVICE_LIMIT_CODE: u64 = 0x107;

struct Entry {
    id: u64,
    peer: SocketAddr,
    stamp: Arc<AtomicU64>,
    tx: mpsc::Sender<Egress>,
}

/// A connection that was closed to make room.
#[derive(Debug, PartialEq, Eq)]
pub struct Evicted {
    pub peer: SocketAddr,
    pub silent_ms: u64,
}

#[derive(Debug)]
pub enum Admission {
    /// Slot granted; hold the guard for the life of the connection.
    Granted(DeviceGuard, Option<Evicted>),
    /// At the cap and every connection is alive. `quietest_ms` is the longest
    /// silence among them.
    Full { quietest_ms: u64 },
}

pub struct Devices {
    limit: u32,
    next: AtomicU64,
    users: Mutex<HashMap<String, Vec<Entry>>>,
}

pub struct DeviceGuard {
    devices: Arc<Devices>,
    user: String,
    id: u64,
}

impl std::fmt::Debug for DeviceGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceGuard({}, {})", self.user, self.id)
    }
}

impl Drop for DeviceGuard {
    fn drop(&mut self) {
        let mut g = self.devices.users.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = g.get_mut(&self.user) {
            v.retain(|e| e.id != self.id);
            if v.is_empty() {
                g.remove(&self.user);
            }
        }
    }
}

impl Devices {
    pub fn new(limit: u32) -> Arc<Self> {
        Arc::new(Devices {
            limit: limit.max(1),
            next: AtomicU64::new(1),
            users: Mutex::new(HashMap::new()),
        })
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Ask for a slot for a newly authenticated connection of `user`.
    /// `stamp` is the connection's last-packet clock ([`crate::util::mono_ms`]),
    /// `tx` its egress channel (used to close it if it is evicted) and `now`
    /// the current [`crate::util::mono_ms`].
    pub fn admit(
        self: &Arc<Self>,
        user: &str,
        peer: SocketAddr,
        stamp: Arc<AtomicU64>,
        tx: mpsc::Sender<Egress>,
        now: u64,
    ) -> Admission {
        let mut g = self.users.lock().unwrap_or_else(|p| p.into_inner());
        let list = g.entry(user.to_string()).or_default();
        // A connection whose task is already gone holds no slot.
        list.retain(|e| !e.tx.is_closed());
        let mut evicted = None;
        if list.len() >= self.limit as usize {
            let silence = |e: &Entry| now.saturating_sub(e.stamp.load(Ordering::Relaxed));
            let (idx, quietest) = list
                .iter()
                .enumerate()
                .map(|(i, e)| (i, silence(e)))
                .max_by_key(|&(_, s)| s)
                .unwrap_or((0, 0));
            if quietest <= EVICT_SILENCE_MS {
                return Admission::Full {
                    quietest_ms: quietest,
                };
            }
            let old = list.remove(idx);
            // Best effort: if its queue is full the connection is wedged and
            // the idle timeout ends it within seconds.
            let _ = old.tx.try_send(Egress::CloseApp(DEVICE_LIMIT_CODE));
            evicted = Some(Evicted {
                peer: old.peer,
                silent_ms: quietest,
            });
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        list.push(Entry {
            id,
            peer,
            stamp,
            tx,
        });
        Admission::Granted(
            DeviceGuard {
                devices: Arc::clone(self),
                user: user.to_string(),
                id,
            },
            evicted,
        )
    }

    /// Connections currently holding a slot for `user`.
    pub fn count(&self, user: &str) -> usize {
        self.users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(user)
            .map(|v| v.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u16) -> SocketAddr {
        format!("192.0.2.1:{n}").parse().unwrap()
    }

    struct Dev {
        stamp: Arc<AtomicU64>,
        rx: mpsc::Receiver<Egress>,
        tx: mpsc::Sender<Egress>,
    }

    fn dev(last: u64) -> Dev {
        let (tx, rx) = mpsc::channel(4);
        Dev {
            stamp: Arc::new(AtomicU64::new(last)),
            rx,
            tx,
        }
    }

    fn admit(d: &Arc<Devices>, user: &str, n: u16, dev: &Dev, now: u64) -> Admission {
        d.admit(user, peer(n), Arc::clone(&dev.stamp), dev.tx.clone(), now)
    }

    #[test]
    fn below_the_limit_everyone_is_admitted() {
        let d = Devices::new(3);
        let devs: Vec<Dev> = (0..3).map(|_| dev(1_000)).collect();
        let mut guards = Vec::new();
        for (i, v) in devs.iter().enumerate() {
            match admit(&d, "a", i as u16, v, 1_000) {
                Admission::Granted(g, None) => guards.push(g),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(d.count("a"), 3);
        // Another user has its own count.
        let other = dev(1_000);
        assert!(matches!(
            admit(&d, "b", 9, &other, 1_000),
            Admission::Granted(_, None)
        ));
    }

    #[test]
    fn the_longest_silent_connection_is_evicted_when_past_the_threshold() {
        let d = Devices::new(3);
        let mut devs = [dev(100_000), dev(60_000), dev(99_000)];
        let _guards: Vec<_> = devs
            .iter()
            .enumerate()
            .map(|(i, v)| match admit(&d, "a", i as u16, v, 100_000) {
                Admission::Granted(g, None) => g,
                other => panic!("{other:?}"),
            })
            .collect();
        // Device 1 has been silent for 40 s; 0 and 2 are fresh.
        let newcomer = dev(120_000);
        let now = 100_000 + 1_000;
        match admit(&d, "a", 7, &newcomer, now) {
            Admission::Granted(_g, Some(ev)) => {
                assert_eq!(ev.peer, peer(1));
                assert_eq!(ev.silent_ms, 41_000);
                assert_eq!(d.count("a"), 3);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            devs[1].rx.try_recv(),
            Ok(Egress::CloseApp(DEVICE_LIMIT_CODE))
        ));
        assert!(devs[0].rx.try_recv().is_err());
        assert!(devs[2].rx.try_recv().is_err());
    }

    #[test]
    fn nobody_is_evicted_while_every_connection_is_heartbeating() {
        let d = Devices::new(2);
        let mut devs = [dev(100_000), dev(100_000)];
        let _g: Vec<_> = (0..2)
            .map(|i| match admit(&d, "a", i, &devs[i as usize], 100_000) {
                Admission::Granted(g, _) => g,
                other => panic!("{other:?}"),
            })
            .collect();
        // One side heartbeated 5 s ago, the other 15 s ago (one missed
        // keepalive): both alive.
        let phone = dev(0);
        let now = 200_000;
        devs[0].stamp.store(now - 5_000, Ordering::Relaxed);
        devs[1].stamp.store(now - 15_000, Ordering::Relaxed);
        match admit(&d, "a", 5, &phone, now) {
            Admission::Full { quietest_ms } => assert_eq!(quietest_ms, 15_000),
            other => panic!("{other:?}"),
        }
        assert_eq!(d.count("a"), 2);
        assert!(devs[0].rx.try_recv().is_err());
        assert!(devs[1].rx.try_recv().is_err());
        // Exactly at the threshold still counts as alive.
        devs[0]
            .stamp
            .store(now - EVICT_SILENCE_MS, Ordering::Relaxed);
        devs[1]
            .stamp
            .store(now - EVICT_SILENCE_MS, Ordering::Relaxed);
        assert!(matches!(
            admit(&d, "a", 5, &phone, now),
            Admission::Full { .. }
        ));
        // One millisecond more and it is fair game.
        assert!(matches!(
            admit(&d, "a", 5, &phone, now + 1),
            Admission::Granted(_, Some(_))
        ));
    }

    #[test]
    fn a_dropped_guard_frees_the_slot_and_closed_tasks_hold_none() {
        let d = Devices::new(1);
        let a = dev(1_000);
        let g = match admit(&d, "a", 1, &a, 1_000) {
            Admission::Granted(g, _) => g,
            other => panic!("{other:?}"),
        };
        let b = dev(1_000);
        assert!(matches!(
            admit(&d, "a", 2, &b, 1_001),
            Admission::Full { .. }
        ));
        drop(g);
        assert_eq!(d.count("a"), 0);
        let g2 = match admit(&d, "a", 2, &b, 1_001) {
            Admission::Granted(g, None) => g,
            other => panic!("{other:?}"),
        };
        // Its connection task ended without the guard dropping yet.
        let Dev { rx, .. } = b;
        drop(rx);
        let c = dev(1_002);
        let g3 = match admit(&d, "a", 3, &c, 1_002) {
            Admission::Granted(g, None) => g,
            other => panic!("{other:?}"),
        };
        drop(g2);
        assert_eq!(d.count("a"), 1);
        drop(g3);
        assert_eq!(d.count("a"), 0);
    }

    #[test]
    fn eviction_sends_an_application_close_not_a_transport_error() {
        // 0x107 is H3_EXCESSIVE_LOAD, distinct from H3_NO_ERROR (0x100) and
        // from every QUIC transport code (< 0x100).
        const { assert!(DEVICE_LIMIT_CODE > 0x100) };
        assert_eq!(DEVICE_LIMIT_CODE, 0x107);
        const { assert!(EVICT_SILENCE_MS > 2 * 10_000 - 1) };
        const { assert!(EVICT_SILENCE_MS < 30_000) };
    }
}
