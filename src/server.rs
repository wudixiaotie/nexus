//! Accept loop, demux, and the per-connection tasks.
//!
//! TCP 443 is bound at startup. UDP 443 is bound only after a valid
//! certificate is committed. Handshake slots, VLESS sessions, and Hysteria2
//! sessions are capped with semaphores.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, RwLock, Semaphore};

use crate::acme::{self, ChallengeCert};
use crate::bw::{Bandwidth, Pacer};
use crate::cli::Opts;
use crate::config::Config;
use crate::dns::Resolver;
use crate::guard::Guard;
use crate::http::{self, PAGE};
use crate::pool::{Class, Pool};
use crate::quic::{self, CertSnap, Egress, Ingress, QuicSession};
use crate::reality::{self, Identity, Replay};
use crate::stats::{self, Conn, Proto, Stats, UserMeter};
use crate::timer::HANDSHAKE_TIMEOUT;
use crate::tls::clienthello::{self, ClientHello};
use crate::tls::handshake::{self, ServerIdentity};
use crate::tls::record::{read_handshake_message, TlsRead, TlsWrite};
use crate::util::{self, ct_eq};
use crate::vision::{self, Pad, Unpad};
use crate::vless::{self, Addr};
use crate::{Error, Result};

pub struct Shared {
    pub db_path: std::path::PathBuf,
    pub listen: SocketAddr,
    pub domain: String,
    pub reality_sk: [u8; 32],
    pub short_id: [u8; 8],
    /// Read-only: users change only with a restart (no hot reload).
    pub users: Arc<[crate::config::User]>,
    pub reality: Identity,
    pub replay: Mutex<Replay>,
    pub vless_pool: Arc<Pool>,
    pub quic_pool: Arc<Pool>,
    pub bw: Arc<Bandwidth>,
    pub per_conn: usize,
    /// Hy2 salamander obfuscation, when switched on in the database.
    pub obfs: Option<Arc<crate::obfs::Salamander>>,
    /// `ipv6 on|off` from the database (default off).
    pub ipv6_outbound: bool,
    pub hs: Arc<Semaphore>,
    /// Concurrent handshakes and decoy pages per source (/64 for IPv6).
    pub per_ip: std::sync::Mutex<HashMap<IpAddr, u32>>,
    /// Failed Hy2 logins per source (/64 for IPv6), for backoff (M6).
    pub auth_fail: std::sync::Mutex<AuthBackoff>,
    /// TCP decoy-page exchanges: at most FALLBACK_SLOTS at once, whoever
    /// asks, and a global rate limit. Separate from handshake slots.
    pub fallback: DecoyGate,
    /// Blocks for decoy-page exchanges, apart from the VLESS pool (C6), so
    /// probes cannot eat into proxy memory: FALLBACK_SLOTS x 4 blocks.
    pub fallback_pool: Arc<Pool>,
    /// Blocks for reading a ClientHello before anything is authenticated,
    /// apart from the VLESS pool: an unauthenticated peer never draws on
    /// proxy memory. HELLO_POOL bytes at most.
    pub hello_pool: Arc<Pool>,
    /// Hy2 decoy answers: at most HY2_DECOY_SLOTS at once, whoever asks, and
    /// a global rate limit.
    pub hy2_decoy: DecoyGate,
    /// VLESS sessions (one per authenticated Reality TCP connection).
    pub vless: Arc<stats::SessionCap>,
    /// Hy2 clients (one per authenticated QUIC connection; its streams and
    /// UDP sessions are capped per connection by MAX_BIDI and HY2_UDP_MAX).
    pub hy2: Arc<stats::SessionCap>,
    /// Per-user cap on authenticated Hy2 client connections.
    pub devices: Arc<crate::devices::Devices>,
    /// VLESS sessions one user may hold at once (`vless-sessions`).
    pub vless_per_user: u32,
    pub allow_loopback: bool,
    pub acme_directory: String,
    pub acme_email: String,
    pub guard: Guard,
    pub dns: Resolver,
    pub cert: RwLock<Option<Arc<CertSnap>>>,
    pub cert_times: RwLock<(Option<u64>, Option<u64>)>,
    pub challenge: Arc<Mutex<Option<ChallengeCert>>>,
    pub udp_started: AtomicBool,
    pub udp_addr: SocketAddr,
    /// Copies for `nexus stat` (certificate expiry, last ACME attempt).
    cert_not_after: Arc<std::sync::Mutex<Option<u64>>>,
    /// Per-user byte counters, live connection counts, hourly history.
    pub stats: Arc<Stats>,
    plan_line: String,
}

pub async fn serve(opts: Opts) -> Result<()> {
    let cfg = Config::load(&opts.db)?;
    cfg.integrity()?;
    // Log timestamps follow the configured timezone; unset keeps UTC.
    crate::log::set_tz_offset(cfg.tz_offset_min);
    let shared = Arc::new(Shared::from_config(opts, cfg)?);
    ::log::info!("{}", shared.plan_line);
    if crate::timer::clock_looks_wrong(util::now_unix()) {
        ::log::warn!(
            "system clock is before this binary was built; Reality's ±60s check and ACME need NTP (chrony)"
        );
    }
    // Does this host have a route to the IPv6 internet? If not, AAAA
    // addresses are skipped for outbound connections (src/dial.rs). The
    // `ipv6` switch (default off) is read from the database at startup.
    crate::dial::set_ipv6_config(shared.ipv6_outbound);
    crate::dial::refresh_ipv6_host();
    ::log::info!("{}", crate::dial::ipv6_status_line());
    if shared.ipv6_outbound {
        ::log::warn!("{}", crate::config::IPV6_RISK_WARNING);
    }
    let refresh = Arc::clone(&shared);
    tokio::spawn(async move {
        let mut n: u32 = 0;
        loop {
            match refresh.dns.lookup(&refresh.domain).await {
                Ok(ips) => refresh.guard.set_domain_ips(ips),
                Err(e) => ::log::debug!("domain resolve: {e}"),
            }
            if n % 6 == 5 {
                refresh.guard.refresh_local();
            }
            // Every 5 minutes (the probe itself runs at most that often).
            if let Some(on) = crate::dial::refresh_ipv6_if_due() {
                if n > 0 && crate::dial::ipv6_config_on() {
                    ::log::info!("{}", if on { "ipv6=on" } else { "ipv6=off (no route)" });
                }
            }
            n = n.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
    let tcp = TcpListener::bind(shared.listen).await?;
    let bound = tcp.local_addr()?;
    // UDP uses the port the kernel actually assigned (tests pass port 0).
    let udp_addr = SocketAddr::new(shared.listen.ip(), bound.port());
    // Shared.udp_addr was set from the requested address. Override via the
    // atomic path in spawn_udp by passing the bound port explicitly.
    ::log::info!("tcp {}", bound);
    spawn_stats_tasks(&shared);
    if shared.has_cert().await {
        spawn_udp(Arc::clone(&shared), udp_addr).await;
    }
    let renew = Arc::clone(&shared);
    tokio::spawn(async move {
        acme_loop(renew, udp_addr).await;
    });
    // The logger buffers; this bounds how stale the file can be.
    tokio::spawn(async {
        let mut t = tokio::time::interval(Duration::from_secs(1));
        loop {
            t.tick().await;
            ::log::logger().flush();
        }
    });
    if util::pool_log() {
        let watch = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                ::log::info!(
                    "pool vless {} quic {}",
                    watch.vless_pool.used(),
                    watch.quic_pool.used()
                );
            }
        });
    }
    // Go's net/http: a temporary accept error (EMFILE, ENFILE, ENOBUFS,
    // ECONNABORTED) is logged and retried with a backoff from 5 ms to 1 s.
    // Returning the error would take the whole process down.
    let mut backoff = Duration::ZERO;
    loop {
        let (sock, peer) = match tcp.accept().await {
            Ok(v) => {
                backoff = Duration::ZERO;
                // TCP keepalive on the client side: a client that vanished
                // without a FIN or RST is detected after about 2 minutes.
                // There is no relay idle timeout for VLESS any more.
                client_keepalive(&v.0);
                v
            }
            Err(e) => {
                backoff = if backoff.is_zero() {
                    Duration::from_millis(5)
                } else {
                    (backoff * 2).min(Duration::from_secs(1))
                };
                ::log::warn!("tcp accept: {e}; retrying in {} ms", backoff.as_millis());
                tokio::time::sleep(backoff).await;
                continue;
            }
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            if let Err(e) = handle_tcp(sock, peer, shared).await {
                // Mostly probes and scanners: not worth a disk write each
                // (M15).
                ::log::debug!("{peer} {e}");
            }
        });
    }
}

/// Minute flush of the traffic buckets, the control socket for
/// `nexus stat`, and a final flush on SIGTERM / SIGINT.
fn spawn_stats_tasks(shared: &Arc<Shared>) {
    let st = Arc::clone(&shared.stats);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        t.tick().await;
        loop {
            t.tick().await;
            if let Some(bytes) = st.pending(util::now_unix()) {
                let st = Arc::clone(&st);
                // fsync stays off the runtime thread.
                let _ = tokio::task::spawn_blocking(move || st.write(&bytes)).await;
            }
        }
    });
    // Real-time rate for `nexus stat`: one sample per second.
    let st = Arc::clone(&shared.stats);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(stats::RATE_STEP);
        loop {
            t.tick().await;
            st.sample_rate(std::time::Instant::now());
        }
    });
    let sock = stats::socket_path(&shared.db_path);
    tokio::spawn(stats::serve_control(
        Arc::clone(&shared.stats),
        sock.clone(),
    ));
    let st = Arc::clone(&shared.stats);
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut term), Ok(mut int)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) else {
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        ::log::info!("shutting down");
        st.flush_now(util::now_unix());
        let _ = std::fs::remove_file(&sock);
        ::log::logger().flush();
        std::process::exit(0);
    });
}

/// Global VLESS session cap: what the users may hold in total, but never
/// more than the memory plan allows. At least one.
pub fn global_vless_cap(users: usize, per_user: u32, memory_cap: u32) -> u32 {
    (users as u64)
        .saturating_mul(per_user as u64)
        .min(memory_cap as u64)
        .max(1) as u32
}

impl Shared {
    fn from_config(opts: Opts, cfg: Config) -> Result<Self> {
        cfg.require_bandwidth()?;
        let plan = cfg.memory_plan();
        let reality_sk = cfg.reality_sk.ok_or_else(|| err!("reality key"))?;
        let short_id = cfg.short_id.ok_or_else(|| err!("short id"))?;
        let (vless_pool, quic_pool) = Pool::pair(
            plan.pool as usize,
            plan.vless_cap as usize,
            plan.quic_cap as usize,
            plan.quic_window,
            plan.stream_window,
        );
        let cert = if cfg.cert_valid(util::now_unix()) {
            match (&cfg.cert_key_pkcs8, cfg.certs.first()) {
                (Some(k), Some(_)) => Some(Arc::new(CertSnap::new(k.clone(), cfg.certs.clone()))),
                _ => None,
            }
        } else {
            None
        };
        let obfs = match &cfg.obfs_password {
            Some(p) => Some(Arc::new(crate::obfs::Salamander::new(p.as_bytes())?)),
            None => None,
        };
        let names: Vec<String> = cfg.users.iter().map(|u| u.name.clone()).collect();
        let stats = Arc::new(Stats::load(stats::traffic_path(&opts.db), &names));
        let cert_not_after = Arc::new(std::sync::Mutex::new(cfg.cert_not_after));
        // Global VLESS cap: what the users may hold in total, but never more
        // than the memory plan allows (VLESS state is real memory).
        let vless_per_user = cfg.vless_sessions();
        let vless_cap = global_vless_cap(cfg.users.len(), vless_per_user, plan.vless_sessions);
        let vless = Arc::new(stats::SessionCap::new(vless_cap));
        let hy2 = Arc::new(stats::SessionCap::new(plan.hy2_clients));
        let devices = crate::devices::Devices::new(cfg.hy2_devices());
        stats.set_sources(stats::ResourceSources {
            vless: Arc::clone(&vless),
            hy2: Arc::clone(&hy2),
            vless_mem_cap: plan.vless_sessions,
            pool: Arc::clone(&vless_pool),
            ceiling: plan.ceiling,
            bw_up: plan.bw_up,
            bw_down: plan.bw_down,
            cert_not_after: Arc::clone(&cert_not_after),
        });
        Ok(Shared {
            db_path: opts.db,
            listen: opts.listen,
            udp_addr: opts.listen,
            cert_not_after,
            domain: cfg.domain,
            reality_sk,
            short_id,
            users: cfg.users.into(),
            reality: Identity::generate(),
            replay: Mutex::new(Replay::new()),
            vless_pool,
            quic_pool,
            bw: Bandwidth::new(plan.bw_up, plan.bw_down),
            per_conn: plan.per_conn as usize,
            obfs,
            ipv6_outbound: cfg.ipv6_outbound,
            // Reading a ClientHello needs only a few KiB, so slots are cheap;
            // the per-IP limit keeps one source from holding them all.
            hs: Arc::new(Semaphore::new(HS_SLOTS)),
            per_ip: std::sync::Mutex::new(HashMap::new()),
            auth_fail: std::sync::Mutex::new(AuthBackoff::default()),
            fallback: DecoyGate::new(FALLBACK_SLOTS),
            fallback_pool: Pool::new(FALLBACK_SLOTS * 4 * 16 * 1024),
            hello_pool: Pool::new(HELLO_POOL),
            hy2_decoy: DecoyGate::new(HY2_DECOY_SLOTS),
            vless,
            hy2,
            devices,
            vless_per_user,
            allow_loopback: opts.allow_loopback,
            acme_directory: cfg.acme_directory.clone().unwrap_or(opts.acme_directory),
            acme_email: cfg.acme_email.clone().unwrap_or_default(),
            guard: Guard::collect(opts.allow_loopback),
            dns: Resolver::from_system(),
            cert: RwLock::new(cert),
            cert_times: RwLock::new((cfg.cert_not_before, cfg.cert_not_after)),
            challenge: Arc::new(Mutex::new(None)),
            udp_started: AtomicBool::new(false),
            stats,
            plan_line: plan.line(),
        })
    }

    async fn has_cert(&self) -> bool {
        self.cert.read().await.is_some()
    }
}

async fn spawn_udp(shared: Arc<Shared>, addr: SocketAddr) {
    if shared.udp_started.swap(true, Ordering::AcqRel) {
        return;
    }
    match UdpSocket::bind(addr).await {
        Ok(sock) => {
            ::log::info!("udp {addr}");
            let certs = certs_view(Arc::clone(&shared)).await;
            let quic_pool = Arc::clone(&shared.quic_pool);
            let bw = Arc::clone(&shared.bw);
            let obfs = shared.obfs.clone();
            if obfs.is_some() {
                ::log::info!("hy2 salamander obfuscation on; plain QUIC is not accepted on udp");
            }
            let (tx, mut rx) = tokio::sync::mpsc::channel::<QuicSession>(64);
            // The endpoint only returns on a setup error. Restart it on the
            // same socket rather than leaving UDP dead with udp_started set.
            let sock = Arc::new(sock);
            tokio::spawn(async move {
                loop {
                    let r = quic::endpoint(
                        Arc::clone(&sock),
                        Arc::clone(&certs),
                        Arc::clone(&quic_pool),
                        Arc::clone(&bw),
                        tx.clone(),
                        obfs.clone(),
                    )
                    .await;
                    if let Err(e) = r {
                        ::log::error!("udp endpoint: {e}; restarting in 1 s");
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
            let shared2 = Arc::clone(&shared);
            tokio::spawn(async move {
                while let Some(session) = rx.recv().await {
                    let s = Arc::clone(&shared2);
                    tokio::spawn(async move {
                        if let Err(e) = hy2_session(session, s).await {
                            ::log::debug!("hy2 {e}");
                        }
                    });
                }
            });
        }
        Err(e) => {
            shared.udp_started.store(false, Ordering::Release);
            ::log::error!("udp bind {addr}: {e}");
        }
    }
}

async fn certs_view(shared: Arc<Shared>) -> Arc<RwLock<Option<CertSnap>>> {
    // Publish the current certificate before the socket accepts a packet.
    // A follower republishes whatever ACME swaps in afterwards.
    let lock = Arc::new(RwLock::new(None));
    let mut seen = shared.cert.read().await.clone();
    *lock.write().await = seen.as_ref().map(|c| (**c).clone());
    let dst = Arc::downgrade(&lock);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // The endpoint that owned the view is gone (restart): stop (L5).
            let Some(dst) = dst.upgrade() else { break };
            let cur = shared.cert.read().await.clone();
            // ACME swaps in a new Arc: a pointer compare, no chain compare.
            let same = match (&seen, &cur) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            // Replace only on change so the parsed signing key stays cached.
            if !same {
                *dst.write().await = cur.as_ref().map(|c| (**c).clone());
                seen = cur;
            }
        }
    });
    lock
}

async fn acme_loop(shared: Arc<Shared>, udp_addr: SocketAddr) {
    let mut failures = 0u32;
    loop {
        let (nb, na) = *shared.cert_times.read().await;
        let now = util::now_unix();
        let due = crate::config::renewal_due(nb, na, now);
        if due {
            let result = run_issue(&shared).await;
            // Success is recorded by run_issue together with the certificate.
            if let Err(e) = &result {
                record_acme_failure(&shared.db_path, &e.to_string());
            }
            match result {
                Ok(()) => {
                    failures = 0;
                    spawn_udp(Arc::clone(&shared), udp_addr).await;
                }
                Err(e) => {
                    failures += 1;
                    let wait = crate::timer::acme_backoff(failures);
                    ::log::error!("acme: {e}; backoff {}s", wait.as_secs());
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
        }
        tokio::time::sleep(crate::timer::acme_check_interval()).await;
    }
}

/// Overwrite the stored "latest renewal attempt" with a failure (see
/// [`crate::config::record_acme_attempt`]). A write error is logged, never fatal.
fn record_acme_failure(db: &std::path::Path, error: &str) {
    let attempt = crate::config::AcmeAttempt::failure(util::now_unix(), error);
    if let Err(e) = crate::config::record_acme_attempt(db, attempt) {
        ::log::warn!("acme: could not record the failed attempt: {e}");
    }
}

async fn run_issue(shared: &Shared) -> Result<()> {
    let mut cfg = Config::load(&shared.db_path)?;
    let account = cfg.acme_sk_pkcs8.clone();
    let path = shared.db_path.clone();
    let issued = tokio::time::timeout(
        acme::ORDER_TIMEOUT,
        acme::issue(
            &shared.acme_directory,
            &shared.domain,
            account,
            |key| {
                // Re-read under the lock: a CLI change made since startup must
                // survive, and a read error must not be papered over (M12).
                let _lock = crate::config::DbLock::acquire(&path)?;
                let mut c = Config::load(&path)?;
                c.acme_sk_pkcs8 = Some(key.to_vec());
                c.store(&path)?;
                cfg = c;
                Ok(())
            },
            Arc::clone(&shared.challenge),
            shared.allow_loopback,
            &shared.acme_email,
        ),
    )
    .await;
    // A timeout drops the order mid-way, past acme::issue's own cleanup:
    // never leave a challenge certificate published (M5).
    *shared.challenge.lock().await = None;
    let issued = issued.map_err(|_| err!("acme order timeout"))??;
    let _lock = crate::config::DbLock::acquire(&shared.db_path)?;
    let mut cfg = Config::load(&shared.db_path)?;
    cfg.acme_sk_pkcs8 = Some(issued.account_pkcs8);
    cfg.certs = issued.chain.clone();
    cfg.cert_key_pkcs8 = Some(issued.cert_key_pkcs8.clone());
    cfg.cert_not_before = Some(issued.not_before);
    cfg.cert_not_after = Some(issued.not_after);
    cfg.acme_last = Some(crate::config::AcmeAttempt::success(util::now_unix()));
    cfg.store(&shared.db_path)?;
    drop(_lock);
    let snap = Arc::new(CertSnap::new(issued.cert_key_pkcs8, issued.chain));
    *shared.cert.write().await = Some(snap);
    *shared.cert_times.write().await = (Some(issued.not_before), Some(issued.not_after));
    *shared
        .cert_not_after
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(issued.not_after);
    ::log::info!("certificate committed, not_after {}", issued.not_after);
    Ok(())
}

/// Handshakes in progress (ClientHello read, Reality check, ACME).
const HS_SLOTS: usize = 256;
/// Handshakes plus decoy pages from one source address.
const PER_IP_SLOTS: u32 = 16;
/// TCP decoy pages served at once, from every source together. A decoy
/// visitor already failed Reality, so it is never a legitimate user.
const FALLBACK_SLOTS: usize = 2;
/// Hy2 decoy answers in flight at once, from every source together.
const HY2_DECOY_SLOTS: usize = 2;
/// Decoy handshakes and answers allowed in a burst, and refilled per second,
/// across all sources: bounds the P-384 work a probe flood can cause.
const DECOY_BURST: u32 = 10;
const DECOY_PER_SEC: u32 = 5;
/// Most a Hy2 decoy answer keeps its slot while its bytes wait to be sent.
const HY2_DECOY_HOLD: Duration = Duration::from_secs(2);
/// ClientHello buffers: one 16 KiB block plus the 4 KiB one it grew from,
/// for every handshake slot.
const HELLO_POOL: usize = HS_SLOTS * 20 * 1024;

/// Global limit on decoy pages: concurrent slots plus a token bucket. Both
/// refuse silently; neither looks at the source address.
pub struct DecoyGate {
    slots: Arc<Semaphore>,
    rate: util::RateGate,
}

impl DecoyGate {
    fn new(slots: usize) -> Self {
        DecoyGate {
            slots: Arc::new(Semaphore::new(slots)),
            rate: util::RateGate::new(DECOY_BURST, DECOY_PER_SEC),
        }
    }

    /// A slot and one token, or nothing.
    fn admit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        if self.rate.try_take() {
            Some(slot)
        } else {
            None
        }
    }
}
/// A scanner that connects and sends nothing is dropped after this.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(3);

/// One per-source slot; released on drop.
struct IpSlot {
    shared: Arc<Shared>,
    key: IpAddr,
}

impl IpSlot {
    fn take(shared: &Arc<Shared>, ip: IpAddr) -> Option<IpSlot> {
        let key = ip_key(ip);
        let mut map = shared.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= PER_IP_SLOTS {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            shared: Arc::clone(shared),
            key,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut map = self.shared.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// Per-source backoff after failed Hy2 passwords, keyed by IPv4 address or
/// IPv6 /64 (one subscriber's prefix).
///
/// The n-th failure blocks the source for 10 s × 2^(n-1): 10 s, 20 s, 40 s,
/// 80 s, ... There is no cap. The exponent is clamped at
/// [`AUTH_BACKOFF_MAX_SHIFT`] (about 340 years), so the arithmetic cannot
/// overflow and a source that keeps failing is blocked effectively forever.
/// While a source is blocked its /auth is answered with the decoy page
/// without looking at the password, so guessing gains nothing, and a blocked
/// attempt does not count as another failure.
///
/// The count is cleared on a successful login, and when
/// [`AUTH_BACKOFF_FORGET`] (24 h) passes after the current block expired
/// without a new failure. State is in memory only: restarting the daemon
/// clears every block. The table is bounded: at [`AUTH_BACKOFF_MAX_IPS`]
/// entries the forgettable ones go first, then the source whose block ends
/// soonest.
#[derive(Default)]
pub struct AuthBackoff {
    map: HashMap<IpAddr, (u32, std::time::Instant)>,
}

const AUTH_BACKOFF_MAX_IPS: usize = 4096;
const AUTH_BACKOFF_BASE: Duration = Duration::from_secs(10);
const AUTH_BACKOFF_MAX_SHIFT: u32 = 30;
const AUTH_BACKOFF_FORGET: Duration = Duration::from_secs(24 * 3600);

/// `t + d`, saturating at ten years from `t` instead of panicking.
fn instant_add(t: std::time::Instant, d: Duration) -> std::time::Instant {
    t.checked_add(d)
        .or_else(|| t.checked_add(Duration::from_secs(10 * 365 * 86400)))
        .unwrap_or(t)
}

impl AuthBackoff {
    pub fn blocked(&self, ip: IpAddr, now: std::time::Instant) -> bool {
        self.map
            .get(&ip_key(ip))
            .map(|e| now < e.1)
            .unwrap_or(false)
    }

    /// Past the end of its block by the quiet period: the count is stale.
    fn forgettable(e: &(u32, std::time::Instant), now: std::time::Instant) -> bool {
        e.1.checked_add(AUTH_BACKOFF_FORGET)
            .map(|t| now >= t)
            .unwrap_or(false)
    }

    pub fn fail(&mut self, ip: IpAddr, now: std::time::Instant) {
        let key = ip_key(ip);
        if !self.map.contains_key(&key) && self.map.len() >= AUTH_BACKOFF_MAX_IPS {
            self.map.retain(|_, e| !Self::forgettable(e, now));
            if self.map.len() >= AUTH_BACKOFF_MAX_IPS {
                // Nothing is forgettable: make room by dropping the source
                // whose block ends first (least recently failed).
                if let Some(oldest) = self.map.iter().min_by_key(|(_, e)| e.1).map(|(k, _)| *k) {
                    self.map.remove(&oldest);
                }
            }
        }
        let e = self.map.entry(key).or_insert((0, now));
        if Self::forgettable(e, now) {
            e.0 = 0;
        }
        e.0 = e.0.saturating_add(1);
        let shift = (e.0 - 1).min(AUTH_BACKOFF_MAX_SHIFT);
        e.1 = instant_add(now, AUTH_BACKOFF_BASE * (1u32 << shift));
    }

    pub fn ok(&mut self, ip: IpAddr) {
        self.map.remove(&ip_key(ip));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

/// TCP keepalive (60 s idle, 15 s interval, 4 probes) on an accepted
/// client socket, so a client that vanished without a FIN or RST is
/// detected after about 2 minutes.
fn client_keepalive(sock: &TcpStream) {
    use std::os::fd::AsRawFd;
    let _ = udpbuf::keepalive(sock.as_raw_fd());
}

async fn handle_tcp(sock: TcpStream, peer: SocketAddr, shared: Arc<Shared>) -> Result<()> {
    let Some(ip_slot) = IpSlot::take(&shared, peer.ip()) else {
        return Ok(());
    };
    let Ok(permit) = shared.hs.clone().try_acquire_owned() else {
        return Ok(());
    };
    if tokio::time::timeout(FIRST_BYTE_TIMEOUT, sock.readable())
        .await
        .is_err()
    {
        return Ok(());
    }
    let incoming = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        clienthello::take_hello(sock, peer, &shared.hello_pool),
    )
    .await
    {
        Ok(v) => v?,
        Err(_) => return Ok(()),
    };
    let hello = incoming.hello;
    // M4: a wrong or missing SNI gets the decoy site, like a default vhost,
    // instead of a silent close.
    let sni_ok = hello.sni.as_deref() == Some(shared.domain.as_str());
    if sni_ok && hello.offers_alpn(b"acme-tls/1") {
        if let Some(ch) = shared.challenge.lock().await.clone() {
            if ch.domain.eq_ignore_ascii_case(&shared.domain) {
                let key = handshake::p384_from_pkcs8(&ch.key_pkcs8)?;
                let id = ServerIdentity::P384 {
                    key,
                    chain: vec![ch.cert],
                };
                // Bounded like the Reality handshake: a validator (or a
                // probe posing as one) that stops sending must not hold a
                // handshake slot and the per-IP slot until TCP keepalive.
                let _ = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    finish_tls(
                        incoming.sock,
                        incoming.prefix,
                        &hello,
                        &id,
                        Some(b"acme-tls/1"),
                        Arc::clone(&shared.vless_pool),
                        None,
                    ),
                )
                .await
                .map_err(|_| err!("acme handshake timeout"))??;
                drop(permit);
                return Ok(());
            }
        }
    }
    let now = util::now_unix();
    // X25519 and the AEAD check run without the replay lock (L1); the
    // check-and-insert below is one critical section.
    let auth = if sni_ok {
        reality::authenticate_ts(&shared.reality_sk, &shared.short_id, &hello, now)
    } else {
        None
    };
    if let Some((auth_key, ts)) = auth {
        let fresh = shared
            .replay
            .lock()
            .await
            .remember_ts(&hello.session_id, now, ts);
        if fresh {
            drop(permit);
            drop(ip_slot);
            let Some(vpermit) = shared.vless.try_acquire() else {
                return Ok(());
            };
            let cert = shared.reality.cert_for(&auth_key);
            let id = ServerIdentity::Ed25519 {
                key: shared.reality.signing_key().clone(),
                cert,
            };
            let target = pad_target(&shared, &hello).await;
            let (r, w) = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                finish_tls(
                    incoming.sock,
                    incoming.prefix,
                    &hello,
                    &id,
                    None,
                    Arc::clone(&shared.vless_pool),
                    Some(target),
                ),
            )
            .await
            .map_err(|_| err!("reality handshake timeout"))??;
            let kex = handshake::chosen_group(&hello).unwrap_or(0);
            let res = vless_session(r, w, Arc::clone(&shared), peer, kex).await;
            drop(vpermit);
            return res;
        }
    }
    // The decoy page has its own small slot count, keeps the per-IP slot,
    // and has one deadline for the whole exchange, so idle probes cannot
    // pile up or hold handshake slots.
    drop(permit);
    let Some(_fb) = shared.fallback.admit() else {
        return Ok(());
    };
    let _ip_slot = ip_slot;
    tokio::time::timeout(
        FALLBACK_TIMEOUT,
        serve_fallback(incoming.sock, incoming.prefix, hello, shared),
    )
    .await
    .map_err(|_| err!("fallback timeout"))?
}

/// Whole-exchange deadline for the decoy page (TLS plus one request).
const FALLBACK_TIMEOUT: Duration = Duration::from_secs(2);

async fn serve_fallback(
    sock: TcpStream,
    prefix: Vec<u8>,
    hello: ClientHello,
    shared: Arc<Shared>,
) -> Result<()> {
    // `伪装 VLESS`: one count per decoy exchange, here and nowhere else, so
    // a probe is never counted twice. Bytes are TLS record bytes on the
    // wire, the ClientHello included; added when the guard drops, so a
    // deadline or an error keeps what was exchanged.
    let mut tally = shared.stats.decoy_vless.begin();
    tally.up = 5 + hello.raw.len() as u64;
    if shared.has_cert().await {
        let snap = shared
            .cert
            .read()
            .await
            .clone()
            .ok_or_else(|| err!("cert"))?;
        let key = snap.signing_key()?;
        let id = ServerIdentity::P384 {
            key,
            chain: snap.chain.clone(),
        };
        let chosen = fallback_alpn(&hello);
        let target = pad_target(&shared, &hello).await;
        let (mut r, mut w) = finish_tls(
            sock,
            prefix,
            &hello,
            &id,
            chosen,
            Arc::clone(&shared.fallback_pool),
            Some(target),
        )
        .await?;
        let speak = if hello.offers_alpn(b"h2") {
            b"h2".as_slice()
        } else {
            b"http/1.1".as_slice()
        };
        let res = serve_page(speak, &mut r, &mut w).await;
        tally.up += r.wire_bytes();
        tally.down += w.wire_bytes();
        return res;
    }
    // No certificate yet (before ACME): refuse the way a TLS server with
    // no matching vhost does (M4).
    let mut sock = sock;
    clienthello::send_alert(&mut sock, clienthello::ALERT_UNRECOGNIZED_NAME).await;
    tally.down += clienthello::alert_record(clienthello::ALERT_UNRECOGNIZED_NAME).len() as u64;
    Ok(())
}

/// Encrypted-flight length both Reality and the decoy page pad to: the
/// longer of the two at maximum signature size. No signing happens here.
async fn pad_target(shared: &Shared, hello: &ClientHello) -> usize {
    let sni = hello.sni.is_some();
    let fallback = match shared.cert.read().await.as_ref() {
        Some(snap) => handshake::flight_len_max(sni, fallback_alpn(hello), &snap.chain, true),
        None => crate::tls::FALLBACK_FLIGHT_TARGET,
    };
    let reality_cert = vec![0u8; shared.reality.cert_len()];
    let reality = handshake::flight_len_max(sni, None, &[reality_cert], false);
    fallback.max(reality)
}

/// ALPN the decoy page selects: h2 when offered, else http/1.1, none if
/// the client sent no ALPN extension.
fn fallback_alpn(hello: &ClientHello) -> Option<&'static [u8]> {
    if hello.alpn.is_empty() {
        None
    } else if hello.offers_alpn(b"h2") {
        Some(b"h2")
    } else {
        Some(b"http/1.1")
    }
}

async fn finish_tls(
    sock: TcpStream,
    prefix: Vec<u8>,
    hello: &ClientHello,
    id: &ServerIdentity,
    alpn: Option<&[u8]>,
    pool: Arc<Pool>,
    pad_to: Option<usize>,
) -> Result<(TlsRead, TlsWrite)> {
    let flight = match handshake::accept(hello, id, alpn, None) {
        Ok(f) => f,
        Err(e) => {
            // M4: e.g. no X25519 share. Say so instead of closing silently.
            let mut sock = sock;
            clienthello::send_alert(&mut sock, clienthello::ALERT_HANDSHAKE_FAILURE).await;
            return Err(e);
        }
    };
    let target = pad_to
        .unwrap_or(flight.handshake_flight.len())
        .max(flight.handshake_flight.len());
    let (rh, mut wh) = sock.into_split();
    let plain = write_plain(&mut wh, &flight.server_hello).await?;
    let mut w = TlsWrite::new(wh, flight.server_hs, Arc::clone(&pool));
    w.add_wire(plain);
    w.write_handshake_flight_padded(&flight.handshake_flight, target)
        .await?;
    let mut r = TlsRead::new(rh, flight.client_hs, prefix, pool);
    let fin = read_handshake_message(&mut r).await?;
    handshake::verify_client_finished(&flight.client_hs.secret, &flight.transcript_hash, &fin)?;
    r.install_keys(flight.client_ap)?;
    w.install_keys(flight.server_ap);
    Ok((r, w))
}

async fn write_plain(sock: &mut OwnedWriteHalf, msg: &[u8]) -> Result<usize> {
    let mut off = 0;
    let mut wire = 0;
    while off < msg.len() {
        let n = (msg.len() - off).min(16384);
        let mut rec = Vec::with_capacity(5 + n);
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x03]);
        rec.extend_from_slice(&(n as u16).to_be_bytes());
        rec.extend_from_slice(&msg[off..off + n]);
        sock.write_all(&rec).await?;
        wire += rec.len();
        off += n;
    }
    Ok(wire)
}

async fn vless_session(
    mut read: TlsRead,
    mut write: TlsWrite,
    shared: Arc<Shared>,
    peer: SocketAddr,
    kex: u16,
) -> Result<()> {
    let mut buf = Vec::new();
    let req = loop {
        if buf.len() > 4096 {
            return Err(err!("vless header too long"));
        }
        match vless::parse(&buf)? {
            Some(r) => break r,
            None => {
                let chunk = tokio::time::timeout(Duration::from_secs(15), read.read_some())
                    .await
                    .map_err(|_| err!("vless timeout"))??;
                buf.extend_from_slice(&chunk);
            }
        }
    };
    if req.command != vless::CMD_TCP {
        return Err(err!("vless udp/mux rejected"));
    }
    if !req.flow.is_empty() && req.flow != "xtls-rprx-vision" {
        return Err(err!("unsupported flow"));
    }
    let user = shared
        .users
        .iter()
        .find(|u| ct_eq(&u.uuid, &req.uuid))
        .ok_or_else(|| err!("vless user"))?;
    let uuid = user.uuid;
    let meter = shared
        .stats
        .meter(&user.name)
        .ok_or_else(|| err!("vless user has no meter"))?;
    let host = match &req.addr {
        Addr::Domain(d) => d.clone(),
        other => other.host(),
    };
    let dst = stats::target(&host, req.port);
    // Per-user cap. A TCP session is always live, so the new one is refused
    // (nothing is evicted). Reality auth has no backoff table, and the
    // credentials were valid, so this is not a failed login.
    let Some(_slot) = meter.try_vless_slot(shared.vless_per_user) else {
        let why = format!("session limit {}", shared.vless_per_user);
        meter.failed(Proto::Vless, peer, &dst, &why);
        return Err(err!("{why}"));
    };
    let dest = match connect_out(&shared, &host, req.port).await {
        Ok(d) => d,
        Err((e, remote)) => {
            meter.failed_remote(Proto::Vless, peer, &dst, &e.0, remote);
            return Err(e);
        }
    };
    let remote = dest.peer_addr().ok().map(|a| a.ip());
    let conn = meter.open_kex(Proto::Vless, peer, &dst, handshake::group_name(kex), remote);
    write.write_all(&vless::response_header()).await?;
    let rest = buf[req.header_len..].to_vec();
    if req.flow.is_empty() {
        relay(read, write, dest, rest, false, uuid, &shared, &conn).await
    } else {
        relay(read, write, dest, rest, true, uuid, &shared, &conn).await
    }
}

async fn connect_out(
    shared: &Shared,
    host: &str,
    port: u16,
) -> std::result::Result<TcpStream, (crate::error::Error, Option<IpAddr>)> {
    let addrs = allowed_addrs(shared, host, port)
        .await
        .map_err(|e| (e, None))?;
    // Happy Eyeballs over every allowed address (src/dial.rs): one shared
    // deadline of CONNECT_TIMEOUT, one error (the last attempt's) on failure.
    let s = crate::dial::connect_reported(&addrs)
        .await
        .map(|(s, _)| s)
        .map_err(|(e, a)| (crate::error::Error::from(e), a.map(|a| a.ip())))?;
    let _ = s.set_nodelay(true);
    // Probes find an origin that vanished without a FIN or RST. There is no
    // relay idle timeout any more, so this is what frees such a relay.
    {
        use std::os::fd::AsRawFd;
        let _ = udpbuf::keepalive(s.as_raw_fd());
    }
    Ok(s)
}

/// Resolve `host` and keep the addresses the outbound guard allows, ordered
/// for Happy Eyeballs. Errors when nothing is left.
async fn allowed_addrs(shared: &Shared, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let ips = shared.dns.lookup(host).await?;
    let mut last = err!("no address");
    let mut ok = Vec::with_capacity(ips.len());
    for ip in ips {
        if shared.guard.allowed(ip) {
            ok.push(ip);
        } else {
            last = err!("blocked {ip}");
        }
    }
    if ok.is_empty() {
        return Err(last);
    }
    let ordered = crate::dial::order(ok);
    if ordered.is_empty() {
        // Every allowed address was IPv6 and the host has no IPv6 route.
        return Err(err!("{}", crate::dial::ipv6_blocked_reason()));
    }
    Ok(ordered
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

async fn relay(
    mut read: TlsRead,
    mut write: TlsWrite,
    dest: TcpStream,
    rest: Vec<u8>,
    vision_on: bool,
    uuid: [u8; 16],
    shared: &Shared,
    conn: &Conn,
) -> Result<()> {
    let pool = &shared.vless_pool;
    let read_cap = shared.per_conn.clamp(1024, 8192);
    let (dr, mut dw) = dest.into_split();
    let bw = Arc::clone(&shared.bw);
    let up = async {
        let bw = Arc::clone(&bw);
        let mut up_pacer = Pacer::new();
        let cap = read_cap.min(8192);
        if vision_on {
            // Scratch stays on the heap and only grows while a Vision frame
            // is split across reads. Idle uplink holds no pool block.
            let mut unpad = Unpad::new(uuid);
            if !rest.is_empty() {
                let mut outbuf = pool.alloc_wait(Class::B16).await;
                let n = unpad.push_into(&rest, outbuf.buf_mut())?;
                if n > 0 {
                    if let Err(e) = dw.write_all(&outbuf.buf()[..n]).await {
                        conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                        return Err(e.into());
                    }
                    conn.add_up(n);
                }
                drop(outbuf);
                if unpad.direct {
                    read.start_direct();
                }
            }
            // Zeroed once, not on every read.
            let mut inbuf = [0u8; 8192];
            loop {
                let n = match read.read_into(&mut inbuf[..cap]).await {
                    Ok(n) => n,
                    Err(e) => {
                        conn.end(stats::EndBy::from_error(stats::EndBy::ClientErr, &e));
                        return Err(e);
                    }
                };
                if n == 0 {
                    // Client finished sending: half-close toward the origin
                    // and keep the download running (H12).
                    let _ = dw.shutdown().await;
                    conn.end(stats::EndBy::Client);
                    return Ok::<(), Error>(());
                }
                // Charged after the read, for the bytes actually read (M1).
                pace(&mut up_pacer, &bw, false, n).await;
                if read.is_direct() {
                    if let Err(e) = dw.write_all(&inbuf[..n]).await {
                        conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                        return Err(e.into());
                    }
                    conn.add_up(n);
                    continue;
                }
                let mut outbuf = pool.alloc_wait(Class::B16).await;
                let m = unpad.push_into(&inbuf[..n], outbuf.buf_mut())?;
                if m > 0 {
                    if let Err(e) = dw.write_all(&outbuf.buf()[..m]).await {
                        conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                        return Err(e.into());
                    }
                    conn.add_up(m);
                }
                drop(outbuf);
                if unpad.direct {
                    read.start_direct();
                }
            }
        } else {
            if !rest.is_empty() {
                if let Err(e) = dw.write_all(&rest).await {
                    conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                    return Err(e.into());
                }
                conn.add_up(rest.len());
            }
            // Zeroed once, not on every read.
            let mut inbuf = [0u8; 8192];
            loop {
                let n = match read.read_into(&mut inbuf[..cap]).await {
                    Ok(n) => n,
                    Err(e) => {
                        conn.end(stats::EndBy::from_error(stats::EndBy::ClientErr, &e));
                        return Err(e);
                    }
                };
                if n == 0 {
                    let _ = dw.shutdown().await;
                    conn.end(stats::EndBy::Client);
                    return Ok(());
                }
                pace(&mut up_pacer, &bw, false, n).await;
                if let Err(e) = dw.write_all(&inbuf[..n]).await {
                    conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                    return Err(e.into());
                }
                conn.add_up(n);
            }
        }
    };
    let down = async {
        let bw = Arc::clone(&bw);
        let mut down_pacer = Pacer::new();
        let cap = read_cap.min(8192);
        if vision_on {
            let mut pad = Pad::new(uuid);
            loop {
                dr.readable().await?;
                let mut blocks = pool.alloc_all(&[Class::B8, Class::B16]).await;
                let mut framed = blocks.pop().unwrap();
                let mut buf = blocks.pop().unwrap();
                let n = match dr.try_read(&mut buf.buf_mut()[..cap]) {
                    Ok(0) => {
                        conn.end(stats::EndBy::Origin);
                        break;
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => {
                        conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                        return Err(e.into());
                    }
                };
                pace(&mut down_pacer, &bw, true, n).await;
                if pad.direct {
                    if let Err(e) = write.write_all(&buf.buf()[..n]).await {
                        conn.end(stats::EndBy::from_error(stats::EndBy::ClientErr, &e));
                        return Err(e);
                    }
                    conn.add_down(n);
                    continue;
                }
                let complete = vision::is_complete_app_record(&buf.buf()[..n]);
                let m = pad.wrap_into(&buf.buf()[..n], complete, framed.buf_mut())?;
                if let Err(e) = write.write_all(&framed.buf()[..m]).await {
                    conn.end(stats::EndBy::from_error(stats::EndBy::ClientErr, &e));
                    return Err(e);
                }
                conn.add_down(n);
                drop(buf);
                drop(framed);
                if pad.direct {
                    write.start_direct();
                }
            }
        } else {
            loop {
                dr.readable().await?;
                let mut buf = pool.alloc_wait(Class::B8).await;
                let n = match dr.try_read(&mut buf.buf_mut()[..cap]) {
                    Ok(0) => {
                        conn.end(stats::EndBy::Origin);
                        break;
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => {
                        conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                        return Err(e.into());
                    }
                };
                pace(&mut down_pacer, &bw, true, n).await;
                if let Err(e) = write.write_all(&buf.buf()[..n]).await {
                    conn.end(stats::EndBy::from_error(stats::EndBy::ClientErr, &e));
                    return Err(e);
                }
                conn.add_down(n);
                drop(buf);
            }
        }
        // Origin finished: close_notify and FIN toward the client. The
        // upload may still be running (H12).
        write.close().await;
        Ok::<(), Error>(())
    };
    // Both directions run to their own end, like Xray's two copies: one
    // side's EOF half-closes the other instead of cancelling it. An error
    // on either side ends both. There is no idle timeout (0.8.4): a
    // silently vanished client is detected by TCP keepalive on its socket,
    // and a vanished origin by keepalive on the origin socket.
    match tokio::try_join!(up, down) {
        Ok(_) => Ok(()),
        Err(e) => {
            // A read error is recorded where it happens. A write error means
            // the other side of that copy is gone.
            if conn.end_by() == stats::EndBy::Unknown {
                conn.end(stats::EndBy::ClientErr);
            }
            Err(e)
        }
    }
}

async fn pace(pacer: &mut Pacer, bw: &Arc<Bandwidth>, down: bool, n: usize) {
    // Counted only for this write. A connection blocked on the pool, the
    // origin, or an idle socket is not in the denominator.
    let _hold = if down { bw.want_down() } else { bw.want_up() };
    let bucket = if down { &bw.down } else { &bw.up };
    pacer
        .take_fair(
            || {
                if down {
                    bw.down_share()
                } else {
                    bw.up_share()
                }
            },
            bucket,
            n,
        )
        .await;
}

/// Bytes of an h2 decoy client's input held beyond the frame being read,
/// the same bound as the HTTP/1.1 request.
const H2_REST_MAX: usize = 8192;

async fn serve_page(alpn: &[u8], read: &mut TlsRead, write: &mut TlsWrite) -> Result<()> {
    if alpn == b"h2" {
        let mut got = Vec::new();
        while got.len() < 24 {
            got.extend(read.read_some().await?);
        }
        if &got[..24] != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
            return Err(err!("h2 preface"));
        }
        let mut rest = got[24..].to_vec();
        // settings
        let mut settings = Vec::new();
        settings.extend_from_slice(&1u16.to_be_bytes());
        settings.extend_from_slice(&0u32.to_be_bytes());
        write.write_all(&h2_frame(0x4, 0, 0, &settings)).await?;
        loop {
            if rest.len() < 9 {
                rest.extend(read.read_some().await?);
                continue;
            }
            let len = ((rest[0] as usize) << 16) | ((rest[1] as usize) << 8) | rest[2] as usize;
            // SETTINGS_MAX_FRAME_SIZE defaults to 16 KiB (RFC 9113 4.2). A
            // 24-bit length up to 16 MiB used to be buffered before checking.
            if len > 16384 {
                return Err(err!("h2 frame too large"));
            }
            if rest.len() < 9 + len {
                rest.extend(read.read_some().await?);
                continue;
            }
            let kind = rest[3];
            let flags = rest[4];
            let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
            let payload = rest[9..9 + len].to_vec();
            rest.drain(..9 + len);
            if kind == 0x4 && flags & 1 == 0 {
                write.write_all(&h2_frame(0x4, 1, 0, &[])).await?;
            } else if kind == 0x6 {
                write.write_all(&h2_frame(0x6, 1, 0, &payload)).await?;
            } else if kind == 0x1 {
                let mut block = vec![0x88u8];
                block.extend(crate::hpack::encode_literal_headers(&[
                    (b"content-type", b"text/html; charset=utf-8"),
                    (b"content-length", PAGE.len().to_string().as_bytes()),
                ]));
                write
                    .write_all(&h2_frame(0x1, 0x04, stream, &block))
                    .await?;
                write.write_all(&h2_frame(0x0, 0x01, stream, PAGE)).await?;
                return Ok(());
            }
            if rest.len() > H2_REST_MAX {
                return Err(err!("h2"));
            }
        }
    } else {
        let mut buf = Vec::new();
        loop {
            buf.extend(read.read_some().await?);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                break;
            }
        }
        write.write_all(&http::h1_response(200, "OK", PAGE)).await?;
        Ok(())
    }
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(9 + payload.len());
    let n = payload.len();
    o.push((n >> 16) as u8);
    o.push((n >> 8) as u8);
    o.push(n as u8);
    o.push(kind);
    o.push(flags);
    o.extend_from_slice(&stream.to_be_bytes());
    o.extend_from_slice(payload);
    o
}

/// A QUIC connection that has not passed Hy2 /auth by this long after it
/// was accepted is closed. Without it, a peer could finish the handshake and
/// keep the connection alive with PINGs forever.
const HY2_AUTH_DEADLINE: Duration = Duration::from_secs(5);
/// Whole deadline for a client stream's request (the frame type, the Hy2
/// TCP request or the HTTP/3 headers) to arrive. The stream is reset after.
const HY2_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

async fn hy2_session(session: QuicSession, shared: Arc<Shared>) -> Result<()> {
    hy2_session_until(session, shared, HY2_AUTH_DEADLINE).await
}

async fn hy2_session_until(
    mut session: QuicSession,
    shared: Arc<Shared>,
    auth_deadline: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + auth_deadline;
    // HTTP/3 requires a control stream and the two QPACK streams. The client
    // is allowed exactly those three unidirectional streams (ids 2, 6, 10);
    // anything further is rejected by the QUIC layer.
    send_uni(&session.egress, 3, &{
        let mut b = crate::h3::uni_stream_header(0);
        b.extend(crate::h3::settings_frame());
        b
    })
    .await?;
    send_uni(&session.egress, 7, &crate::h3::uni_stream_header(0x02)).await?;
    send_uni(&session.egress, 11, &crate::h3::uni_stream_header(0x03)).await?;
    let authed = Arc::new(AtomicBool::new(false));
    let udp = Arc::new(Hy2Udp::new(
        session.egress.clone(),
        Arc::clone(&shared),
        session.peer,
        Arc::clone(&session.last_rx),
        session.unauth.take(),
    ));
    let peer_ip = session.peer.ip();
    loop {
        let ev = if authed.load(Ordering::Acquire) {
            session.ingress.recv().await
        } else {
            tokio::select! {
                ev = session.ingress.recv() => ev,
                _ = tokio::time::sleep_until(deadline) => {
                    if authed.load(Ordering::Acquire) {
                        continue;
                    }
                    ::log::debug!(
                        "hy2 {} no auth within {} s; closing",
                        session.peer,
                        auth_deadline.as_secs()
                    );
                    let _ = session.egress.send(Egress::Close).await;
                    break;
                }
            }
        };
        let Some(ev) = ev else { break };
        match ev {
            Ingress::Bidi(stream) => {
                let s = Arc::clone(&shared);
                let egress = session.egress.clone();
                let flag = Arc::clone(&authed);
                let udp = Arc::clone(&udp);
                tokio::spawn(async move {
                    let id = stream.id;
                    if let Err(e) = hy2_bidi(stream, s, egress.clone(), flag, udp, peer_ip).await {
                        ::log::debug!("hy2 stream {e}");
                    }
                    // Many early returns end neither side of the stream;
                    // without this it would never be reaped.
                    let _ = egress.send(Egress::Done { id }).await;
                });
            }
            Ingress::Uni(_) => {}
            Ingress::Datagram(d) => {
                if authed.load(Ordering::Acquire) {
                    udp.push_client(d).await;
                }
            }
        }
    }
    // The QUIC connection is gone. Relay tasks still hold `udp`, so release
    // what counts this connection now instead of whenever the last one ends.
    udp.release().await;
    Ok(())
}

struct Hy2Udp {
    egress: tokio::sync::mpsc::Sender<Egress>,
    shared: Arc<Shared>,
    inner: Mutex<Hy2UdpInner>,
    permit: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    /// Per-user count of this client connection (stats 连接 table).
    client_guard: Mutex<Option<stats::Hy2ClientGuard>>,
    /// This connection's slot in the per-user device limit.
    device_guard: Mutex<Option<crate::devices::DeviceGuard>>,
    /// Its place in the per-source limit on unauthenticated connections,
    /// given back when /auth succeeds.
    unauth: std::sync::Mutex<Option<crate::quic::UnauthSlot>>,
    /// Decoy requests seen before /auth (see [`HY2_UNAUTH_DECOYS`]).
    decoys: std::sync::atomic::AtomicU32,
    /// Last-packet clock of the QUIC connection, for the device limit.
    last_rx: Arc<std::sync::atomic::AtomicU64>,
    /// QUIC peer address, for the access log.
    peer: SocketAddr,
    /// The user this QUIC connection authenticated as. Set once, before the
    /// `authed` flag, so any stream that sees the flag sees the user.
    user: std::sync::Mutex<Option<Arc<UserMeter>>>,
}

impl Hy2Udp {
    /// Drop the per-connection slots: client count, device slot, session cap.
    /// The UDP sessions go too: their sockets would otherwise stay open
    /// until the idle timeout although no reply can reach the client.
    async fn release(&self) {
        self.unauth.lock().unwrap_or_else(|p| p.into_inner()).take();
        *self.client_guard.lock().await = None;
        *self.device_guard.lock().await = None;
        *self.permit.lock().await = None;
        let gone: Vec<UdpSession> = {
            let mut g = self.inner.lock().await;
            g.socks.drain().map(|(_, s)| s).collect()
        };
        for s in gone {
            s.close((stats::EndBy::QuicGone, ""));
        }
    }
}

struct Hy2UdpInner {
    reassembly: crate::hy2::Reassembly,
    socks: std::collections::HashMap<u32, UdpSession>,
}

/// Most targets (and reply names) one UDP session remembers. Past it the
/// oldest is forgotten; a forgotten target is only resolved again.
const HY2_UDP_TARGETS: usize = 16;

/// State the reader tasks of one session share with it.
struct UdpCore {
    /// Unix millis of the last datagram either way. The readers close the
    /// session after HY2_UDP_IDLE without traffic (hysteria's
    /// udpIdleTimeout), so a client cannot leak sockets and tasks.
    last: std::sync::atomic::AtomicU64,
    conn: Arc<Conn>,
    /// Resolved address -> the name the client sent to, so a reply from
    /// 1.2.3.4:53 goes back as example.com:53 when the client asked for
    /// that (hysteria's OriginalAddr). Bounded by HY2_UDP_TARGETS.
    names: std::sync::Mutex<Vec<(SocketAddr, String)>>,
}

impl UdpCore {
    fn reply_addr(&self, from: SocketAddr) -> String {
        let names = self.names.lock().unwrap_or_else(|p| p.into_inner());
        match names.iter().find(|(a, _)| *a == from) {
            Some((_, n)) => n.clone(),
            None => from.to_string(),
        }
    }
}

/// One Hysteria UDP session: like hysteria's udpSessionEntry, one
/// unconnected socket per address family, so a session that talks to many
/// targets (DNS to several servers, DHT, STUN) keeps one socket and gets
/// every reply. The IPv6 socket is bound only when an IPv6 target is used.
struct UdpSession {
    core: Arc<UdpCore>,
    v4: Option<Arc<tokio::net::UdpSocket>>,
    v6: Option<Arc<tokio::net::UdpSocket>>,
    /// What the client sent to -> the address it resolved to, newest last.
    targets: Vec<(String, SocketAddr)>,
    readers: Vec<tokio::task::AbortHandle>,
}

impl UdpSession {
    fn sock_for(&self, target: SocketAddr) -> Option<Arc<tokio::net::UdpSocket>> {
        if target.is_ipv4() {
            self.v4.clone()
        } else {
            self.v6.clone()
        }
    }

    fn target(&self, addr: &str) -> Option<SocketAddr> {
        self.targets
            .iter()
            .find(|(a, _)| a == addr)
            .map(|(_, t)| *t)
    }

    fn remember(&mut self, addr: &str, target: SocketAddr) {
        if self.target(addr).is_some() {
            return;
        }
        if self.targets.len() >= HY2_UDP_TARGETS {
            self.targets.remove(0);
        }
        self.targets.push((addr.to_string(), target));
        if addr != target.to_string() {
            let mut names = self.core.names.lock().unwrap_or_else(|p| p.into_inner());
            names.retain(|(a, _)| *a != target);
            if names.len() >= HY2_UDP_TARGETS {
                names.remove(0);
            }
            names.push((target, addr.to_string()));
        }
    }

    /// Stop the readers (their sockets and fds go with them) and record how
    /// the session ended. The stats line is written once, when the last
    /// Arc of the connection drops.
    fn close(self, by: (stats::EndBy, &'static str)) {
        self.core.conn.end(by);
        for r in &self.readers {
            r.abort();
        }
    }
}

const HY2_UDP_IDLE: Duration = Duration::from_secs(60);
/// UDP sessions one Hy2 connection may hold open at once.
const HY2_UDP_MAX: usize = stats::HY2_UDP_PER_CLIENT;

impl Hy2Udp {
    fn new(
        egress: tokio::sync::mpsc::Sender<Egress>,
        shared: Arc<Shared>,
        peer: SocketAddr,
        last_rx: Arc<std::sync::atomic::AtomicU64>,
        unauth: Option<crate::quic::UnauthSlot>,
    ) -> Self {
        Hy2Udp {
            peer,
            last_rx,
            decoys: std::sync::atomic::AtomicU32::new(0),
            unauth: std::sync::Mutex::new(unauth),
            device_guard: Mutex::new(None),
            user: std::sync::Mutex::new(None),
            egress,
            shared,
            inner: Mutex::new(Hy2UdpInner {
                reassembly: crate::hy2::Reassembly::new(),
                socks: std::collections::HashMap::new(),
            }),
            permit: Mutex::new(None),
            client_guard: Mutex::new(None),
        }
    }

    fn user(&self) -> Option<Arc<UserMeter>> {
        self.user.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    async fn push_client(self: &Arc<Self>, raw: Vec<u8>) {
        let msg = match crate::hy2::parse_udp(&raw) {
            Ok(m) => m,
            Err(_) => return,
        };
        let session = msg.session;
        let assembled = {
            let mut g = self.inner.lock().await;
            match g.reassembly.push(msg, std::time::Instant::now()) {
                Ok(v) => v,
                Err(_) => return,
            }
        };
        let Some((addr, payload)) = assembled else {
            return;
        };
        let _ = self.send_udp(session, &addr, &payload).await;
    }

    /// Send one client datagram to addr from the session's socket. A target
    /// seen before is sent to directly; a new one is resolved and checked
    /// against the outbound guard first. Not logged on failure: a client
    /// retrying a blocked target would write one line per datagram.
    async fn send_udp(self: &Arc<Self>, session: u32, addr: &str, payload: &[u8]) -> Result<()> {
        let known = {
            let g = self.inner.lock().await;
            match g.socks.get(&session) {
                Some(s) => {
                    s.core.last.store(util::mono_ms(), Ordering::Relaxed);
                    s.target(addr)
                        .and_then(|t| s.sock_for(t).map(|k| (t, k, Arc::clone(&s.core))))
                }
                None if g.socks.len() >= HY2_UDP_MAX => {
                    return Err(err!("too many udp sessions"));
                }
                None => None,
            }
        };
        // H15: UDP upload is charged to the global up cap. Over the cap the
        // datagram is dropped, as a congested link would.
        if !self.shared.bw.up.try_take(payload.len()) {
            return Ok(());
        }
        if let Some((target, sock, core)) = known {
            return match sock.send_to(payload, target).await {
                Ok(_) => {
                    core.conn.add_up(payload.len());
                    Ok(())
                }
                Err(e) => {
                    if crate::dial::is_unreachable(&e) {
                        crate::dial::mark_unreachable(target.ip());
                        // Resolve again next time: another address may work.
                        if let Some(s) = self.inner.lock().await.socks.get_mut(&session) {
                            s.targets.retain(|(a, _)| a != addr);
                        }
                    }
                    Err(e.into())
                }
            };
        }
        let meter = self
            .user()
            .ok_or_else(|| err!("udp session without user"))?;
        let (host, port) = crate::hy2::split_host_port(addr)?;
        let addrs = allowed_addrs(&self.shared, host, port).await?;
        let mut last = err!("udp no address");
        for target in addrs {
            let (sock, core) = match self.socket_for(session, target, addr, &meter).await {
                Ok(v) => v,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match sock.send_to(payload, target).await {
                Ok(_) => {
                    crate::dial::mark_reachable(target.ip());
                    core.conn.add_up(payload.len());
                    if let Some(s) = self.inner.lock().await.socks.get_mut(&session) {
                        if Arc::ptr_eq(&s.core, &core) {
                            s.remember(addr, target);
                        }
                    }
                    return Ok(());
                }
                Err(e) => {
                    // A family with no route (ENETUNREACH): try the next.
                    if crate::dial::is_unreachable(&e) {
                        crate::dial::mark_unreachable(target.ip());
                        last = e.into();
                        continue;
                    }
                    return Err(e.into());
                }
            }
        }
        Err(last)
    }

    /// The session's socket for target's family, opening the session (one
    /// stats connection, logged with its first target) and binding the
    /// socket on first use.
    async fn socket_for(
        self: &Arc<Self>,
        session: u32,
        target: SocketAddr,
        addr: &str,
        meter: &Arc<UserMeter>,
    ) -> Result<(Arc<tokio::net::UdpSocket>, Arc<UdpCore>)> {
        let mut g = self.inner.lock().await;
        if !g.socks.contains_key(&session) {
            if g.socks.len() >= HY2_UDP_MAX {
                return Err(err!("too many udp sessions"));
            }
            let conn =
                Arc::new(meter.open_kex(Proto::Hy2Udp, self.peer, addr, "", Some(target.ip())));
            g.socks.insert(
                session,
                UdpSession {
                    core: Arc::new(UdpCore {
                        last: std::sync::atomic::AtomicU64::new(util::mono_ms()),
                        conn,
                        names: std::sync::Mutex::new(Vec::new()),
                    }),
                    v4: None,
                    v6: None,
                    targets: Vec::new(),
                    readers: Vec::new(),
                },
            );
        }
        let s = g.socks.get_mut(&session).expect("inserted above");
        if let Some(sock) = s.sock_for(target) {
            return Ok((sock, Arc::clone(&s.core)));
        }
        let bind = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = match tokio::net::UdpSocket::bind(bind).await {
            Ok(k) => Arc::new(k),
            Err(e) => {
                // A session that never got a socket is not kept.
                if s.v4.is_none() && s.v6.is_none() {
                    if let Some(s) = g.socks.remove(&session) {
                        s.close((stats::EndBy::Err, ""));
                    }
                }
                return Err(e.into());
            }
        };
        let core = Arc::clone(&s.core);
        let handle = tokio::spawn(udp_reader(
            Arc::clone(&sock),
            Arc::clone(&core),
            session,
            self.egress.clone(),
            Arc::clone(&self.shared.bw),
            Arc::downgrade(self),
        ));
        s.readers.push(handle.abort_handle());
        if target.is_ipv4() {
            s.v4 = Some(Arc::clone(&sock));
        } else {
            s.v6 = Some(Arc::clone(&sock));
        }
        Ok((sock, core))
    }
}

/// Reads replies for one session socket and sends them to the client.
/// Ends the whole session on idle, a socket error, or a gone connection.
async fn udp_reader(
    sock: Arc<tokio::net::UdpSocket>,
    core: Arc<UdpCore>,
    session: u32,
    egress: tokio::sync::mpsc::Sender<Egress>,
    bw: Arc<crate::bw::Bandwidth>,
    owner: std::sync::Weak<Hy2Udp>,
) {
    // hysteria's udpBufferSize. Replies above one datagram are fragmented
    // (M8) instead of producing an oversize packet.
    let mut buf = vec![0u8; 4096];
    let mut packet_id: u16 = 0;
    let end: (stats::EndBy, &'static str);
    loop {
        let (n, from) = match tokio::time::timeout(HY2_UDP_IDLE, sock.recv_from(&mut buf)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                end = stats::EndBy::from_io(stats::EndBy::OriginErr, &e);
                break;
            }
            Err(_) => {
                let idle = util::mono_ms().saturating_sub(core.last.load(Ordering::Relaxed));
                if idle >= HY2_UDP_IDLE.as_millis() as u64 {
                    end = (stats::EndBy::Idle, "");
                    break;
                }
                continue;
            }
        };
        core.last.store(util::mono_ms(), Ordering::Relaxed);
        // H15, the download half: a reply over the global down cap is
        // dropped, as a congested link would, like the upload.
        if !bw.down.try_take(n) {
            continue;
        }
        core.conn.add_down(n);
        packet_id = packet_id.wrapping_add(1).max(1);
        let reply_addr = core.reply_addr(from);
        let parts = crate::hy2::fragment_udp(session, packet_id, &reply_addr, &buf[..n]);
        let mut gone = false;
        for part in parts {
            if egress.send(Egress::Datagram(part)).await.is_err() {
                gone = true;
                break;
            }
        }
        if gone {
            // The QUIC connection is gone.
            end = (stats::EndBy::QuicGone, "");
            break;
        }
    }
    core.conn.end(end);
    drop(sock);
    if let Some(owner) = owner.upgrade() {
        let mut g = owner.inner.lock().await;
        let mine = g
            .socks
            .get(&session)
            .map(|s| Arc::ptr_eq(&s.core, &core))
            .unwrap_or(false);
        if mine {
            if let Some(s) = g.socks.remove(&session) {
                drop(g);
                // Aborts this task too; nothing is left to do after.
                s.close(end);
            }
        }
    }
}

async fn send_uni(tx: &tokio::sync::mpsc::Sender<Egress>, id: u64, data: &[u8]) -> Result<()> {
    tx.send(Egress::Stream {
        id,
        data: data.to_vec(),
        fin: false,
    })
    .await
    .map_err(|_| err!("egress"))?;
    Ok(())
}

/// The next chunk of a client stream's request, or None when the stream
/// ended or `by` passed. On the deadline the stream is reset in both
/// directions so its MAX_STREAMS slot comes back.
async fn recv_request_chunk(
    stream: &mut quic::StreamOut,
    egress: &tokio::sync::mpsc::Sender<Egress>,
    by: tokio::time::Instant,
    have: &[u8],
) -> Option<crate::quic::BytesIn> {
    match tokio::time::timeout_at(by, stream.recv.recv()).await {
        Ok(chunk) => chunk,
        Err(_) => {
            ::log::debug!(
                "hy2 stream {} request incomplete after {} s ({} bytes); reset",
                stream.id,
                HY2_REQUEST_TIMEOUT.as_secs(),
                have.len()
            );
            let _ = egress.send(Egress::Abort { id: stream.id }).await;
            None
        }
    }
}

async fn hy2_bidi(
    mut stream: quic::StreamOut,
    shared: Arc<Shared>,
    egress: tokio::sync::mpsc::Sender<Egress>,
    authed: Arc<AtomicBool>,
    udp: Arc<Hy2Udp>,
    peer_ip: IpAddr,
) -> Result<()> {
    let mut buf = Vec::new();
    // One deadline for everything before the request is complete.
    let request_by = tokio::time::Instant::now() + HY2_REQUEST_TIMEOUT;
    let (typ, n) = loop {
        if let Some(v) = crate::hy2::complete_varint(&buf) {
            break v;
        }
        let Some(chunk) = recv_request_chunk(&mut stream, &egress, request_by, &buf).await else {
            return Ok(());
        };
        buf.extend_from_slice(&chunk.data);
        if buf.len() > 8192 {
            return Err(err!("hy2 request"));
        }
        if chunk.fin && crate::hy2::complete_varint(&buf).is_none() {
            return Ok(());
        }
    };
    if typ == crate::hy2::TCP_REQUEST {
        let start = std::time::Instant::now();
        while !authed.load(Ordering::Acquire) {
            if start.elapsed() > Duration::from_secs(5) {
                let resp = crate::hy2::encode_tcp_response(0x01, "unauthorized", &[]);
                egress
                    .send(Egress::Stream {
                        id: stream.id,
                        data: resp,
                        fin: true,
                    })
                    .await
                    .ok();
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Wait until more bytes arrive, then proxy.
        while crate::hy2::parse_tcp_request(&buf)?.is_none() {
            let Some(chunk) = recv_request_chunk(&mut stream, &egress, request_by, &buf).await
            else {
                return Ok(());
            };
            buf.extend_from_slice(&chunk.data);
            if buf.len() > 8192 {
                return Err(err!("hy2 request"));
            }
        }
        let req = crate::hy2::parse_tcp_request(&buf)?.unwrap();
        let (host, port) = crate::hy2::split_host_port(&req.addr)?;
        if util::pool_log() {
            ::log::info!("hy2 tcp {} {host}:{port} buffered {}", stream.id, buf.len());
        }
        let meter = udp.user().ok_or_else(|| err!("hy2 stream without user"))?;
        match connect_out(&shared, host, port).await {
            Ok(dest) => {
                let remote = dest.peer_addr().ok().map(|a| a.ip());
                let conn = meter.open_kex(Proto::Hy2, udp.peer, &req.addr, "", remote);
                let resp = crate::hy2::encode_tcp_response(0x00, "", &util::random::<8>());
                egress
                    .send(Egress::Stream {
                        id: stream.id,
                        data: resp,
                        fin: false,
                    })
                    .await
                    .map_err(|_| err!("egress"))?;
                if util::pool_log() {
                    ::log::info!("hy2 resp {}", stream.id);
                }
                let id = stream.id;
                let res = relay_quic(
                    stream,
                    dest,
                    req.consumed,
                    buf,
                    egress.clone(),
                    Arc::clone(&shared.quic_pool),
                    Arc::clone(&shared.bw),
                    &conn,
                )
                .await;
                if res.is_err() {
                    // Reset both directions so the QUIC stream is reaped and
                    // its MAX_STREAMS slot returned even if the client never
                    // finishes its side.
                    let _ = egress.send(Egress::Abort { id }).await;
                }
                res?;
            }
            Err((e, remote)) => {
                meter.failed_remote(Proto::Hy2, udp.peer, &req.addr, &e.0, remote);
                let resp = crate::hy2::encode_tcp_response(0x01, &e.0, &[]);
                egress
                    .send(Egress::Stream {
                        id: stream.id,
                        data: resp,
                        fin: true,
                    })
                    .await
                    .ok();
            }
        }
        return Ok(());
    }
    if typ != crate::h3::FRAME_HEADERS && n == 0 {
        return Ok(());
    }
    // HTTP/3 request. Read until headers parse.
    let headers = loop {
        if let Ok(Some(h)) = crate::h3::parse_headers(&buf) {
            break h;
        }
        let Some(chunk) = recv_request_chunk(&mut stream, &egress, request_by, &buf).await else {
            return Ok(());
        };
        buf.extend_from_slice(&chunk.data);
        if buf.len() > 16384 {
            return Err(err!("h3 headers"));
        }
    };
    let req = crate::hy2::auth_request(&headers.headers);
    let is_auth = req.is_auth;
    let now = std::time::Instant::now();
    let backing_off = is_auth
        && !authed.load(Ordering::Acquire)
        && shared
            .auth_fail
            .lock()
            .map(|b| b.blocked(peer_ip, now))
            .unwrap_or(false);
    let who: Option<String> = if is_auth && !backing_off {
        // Constant-time on both fields, and every user is compared (M6).
        let users = &shared.users;
        crate::hy2::auth_index(
            &req,
            users.iter().map(|u| (u.name.as_str(), u.password.as_str())),
        )
        .map(|i| users[i].name.clone())
    } else {
        None
    };
    let ok = who.is_some();
    if is_auth && !backing_off {
        if let Ok(mut b) = shared.auth_fail.lock() {
            if ok {
                b.ok(peer_ip);
            } else {
                b.fail(peer_ip, now);
            }
        }
    }
    if ok {
        match shared.hy2.try_acquire() {
            Some(p) => {
                // One permit per QUIC connection, held until this session
                // task drops the Arc that owns it. Subsequent /auth retries
                // on the same connection see the flag already set.
                if !authed.load(Ordering::Acquire) {
                    // Per-user device limit. The credentials were valid, so
                    // AuthBackoff was already cleared above and a refusal
                    // here is not a failed login: it closes the connection
                    // with an application error instead of serving the decoy
                    // page a wrong password gets.
                    let name = who.as_deref().unwrap_or_default();
                    let mut slot = udp.device_guard.lock().await;
                    if slot.is_none() {
                        match shared.devices.admit(
                            name,
                            udp.peer,
                            Arc::clone(&udp.last_rx),
                            egress.clone(),
                            util::mono_ms(),
                        ) {
                            crate::devices::Admission::Granted(g, evicted) => {
                                if let Some(ev) = evicted {
                                    ::log::info!(
                                        "device evict user={name} src={} silent={}s for src={}",
                                        ev.peer,
                                        ev.silent_ms / 1000,
                                        udp.peer
                                    );
                                }
                                *slot = Some(g);
                            }
                            crate::devices::Admission::Full { quietest_ms } => {
                                if let Some(m) = shared.stats.meter(name) {
                                    m.failed(
                                        Proto::Hy2,
                                        udp.peer,
                                        "-",
                                        &format!(
                                            "device limit {} (quietest {}s)",
                                            shared.devices.limit(),
                                            quietest_ms / 1000
                                        ),
                                    );
                                }
                                drop(slot);
                                let _ = egress
                                    .send(Egress::CloseApp(crate::devices::DEVICE_LIMIT_CODE))
                                    .await;
                                return Ok(());
                            }
                        }
                    }
                    drop(slot);
                    if let Some(m) = who.as_deref().and_then(|n| shared.stats.meter(n)) {
                        *udp.user.lock().unwrap_or_else(|p| p.into_inner()) = Some(m);
                    }
                }
                if !authed.swap(true, Ordering::AcqRel) {
                    // Authenticated: no longer counts against the source's
                    // unauthenticated-connection limit, and its memory moves
                    // from the small pre-auth pool to the QUIC pool.
                    udp.unauth.lock().unwrap_or_else(|p| p.into_inner()).take();
                    let _ = egress.send(Egress::Authed).await;
                    // Count this client connection for its user too, for the
                    // 连接 table; both live until the QUIC connection ends.
                    if let Some(m) = udp.user() {
                        *udp.client_guard.lock().await = Some(m.open_hy2_client(udp.peer));
                    }
                    *udp.permit.lock().await = Some(p);
                }
                let id = stream.id;
                let declared = req.cc_rx;
                egress.send(Egress::Rate(declared)).await.ok();
                let pad: String = util::random::<12>()
                    .iter()
                    .map(|b| (b'a' + (b % 26)) as char)
                    .collect();
                let cc_rx = shared.bw.up_share_for_new().to_string();
                let hdr = crate::h3::headers_frame(&[
                    (b":status", b"233"),
                    (b"hysteria-udp", b"true"),
                    (b"hysteria-cc-rx", cc_rx.as_bytes()),
                    (b"hysteria-padding", pad.as_bytes()),
                ]);
                egress
                    .send(Egress::Stream {
                        id,
                        data: hdr,
                        fin: true,
                    })
                    .await
                    .ok();
            }
            None => {
                if authed.load(Ordering::Acquire) {
                    let id = stream.id;
                    let cc_rx = shared.bw.up_share_for_new().to_string();
                    let hdr = crate::h3::headers_frame(&[
                        (b":status", b"233"),
                        (b"hysteria-udp", b"true"),
                        (b"hysteria-cc-rx", cc_rx.as_bytes()),
                        (b"hysteria-padding", b"x"),
                    ]);
                    egress
                        .send(Egress::Stream {
                            id,
                            data: hdr,
                            fin: true,
                        })
                        .await
                        .ok();
                } else {
                    hy2_decoy(&stream, buf.len() as u64, &shared, &egress, &authed, &udp).await?;
                }
            }
        }
    } else {
        hy2_decoy(&stream, buf.len() as u64, &shared, &egress, &authed, &udp).await?;
    }
    Ok(())
}

/// Decoy answers an unauthenticated Hy2 connection gets before it is closed:
/// a browser asks for `/` and `/favicon.ico`, a probe asks for more.
const HY2_UNAUTH_DECOYS: u32 = 2;

/// Answer one non-/auth request with the decoy page. On a connection that
/// has not authenticated, only the first HY2_UNAUTH_DECOYS requests count as
/// answers: later streams are reset, and the connection is closed once the
/// last answer has been handed to the QUIC layer.
async fn hy2_decoy(
    stream: &quic::StreamOut,
    request_bytes: u64,
    shared: &Shared,
    egress: &tokio::sync::mpsc::Sender<Egress>,
    authed: &AtomicBool,
    udp: &Hy2Udp,
) -> Result<()> {
    let nth = if authed.load(Ordering::Acquire) {
        0
    } else {
        udp.decoys.fetch_add(1, Ordering::AcqRel).saturating_add(1)
    };
    if nth > HY2_UNAUTH_DECOYS {
        let _ = egress.send(Egress::Abort { id: stream.id }).await;
        return Ok(());
    }
    serve_h3_page(
        egress,
        stream.id,
        &shared.stats.decoy_hy2,
        request_bytes,
        &shared.hy2_decoy,
        &stream.backlog,
        HY2_DECOY_HOLD,
    )
    .await?;
    if nth == HY2_UNAUTH_DECOYS && !authed.load(Ordering::Acquire) {
        let _ = egress.send(Egress::Close).await;
    }
    Ok(())
}

/// The decoy answer to any request that is not a successful /auth: the
/// same 200 page the TCP fallback serves (M5), like hysteria's masquerade.
///
/// `伪装 Hy2`: counted here, once per decoy answer, after it is queued. The
/// bytes are the HTTP/3 request the client sent and the response frames
/// (QUIC and UDP overhead excluded).
///
/// At most HY2_DECOY_SLOTS answers are in flight at once, from all sources
/// together, and they are rate limited; a request over either limit has its
/// stream reset instead. A slot is kept until the answer has been packetized
/// (or `hold` passes), so it is the bytes on the wire that are bounded.
async fn serve_h3_page(
    egress: &tokio::sync::mpsc::Sender<Egress>,
    id: u64,
    decoy: &crate::stats::DecoyMeter,
    request_bytes: u64,
    gate: &DecoyGate,
    backlog: &quic::Backlog,
    hold: Duration,
) -> Result<()> {
    let Some(_slot) = gate.admit() else {
        let _ = egress.send(Egress::Abort { id }).await;
        return Ok(());
    };
    let hdr = crate::h3::headers_frame(&[
        (b":status", b"200"),
        (b"content-type", b"text/html; charset=utf-8"),
        (b"content-length", PAGE.len().to_string().as_bytes()),
    ]);
    let data = crate::h3::data_frame(PAGE);
    let mut body = hdr;
    body.extend(data);
    let sent = body.len() as u64;
    backlog.add(body.len());
    egress
        .send(Egress::Stream {
            id,
            data: body,
            fin: true,
        })
        .await
        .map_err(|_| err!("egress"))?;
    decoy.add(request_bytes, sent);
    let _ = tokio::time::timeout(hold, backlog.wait_below(1)).await;
    Ok(())
}

/// Unpacketized bytes one Hy2 stream may queue. A loop iteration sends at
/// most 64 packets (~70 KiB), so this keeps the sender busy without letting
/// a fast origin buffer the whole download in memory.
const HY2_STREAM_BACKLOG: usize = 256 * 1024;

async fn relay_quic(
    mut stream: quic::StreamOut,
    dest: TcpStream,
    already: usize,
    first: Vec<u8>,
    egress: tokio::sync::mpsc::Sender<Egress>,
    pool: Arc<Pool>,
    bw: Arc<Bandwidth>,
    conn: &Conn,
) -> Result<()> {
    let (dr, mut dw) = dest.into_split();
    if first.len() > already {
        if let Err(e) = dw.write_all(&first[already..]).await {
            conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
            return Err(e.into());
        }
        conn.add_up(first.len() - already);
    }
    let id = stream.id;
    let up = async {
        let mut nup = 0usize;
        let mut up_pacer = Pacer::new();
        let mut fin = false;
        while let Some(chunk) = stream.recv.recv().await {
            if !chunk.data.is_empty() {
                // H15: Hy2 upload counts against the global up cap. Holding
                // the chunk here holds QUIC flow-control credit, which is
                // what slows the client down.
                pace(&mut up_pacer, &bw, false, chunk.data.len()).await;
                if let Err(e) = dw.write_all(&chunk.data).await {
                    conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                    return Err(e.into());
                }
                conn.add_up(chunk.data.len());
                nup += chunk.data.len();
            }
            if chunk.fin {
                fin = true;
                break;
            }
        }
        if !fin {
            // The client reset its side (or the connection went away): it
            // abandoned the request, so tear the stream down.
            conn.end(stats::EndBy::ClientReset);
            return Err(err!("stream reset"));
        }
        conn.end(stats::EndBy::Client);
        // Client FIN: pass the half-close on. An origin that waits for EOF
        // (most servers do, after a keep-alive request) then closes its side
        // and the download below ends; without this the relay sat idle for
        // the whole 300 s idle timeout and kept its stream credit.
        let _ = dw.shutdown().await;
        Ok::<usize, Error>(nup)
    };
    let backlog = Arc::clone(&stream.backlog);
    let down = async {
        let mut ndown = 0usize;
        // Bytes queued on the QUIC stream but not yet packetized are charged
        // to the pool here, so the send queue counts against the budget.
        let credit = pool.reservation();
        loop {
            backlog.wait_below(HY2_STREAM_BACKLOG).await;
            if backlog.is_stopped() {
                // STOP_SENDING: the client will discard anything more.
                conn.end(stats::EndBy::ClientReset);
                break;
            }
            credit.release(credit.bytes().saturating_sub(backlog.unsent()));
            if let Err(e) = dr.readable().await {
                conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                return Err(e.into());
            }
            let mut buf = pool.alloc_wait(Class::B8).await;
            let n = match dr.try_read(buf.buf_mut()) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    conn.end(stats::EndBy::from_io(stats::EndBy::OriginErr, &e));
                    return Err(e.into());
                }
            };
            if n == 0 {
                conn.end(stats::EndBy::Origin);
                let _ = egress
                    .send(Egress::Stream {
                        id,
                        data: Vec::new(),
                        fin: true,
                    })
                    .await;
                break;
            }
            pool.grow_wait(&credit, n).await;
            backlog.add(n);
            egress
                .send(Egress::Stream {
                    id,
                    data: buf.buf()[..n].to_vec(),
                    fin: false,
                })
                .await
                .map_err(|_| {
                    conn.end(stats::EndBy::QuicGone);
                    err!("egress")
                })?;
            conn.add_down(n);
            drop(buf);
            ndown += n;
        }
        Ok::<usize, Error>(ndown)
    };
    // A client FIN after the request is normal TCP: the upload is done and
    // the download must still be copied. `select!` would cancel that copy.
    // Hysteria runs the two directions as independent copies.
    // An error in either direction (origin write failed, client reset the
    // stream, origin read failed) ends the whole relay at once.
    let both = async { tokio::try_join!(up, down) };
    let (up_res, down_res) = tokio::select! {
        r = both => {
            if let Err(e) = r {
                // Anything not recorded at the source (a pool or pacer
                // failure) is reported as an error.
                if conn.end_by() == stats::EndBy::Unknown {
                    conn.end(stats::EndBy::from_error(stats::EndBy::Err, &e));
                }
                return Err(e);
            }
            let (u, d) = r.unwrap();
            (u, d)
        }
        // No relay idle timeout (0.8.2): a push connection such as mtalk
        // may stay silent for many minutes. A dead client is caught by the
        // QUIC idle timeout and `egress.closed()`, an abandoned stream by
        // STOP_SENDING / RESET_STREAM, and a dead origin by TCP keepalive.
        // The QUIC connection ended (idle timeout, peer close, reset): its
        // task dropped the egress receiver. Without this arm an idle origin
        // kept the relay, and with it the per-connection guards, alive for
        // the whole 300 s relay idle timeout.
        _ = egress.closed() => {
            conn.end(stats::EndBy::QuicGone);
            return Err(err!("connection closed"));
        }
        // STOP_SENDING (what sing-box and quic-go send when the app closes
        // its end) or a reset: the client discards anything more, so reading
        // an idle origin only holds the stream and its credit.
        _ = backlog.stopped() => {
            conn.end(stats::EndBy::ClientReset);
            return Err(err!("stream stopped"));
        }
    };
    if util::pool_log() {
        ::log::info!("hy2 relay {id} up {up_res:?} down {down_res:?}");
    }
    Ok(())
}

// Pool class is referenced so a full-load path can allocate relay buffers
// without the compiler dropping the import on a later edit.
#[allow(dead_code)]
fn pool_class() -> Class {
    Class::B8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{BytesIn, StreamOut};
    use tokio::io::AsyncReadExt;

    #[test]
    fn per_ip_key_groups_ipv6_by_slash64_and_unmaps_v4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let m: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ip_key(m), "192.0.2.7".parse::<IpAddr>().unwrap());
    }

    fn decoy_test_shared(name: &str) -> Arc<Shared> {
        let dir = std::env::temp_dir().join(format!("nexus-decoy-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let opts = crate::cli::Opts::parse(&[
            "nexus".to_string(),
            "--db".to_string(),
            dir.join("nexus.db").display().to_string(),
        ])
        .unwrap();
        let mut cfg = Config::default();
        cfg.domain = "proxy.example.com".into();
        cfg.limits.bw_up = Some(12_500_000);
        cfg.limits.bw_down = Some(12_500_000);
        cfg.reality_sk = Some([7u8; 32]);
        cfg.short_id = Some([1u8; 8]);
        Arc::new(Shared::from_config(opts, cfg).unwrap())
    }

    /// `伪装 VLESS`: a probe with the wrong SNI is answered with the decoy
    /// (no certificate yet: an unrecognized_name alert). One count, the
    /// ClientHello record up, the alert down, nothing on the user meters.
    #[tokio::test]
    async fn vless_decoy_counts_one_exchange_with_wire_bytes() {
        use tokio::io::AsyncWriteExt;
        let shared = decoy_test_shared("vless");
        let hello = crate::tls::clienthello::build_client_hello(
            &[3u8; 32],
            &[4u8; 32],
            &[5u8; 32],
            "not-our-domain.example",
            &[b"h2"],
            None,
        );
        let mut wire = vec![0x16, 3, 1];
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hello);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&wire).await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            got
        });
        let (sock, peer) = l.accept().await.unwrap();
        handle_tcp(sock, peer, Arc::clone(&shared)).await.unwrap();
        let got = client.await.unwrap();
        let d = shared.stats.decoy_vless.load();
        assert_eq!(d.count, 1);
        assert_eq!(d.up, 5 + hello.len() as u64);
        assert_eq!(d.down, got.len() as u64, "the alert record");
        assert_eq!(
            shared.stats.decoy_hy2.load(),
            crate::stats::DecoyUse::default()
        );
        // Nobody's traffic: the history has no user row for it.
        assert!(shared.stats.snapshot(util::now_unix()).is_empty());
    }

    /// `伪装 Hy2`: each decoy answer counts once, with the request bytes up
    /// and the queued response bytes down; a closed connection counts nothing.
    #[tokio::test]
    async fn hy2_decoy_counts_each_answer_with_its_bytes() {
        let meter = crate::stats::DecoyMeter::default();
        let gate = DecoyGate::new(2);
        let backlog = quic::Backlog::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let hold = Duration::ZERO;
        serve_h3_page(&tx, 0, &meter, 77, &gate, &backlog, hold)
            .await
            .unwrap();
        let sent = match rx.recv().await.unwrap() {
            Egress::Stream { data, fin, .. } => {
                assert!(fin);
                data.len() as u64
            }
            _ => panic!("expected a stream write"),
        };
        serve_h3_page(&tx, 4, &meter, 23, &gate, &backlog, hold)
            .await
            .unwrap();
        let _ = rx.recv().await.unwrap();
        let d = meter.load();
        assert_eq!((d.count, d.up, d.down), (2, 100, sent * 2));
        drop(rx);
        assert!(serve_h3_page(&tx, 8, &meter, 5, &gate, &backlog, hold)
            .await
            .is_err());
        assert_eq!(meter.load().count, 2, "a failed answer is not counted");
    }

    /// A refused device is a successful login, not a failed one: the order in
    /// `hy2_bidi` is credentials -> AuthBackoff::ok -> device admission, and
    /// admission has no access to the backoff table. A wrong password from the
    /// same source still counts as one failure, not as a continuation.
    #[test]
    fn device_limit_refusal_does_not_feed_auth_backoff() {
        use crate::devices::{Admission, Devices, EVICT_SILENCE_MS};
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let now = std::time::Instant::now();
        let mut backoff = AuthBackoff::default();
        // A mistyped password earlier: one strike.
        backoff.fail(ip, now);
        backoff.ok(ip); // correct password arrives: strikes cleared
        assert_eq!(backoff.len(), 0);

        let devices = Devices::new(1);
        let mk = || {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            (Arc::new(std::sync::atomic::AtomicU64::new(100_000)), tx, rx)
        };
        let (s1, t1, _r1) = mk();
        let _g = match devices.admit("u", "203.0.113.9:1".parse().unwrap(), s1, t1, 100_000) {
            Admission::Granted(g, _) => g,
            _ => panic!("first device refused"),
        };
        // Second login with valid credentials while the first is alive.
        backoff.ok(ip);
        let (s2, t2, _r2) = mk();
        let refused = devices.admit(
            "u",
            "203.0.113.9:2".parse().unwrap(),
            s2,
            t2,
            100_000 + EVICT_SILENCE_MS,
        );
        assert!(matches!(refused, Admission::Full { .. }));
        assert_eq!(backoff.len(), 0, "a refused device must leave no strike");
        assert!(!backoff.blocked(ip, now));
        // Many refusals in a row never block the source either.
        for _ in 0..20 {
            backoff.ok(ip);
            let (s, t, _r) = mk();
            let r = devices.admit("u", "203.0.113.9:3".parse().unwrap(), s, t, 100_000);
            assert!(matches!(r, Admission::Full { .. }));
        }
        assert!(!backoff.blocked(ip, now));
    }

    /// The decoy and pre-auth limits are fixed numbers, not settings.
    #[test]
    fn decoy_limits_are_the_fixed_values() {
        assert_eq!(FALLBACK_SLOTS, 2);
        assert_eq!(HY2_DECOY_SLOTS, 2);
        assert_eq!(PER_IP_SLOTS, 16, "browsers open many VLESS handshakes");
        assert_eq!(FALLBACK_TIMEOUT, Duration::from_secs(2));
        assert_eq!(HY2_AUTH_DEADLINE, Duration::from_secs(5));
        assert_eq!(HY2_DECOY_HOLD, Duration::from_secs(2));
        assert_eq!(H2_REST_MAX, 8192);
        assert_eq!(HY2_UNAUTH_DECOYS, 2);
        let shared = decoy_test_shared("limits");
        assert_eq!(shared.fallback_pool.limit(), 128 * 1024);
        assert_eq!(shared.hello_pool.limit(), HELLO_POOL);
    }

    #[test]
    fn decoy_gate_caps_concurrency_for_everyone_and_the_rate() {
        let gate = DecoyGate::new(2);
        let a = gate.admit().expect("first");
        let _b = gate.admit().expect("second");
        assert!(gate.admit().is_none(), "a third at once is refused");
        drop(a);
        assert!(gate.admit().is_some(), "a freed slot is usable again");
        // Rate: the burst, then refusals, even with every slot free.
        let gate = DecoyGate::new(1);
        for i in 0..DECOY_BURST {
            assert!(gate.admit().is_some(), "burst {i}");
        }
        assert!(gate.admit().is_none(), "the burst is spent");
    }

    /// An unauthenticated ClientHello is read in `hello_pool`: the VLESS and
    /// QUIC pools are never charged, and a full hello pool refuses without
    /// touching them.
    #[tokio::test]
    async fn client_hello_reads_use_their_own_pool() {
        let shared = decoy_test_shared("hellopool");
        let hello = crate::tls::clienthello::build_client_hello(
            &[3u8; 32],
            &[4u8; 32],
            &[5u8; 32],
            "proxy.example.com",
            &[b"h2"],
            None,
        );
        let mut wire = vec![0x16, 3, 1];
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hello);
        let mut rd = &wire[..];
        let (parsed, rest) = clienthello::read_records(&mut rd, &shared.hello_pool)
            .await
            .unwrap();
        assert_eq!(parsed.sni.as_deref(), Some("proxy.example.com"));
        assert!(rest.is_empty());
        assert!(
            shared.hello_pool.used() <= 4096,
            "at most the one cached block"
        );
        assert_eq!(shared.vless_pool.used(), 0);
        assert_eq!(shared.quic_pool.used(), 0);
        // Exhaust the hello pool: reads fail, proxy memory is untouched.
        let mut held = Vec::new();
        while let Some(b) = shared.hello_pool.alloc(Class::B4) {
            held.push(b);
        }
        let mut rd = &wire[..];
        assert!(clienthello::read_records(&mut rd, &shared.hello_pool)
            .await
            .is_err());
        assert_eq!(shared.vless_pool.used(), 0);
        assert!(shared.vless_pool.alloc(Class::B16).is_some());
    }

    #[tokio::test]
    async fn hy2_decoy_over_the_gate_resets_the_stream_and_counts_nothing() {
        let meter = crate::stats::DecoyMeter::default();
        let gate = DecoyGate::new(1);
        let _busy = gate.admit().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let backlog = quic::Backlog::default();
        serve_h3_page(&tx, 4, &meter, 9, &gate, &backlog, Duration::ZERO)
            .await
            .unwrap();
        assert!(matches!(rx.try_recv(), Ok(Egress::Abort { id: 4 })));
        assert!(rx.try_recv().is_err(), "no page was queued");
        assert_eq!(meter.load().count, 0);
    }

    /// An unauthenticated Hy2 connection gets two decoy answers (`/` and
    /// `/favicon.ico`), is closed after the second, and later streams are
    /// reset. An authenticated one is never limited this way.
    #[tokio::test]
    async fn unauthenticated_hy2_connection_is_closed_after_two_decoys() {
        let shared = decoy_test_shared("twodecoys");
        let peer: SocketAddr = "198.51.100.8:4433".parse().unwrap();
        let (etx, mut erx) = tokio::sync::mpsc::channel(32);
        let backlog = Arc::new(quic::Backlog::default());
        // Stand in for the connection task: packetizing frees the backlog.
        let pump_backlog = Arc::clone(&backlog);
        let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(msg) = erx.recv().await {
                let what = match msg {
                    Egress::Stream { id, data, .. } => {
                        pump_backlog.sent(data.len());
                        format!("stream {id}")
                    }
                    Egress::Abort { id } => format!("abort {id}"),
                    Egress::Close => "close".to_string(),
                    _ => "other".to_string(),
                };
                let _ = log_tx.send(what);
            }
        });
        let udp = Hy2Udp::new(
            etx.clone(),
            Arc::clone(&shared),
            peer,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            None,
        );
        let mk = |id: u64| {
            let (_t, rx) = tokio::sync::mpsc::channel::<BytesIn>(1);
            StreamOut {
                id,
                recv: rx,
                backlog: Arc::clone(&backlog),
            }
        };
        let authed = AtomicBool::new(false);
        for id in [0u64, 4, 8, 12] {
            let st = mk(id);
            tokio::time::timeout(
                Duration::from_secs(1),
                hy2_decoy(&st, 10, &shared, &etx, &authed, &udp),
            )
            .await
            .expect("not held for the hold time: the answer was packetized")
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut got = Vec::new();
        while let Ok(s) = log_rx.try_recv() {
            got.push(s);
        }
        assert_eq!(
            got,
            ["stream 0", "stream 4", "close", "abort 8", "abort 12"]
        );
        // Authenticated: unlimited by this rule.
        let udp2 = Hy2Udp::new(
            etx.clone(),
            Arc::clone(&shared),
            peer,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            None,
        );
        let authed = AtomicBool::new(true);
        for id in [0u64, 4, 8] {
            let st = mk(id);
            hy2_decoy(&st, 10, &shared, &etx, &authed, &udp2)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut got = Vec::new();
        while let Ok(s) = log_rx.try_recv() {
            got.push(s);
        }
        assert_eq!(got, ["stream 0", "stream 4", "stream 8"]);
    }

    /// H2: a QUIC connection that never sends a successful /auth is closed
    /// at the auth deadline (PINGs do not reach this layer and cannot keep
    /// it), and its unauthenticated slot goes back to the source's limit.
    #[tokio::test]
    async fn unauthenticated_hy2_connection_is_closed_at_the_deadline() {
        let shared = decoy_test_shared("authdeadline");
        let table = crate::quic::UnauthTable::default();
        let peer: SocketAddr = "198.51.100.7:4433".parse().unwrap();
        let slot = table.take(peer, 8, 1).unwrap();
        assert!(table.take(peer, 8, 1).is_none(), "per-source cap holds");
        let (_itx, irx) = tokio::sync::mpsc::channel(4);
        let (etx, mut erx) = tokio::sync::mpsc::channel(16);
        let session = QuicSession {
            ingress: irx,
            egress: etx,
            peer,
            last_rx: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            unauth: Some(slot),
        };
        let started = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(5),
            hy2_session_until(session, Arc::clone(&shared), Duration::from_millis(150)),
        )
        .await
        .expect("the session must end at the deadline")
        .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(150));
        let mut closed = false;
        while let Ok(msg) = erx.try_recv() {
            if matches!(msg, Egress::Close) {
                closed = true;
            }
        }
        assert!(closed, "the connection is closed, not left open");
        assert_eq!(table.total(), 0, "the slot is released");
        assert!(table.take(peer, 8, 1).is_some());
    }

    /// M3: a client stream that never completes its request is reset after
    /// the request deadline instead of waiting forever.
    #[tokio::test]
    async fn incomplete_request_chunk_times_out_and_resets_the_stream() {
        let (_tx, rx) = tokio::sync::mpsc::channel::<crate::quic::BytesIn>(4);
        let mut stream = crate::quic::StreamOut {
            id: 8,
            recv: rx,
            backlog: Default::default(),
        };
        let (etx, mut erx) = tokio::sync::mpsc::channel(4);
        let by = tokio::time::Instant::now() + Duration::from_millis(50);
        assert!(recv_request_chunk(&mut stream, &etx, by, b"")
            .await
            .is_none());
        assert!(matches!(erx.try_recv(), Ok(Egress::Abort { id: 8 })));
    }

    #[test]
    fn global_vless_cap_is_users_times_per_user_bounded_by_memory() {
        assert_eq!(global_vless_cap(2, 512, 2451), 1024);
        assert_eq!(global_vless_cap(10, 512, 2451), 2451);
        assert_eq!(global_vless_cap(0, 512, 2451), 1);
        assert_eq!(global_vless_cap(usize::MAX, u32::MAX, 64), 64);
    }

    #[tokio::test]
    async fn upload_fin_does_not_cancel_the_hy2_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (mut rd, mut wr) = sock.into_split();
            let mut buf = [0u8; 32];
            let n = rd.read(&mut buf).await.unwrap();
            assert!(n > 0);
            tokio::time::sleep(Duration::from_millis(40)).await;
            wr.write_all(&[9u8; 64 * 1024]).await.unwrap();
        });
        let dest = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(BytesIn {
            data: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            fin: true,
        })
        .await
        .unwrap();
        drop(tx);
        let (etx, mut erx) = tokio::sync::mpsc::channel(16);
        let pool = Pool::new(1024 * 1024);
        relay_quic(
            StreamOut {
                id: 4,
                recv: rx,
                backlog: Default::default(),
            },
            dest,
            0,
            Vec::new(),
            etx,
            pool,
            Bandwidth::new(1 << 30, 1 << 30),
            &UserMeter::new("t").open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "origin:80"),
        )
        .await
        .unwrap();
        let mut got = 0usize;
        let mut saw_fin = false;
        while let Some(msg) = erx.recv().await {
            if let Egress::Stream { data, fin, .. } = msg {
                got += data.len();
                if fin {
                    saw_fin = true;
                    break;
                }
            }
        }
        assert!(saw_fin);
        assert_eq!(got, 64 * 1024);
        origin.await.unwrap();
    }

    /// The QUIC connection died (its task dropped the egress receiver) while
    /// the origin is silent and the client stream was never finished. The
    /// relay must end at once, not after the 300 s relay idle timeout:
    /// every task still alive keeps its connection counted in `stat`.
    #[tokio::test]
    async fn relay_quic_ends_when_the_quic_connection_is_gone() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accepts and then says nothing, like an idle push connection.
        let origin = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(sock);
        });
        let dest = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (_tx, rx) = tokio::sync::mpsc::channel::<BytesIn>(4);
        let (etx, erx) = tokio::sync::mpsc::channel(16);
        let pool = Pool::new(1024 * 1024);
        let meter =
            UserMeter::new("t").open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "origin:80");
        let relay = relay_quic(
            StreamOut {
                id: 4,
                recv: rx,
                backlog: Default::default(),
            },
            dest,
            0,
            Vec::new(),
            etx,
            pool,
            Bandwidth::new(1 << 30, 1 << 30),
            &meter,
        );
        let mut relay = std::pin::pin!(relay);
        // Alive while the connection is.
        assert!(tokio::time::timeout(Duration::from_millis(300), &mut relay)
            .await
            .is_err());
        drop(erx); // run_conn returned
        let res = tokio::time::timeout(Duration::from_secs(5), &mut relay)
            .await
            .expect("relay must end once the connection is gone");
        assert!(res.is_err());
        origin.abort();
    }

    /// Runs `relay_quic` against an origin that only answers `origin_fn`'s
    /// socket and returns the pieces the half-close tests need.
    async fn relay_pair() -> (
        tokio::net::TcpListener,
        TcpStream,
        tokio::sync::mpsc::Sender<BytesIn>,
        StreamOut,
        tokio::sync::mpsc::Sender<Egress>,
        tokio::sync::mpsc::Receiver<Egress>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dest = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let (etx, erx) = tokio::sync::mpsc::channel(16);
        let stream = StreamOut {
            id: 4,
            recv: rx,
            backlog: Default::default(),
        };
        (listener, dest, tx, stream, etx, erx)
    }

    /// A client FIN must reach the origin as a TCP FIN. An origin that waits
    /// for EOF (an idle keep-alive server, `nc`) then closes, the relay ends
    /// by itself, and the stream credit comes back, instead of sitting for
    /// the 300 s idle timeout.
    #[tokio::test]
    async fn client_fin_is_forwarded_to_the_origin_and_ends_the_relay() {
        let (listener, dest, tx, stream, etx, mut erx) = relay_pair().await;
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            // Returns only when the relay half-closes towards us.
            sock.read_to_end(&mut got).await.unwrap();
            got
        });
        tx.send(BytesIn {
            data: b"hello".to_vec(),
            fin: true,
        })
        .await
        .unwrap();
        let meter = UserMeter::new("t").open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "o:80");
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            relay_quic(
                stream,
                dest,
                0,
                Vec::new(),
                etx,
                Pool::new(1024 * 1024),
                Bandwidth::new(1 << 30, 1 << 30),
                &meter,
            ),
        )
        .await
        .expect("relay must end after the origin saw the FIN and closed");
        res.unwrap();
        assert_eq!(origin.await.unwrap(), b"hello");
        let mut saw_fin = false;
        while let Ok(msg) = erx.try_recv() {
            if let Egress::Stream { fin: true, .. } = msg {
                saw_fin = true;
            }
        }
        assert!(saw_fin, "the client gets the origin's FIN");
    }

    /// STOP_SENDING from the client (quic-go CancelRead, sent by sing-box on
    /// every close) ends the relay even though the origin stays silent.
    #[tokio::test]
    async fn stop_sending_ends_a_relay_waiting_on_a_silent_origin() {
        let (listener, dest, _tx, stream, etx, _erx) = relay_pair().await;
        let _origin = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(sock);
        });
        let backlog = Arc::clone(&stream.backlog);
        let meter = UserMeter::new("t").open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "o:80");
        let relay = relay_quic(
            stream,
            dest,
            0,
            Vec::new(),
            etx,
            Pool::new(1024 * 1024),
            Bandwidth::new(1 << 30, 1 << 30),
            &meter,
        );
        let mut relay = std::pin::pin!(relay);
        assert!(tokio::time::timeout(Duration::from_millis(300), &mut relay)
            .await
            .is_err());
        backlog.stop();
        let res = tokio::time::timeout(Duration::from_secs(5), &mut relay)
            .await
            .expect("stopped stream must end the relay");
        assert!(res.is_err());
    }

    /// A client RESET_STREAM (the receive channel closes without a FIN)
    /// abandons the request: tear the relay down.
    #[tokio::test]
    async fn client_reset_ends_the_relay() {
        let (listener, dest, tx, stream, etx, _erx) = relay_pair().await;
        let _origin = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(sock);
        });
        let meter = UserMeter::new("t").open(Proto::Hy2, "127.0.0.1:1".parse().unwrap(), "o:80");
        drop(tx);
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            relay_quic(
                stream,
                dest,
                0,
                Vec::new(),
                etx,
                Pool::new(1024 * 1024),
                Bandwidth::new(1 << 30, 1 << 30),
                &meter,
            ),
        )
        .await
        .expect("reset stream must end the relay");
        assert!(res.is_err());
    }

    /// An accepted client socket gets the keepalive schedule, which is what
    /// replaces the removed 300 s VLESS relay idle timeout.
    #[tokio::test]
    async fn accepted_client_sockets_get_tcp_keepalive() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (sock, _) = listener.accept().await.unwrap();
        assert_eq!(udpbuf::keepalive_settings(sock.as_raw_fd()).unwrap().0, 0);
        client_keepalive(&sock);
        assert_eq!(
            udpbuf::keepalive_settings(sock.as_raw_fd()).unwrap(),
            (
                1,
                udpbuf::KEEPALIVE_IDLE_SECS,
                udpbuf::KEEPALIVE_INTVL_SECS,
                udpbuf::KEEPALIVE_COUNT
            )
        );
    }

    #[test]
    fn auth_backoff_doubles_from_ten_seconds_without_a_cap() {
        let mut b = AuthBackoff::default();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let t0 = std::time::Instant::now();
        assert!(!b.blocked(ip, t0));
        // 10 s, 20 s, 40 s, ... doubling per failure, far past 5 minutes.
        let mut want = Duration::from_secs(10);
        for _ in 0..12 {
            b.fail(ip, t0);
            assert!(
                b.blocked(ip, t0 + want - Duration::from_millis(1)),
                "{want:?}"
            );
            assert!(!b.blocked(ip, t0 + want), "{want:?}");
            want *= 2;
        }
        assert!(want > Duration::from_secs(3600), "no 5-minute cap");
        // Hundreds of failures cannot overflow: still blocked, no panic.
        for _ in 0..500 {
            b.fail(ip, t0);
        }
        assert!(b.blocked(ip, t0 + Duration::from_secs(365 * 86400)));
        // A successful login clears it.
        b.ok(ip);
        assert!(!b.blocked(ip, t0));
        b.fail(ip, t0);
        assert!(b.blocked(ip, t0 + Duration::from_secs(9)));
        assert!(!b.blocked(ip, t0 + Duration::from_secs(10)), "starts over");
    }

    #[test]
    fn auth_backoff_forgets_after_a_day_of_quiet() {
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let t0 = std::time::Instant::now();
        let day = Duration::from_secs(24 * 3600);
        let mut b = AuthBackoff::default();
        for _ in 0..5 {
            b.fail(ip, t0); // 5th failure: blocked 160 s
        }
        let end = t0 + Duration::from_secs(160);
        // Failing again a minute after the block ends keeps counting.
        b.fail(ip, end + Duration::from_secs(60));
        let end2 = end + Duration::from_secs(60) + Duration::from_secs(320);
        assert!(b.blocked(ip, end2 - Duration::from_secs(1)));
        // 24 h after that block expires with no failure: the count is gone.
        b.fail(ip, end2 + day);
        let t = end2 + day;
        assert!(b.blocked(ip, t + Duration::from_secs(9)));
        assert!(!b.blocked(ip, t + Duration::from_secs(10)), "back to 10 s");
        // One second short of the day it is still remembered (20 s next).
        let mut b = AuthBackoff::default();
        b.fail(ip, t0);
        let t = t0 + Duration::from_secs(10) + day - Duration::from_secs(1);
        b.fail(ip, t);
        assert!(b.blocked(ip, t + Duration::from_secs(19)));
    }

    #[test]
    fn auth_backoff_ipv6_prefix_and_mapped_v4_share_a_key() {
        let t0 = std::time::Instant::now();
        let mut b = AuthBackoff::default();
        b.fail("2001:db8:1:2::1".parse().unwrap(), t0);
        assert!(b.blocked("2001:db8:1:2:ffff::9".parse().unwrap(), t0));
        assert!(!b.blocked("2001:db8:1:3::1".parse().unwrap(), t0));
        b.fail("::ffff:192.0.2.9".parse().unwrap(), t0);
        assert!(b.blocked("192.0.2.9".parse().unwrap(), t0));
    }

    #[test]
    fn auth_backoff_table_stays_bounded() {
        let t0 = std::time::Instant::now();
        let mut b = AuthBackoff::default();
        // Many sources failing at once: the table never grows past the cap,
        // and the newest source is still tracked.
        for i in 0..(AUTH_BACKOFF_MAX_IPS as u32 * 2) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            b.fail(ip, t0 + Duration::from_millis(i as u64));
            assert!(b.len() <= AUTH_BACKOFF_MAX_IPS);
            assert!(b.blocked(ip, t0 + Duration::from_millis(i as u64)));
        }
        assert_eq!(b.len(), AUTH_BACKOFF_MAX_IPS);
        // Entries that are long forgotten are swept when the table is full.
        let late = t0 + Duration::from_secs(2 * 24 * 3600);
        b.fail("198.51.100.1".parse().unwrap(), late);
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"pass", b"pass") && !ct_eq(b"pass", b"pasS") && !ct_eq(b"pass", b"pas"));
    }

    /// One Hy2 UDP session talking to two targets (hysteria's
    /// udpSessionEntry): one unconnected IPv4 socket, no IPv6 socket, and the
    /// replies of both come back, including one still in flight when the
    /// client moved on. A target named by domain is answered with that name.
    #[tokio::test]
    async fn hy2_udp_session_with_two_targets_keeps_one_socket_and_both_replies() {
        let dir = std::env::temp_dir().join(format!("nexus-udp2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let opts = crate::cli::Opts::parse(&[
            "nexus".to_string(),
            "--db".to_string(),
            dir.join("nexus.db").display().to_string(),
            "--allow-loopback".to_string(),
        ])
        .unwrap();
        let mut cfg = Config::default();
        cfg.domain = "proxy.example.com".into();
        cfg.limits.bw_up = Some(12_500_000);
        cfg.limits.bw_down = Some(12_500_000);
        cfg.reality_sk = Some([7u8; 32]);
        cfg.short_id = Some([1u8; 8]);
        let shared = Arc::new(Shared::from_config(opts, cfg).unwrap());

        // Two echo servers; the first answers late, after the client has
        // already sent to the second.
        async fn echo(delay: u64) -> u16 {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = s.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    let Ok((n, from)) = s.recv_from(&mut b).await else {
                        return;
                    };
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let _ = s.send_to(&b[..n], from).await;
                }
            });
            port
        }
        let pa = echo(150).await;
        let pb = echo(0).await;

        let (etx, mut erx) = tokio::sync::mpsc::channel(64);
        let udp = Arc::new(Hy2Udp::new(
            etx,
            Arc::clone(&shared),
            "127.0.0.1:1".parse().unwrap(),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            None,
        ));
        *udp.user.lock().unwrap() = Some(stats::UserMeter::new("t"));

        let a = format!("127.0.0.1:{pa}");
        let b = format!("localhost:{pb}");
        udp.send_udp(1, &a, b"to-a").await.unwrap();
        udp.send_udp(1, &b, b"to-b").await.unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            let Some(Egress::Datagram(d)) =
                tokio::time::timeout(Duration::from_secs(3), erx.recv())
                    .await
                    .unwrap()
            else {
                panic!("no datagram");
            };
            let m = crate::hy2::parse_udp(&d).unwrap();
            assert_eq!(m.session, 1);
            got.push((m.addr, m.data));
        }
        got.sort();
        let mut want = vec![(a.clone(), b"to-a".to_vec()), (b.clone(), b"to-b".to_vec())];
        want.sort();
        assert_eq!(got, want);
        let conn = {
            let g = udp.inner.lock().await;
            assert_eq!(g.socks.len(), 1);
            let s = g.socks.get(&1).unwrap();
            assert!(s.v4.is_some());
            assert!(s.v6.is_none());
            assert_eq!(s.readers.len(), 1);
            assert_eq!(s.targets.len(), 2);
            Arc::clone(&s.core.conn)
        };
        // The connection going away closes the session and its socket.
        udp.release().await;
        assert!(udp.inner.lock().await.socks.is_empty());
        assert_eq!(conn.end_by(), stats::EndBy::QuicGone);
    }
}
