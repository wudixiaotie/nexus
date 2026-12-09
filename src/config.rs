//! Binary state file. There is no text config.
//!
//! Default path is `/var/lib/nexus/nexus.db` (`--db`). The file is not meant
//! to be edited by hand. `nexus config ...` is the only writer besides the
//! daemon, which updates the ACME account key and the certificate.
//!
//! Layout, all multi-byte integers big-endian:
//! ```text
//! 0..4    magic b"NXDB"
//! 4..6    format version = 1
//! 6..10   body length
//! 10..26  first 16 bytes of SHA-256(body)
//! 26..    body
//! ```
//! Body: domain, optional Reality key and short_id, users, optional ACME
//! account key, certificate chain, certificate key, optional validity window,
//! optional bandwidth (up and down, bytes/s), optional memory overrides.
//!
//! Writes are atomic: temp file in the same directory, fsync, rename, fsync
//! the directory. Mode is 0600.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::crypto::{self, x25519_public};
use crate::limit::{self, Input, Plan};
use crate::util::{self, hex_encode, uuid_format};
use crate::{Error, Result};

const MAGIC: &[u8; 4] = b"NXDB";
const VERSION: u16 = 1;
const HEADER: usize = 26;
const SUM_LEN: usize = 16;

#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub uuid: [u8; 16],
    pub password: String,
}

/// Manual overrides. `None` means "derive it".
#[derive(Clone, Debug, Default)]
pub struct Limits {
    /// Client → nexus, bytes/s. Required before the daemon will start.
    pub bw_up: Option<u64>,
    /// Nexus → client, bytes/s.
    pub bw_down: Option<u64>,
    pub fraction_ppm: Option<u32>,
    pub ceiling: Option<u64>,
    pub rtt_ms: Option<u32>,
    pub headroom_x100: Option<u32>,
    pub vless_pool: Option<u64>,
    pub quic_pool: Option<u64>,
    pub sessions: Option<u32>,
    pub quic_window: Option<u64>,
    pub stream_window: Option<u64>,
    pub per_conn_cap: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub domain: String,
    pub reality_sk: Option<[u8; 32]>,
    pub short_id: Option<[u8; 8]>,
    pub users: Vec<User>,
    pub acme_sk_pkcs8: Option<Vec<u8>>,
    /// Leaf first, then intermediates.
    pub certs: Vec<Vec<u8>>,
    pub cert_key_pkcs8: Option<Vec<u8>>,
    pub cert_not_before: Option<u64>,
    pub cert_not_after: Option<u64>,
    pub limits: Limits,
    /// Contact address sent to the ACME server, when set.
    pub acme_email: Option<String>,
    /// ACME directory URL. Empty means the daemon flag or the Let's Encrypt default.
    pub acme_directory: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            domain: String::new(),
            reality_sk: None,
            short_id: None,
            users: Vec::new(),
            acme_sk_pkcs8: None,
            certs: Vec::new(),
            cert_key_pkcs8: None,
            cert_not_before: None,
            cert_not_after: None,
            limits: Limits::default(),
            acme_email: None,
            acme_directory: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(err!("database {} does not exist", path.display()));
            }
            Err(e) => return Err(e.into()),
        };
        Self::decode(&bytes)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = self.encode_body()?;
        if body.len() > u32::MAX as usize {
            return Err(err!("database body too large"));
        }
        let sum = crypto::sha256(&body);
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&sum[..SUM_LEN]);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER {
            return Err(err!("database truncated"));
        }
        if &bytes[0..4] != MAGIC {
            return Err(err!("database magic mismatch"));
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != VERSION {
            return Err(err!("database version {version} is not supported"));
        }
        let body_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        if bytes.len() != HEADER + body_len {
            return Err(err!("database length mismatch"));
        }
        let body = &bytes[HEADER..];
        let sum = crypto::sha256(body);
        if sum[..SUM_LEN] != bytes[10..26] {
            return Err(err!("database checksum mismatch"));
        }
        Self::decode_body(body)
    }

    fn encode_body(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        put_str(&mut body, &self.domain)?;
        let mut flags = 0u8;
        if self.reality_sk.is_some() {
            flags |= 0x01;
        }
        if self.acme_sk_pkcs8.is_some() {
            flags |= 0x02;
        }
        if self.cert_key_pkcs8.is_some() {
            flags |= 0x04;
        }
        if self.cert_not_before.is_some() && self.cert_not_after.is_some() {
            flags |= 0x08;
        }
        if self.limits.bw_up.is_some() && self.limits.bw_down.is_some() {
            flags |= 0x10;
        }
        if self.limits.has_override() {
            flags |= 0x20;
        }
        if self.acme_email.is_some() || self.acme_directory.is_some() {
            flags |= 0x40;
        }
        body.push(flags);
        if let Some(sk) = &self.reality_sk {
            body.extend_from_slice(sk);
            let sid = self
                .short_id
                .ok_or_else(|| err!("reality key without short_id"))?;
            body.extend_from_slice(&sid);
        }
        if self.users.len() > u16::MAX as usize {
            return Err(err!("too many users"));
        }
        body.extend_from_slice(&(self.users.len() as u16).to_be_bytes());
        for user in &self.users {
            put_str(&mut body, &user.name)?;
            body.extend_from_slice(&user.uuid);
            put_str(&mut body, &user.password)?;
        }
        if let Some(sk) = &self.acme_sk_pkcs8 {
            put_blob(&mut body, sk)?;
        }
        if self.certs.len() > u16::MAX as usize {
            return Err(err!("too many certificates"));
        }
        body.extend_from_slice(&(self.certs.len() as u16).to_be_bytes());
        for cert in &self.certs {
            put_blob(&mut body, cert)?;
        }
        if let Some(key) = &self.cert_key_pkcs8 {
            put_blob(&mut body, key)?;
        }
        if flags & 0x08 != 0 {
            body.extend_from_slice(&self.cert_not_before.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&self.cert_not_after.unwrap_or(0).to_be_bytes());
        }
        if flags & 0x10 != 0 {
            body.extend_from_slice(&self.limits.bw_up.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&self.limits.bw_down.unwrap_or(0).to_be_bytes());
        }
        if flags & 0x20 != 0 {
            put_u32(&mut body, self.limits.fraction_ppm.unwrap_or(0));
            body.extend_from_slice(&self.limits.ceiling.unwrap_or(0).to_be_bytes());
            put_u32(&mut body, self.limits.rtt_ms.unwrap_or(0));
            put_u32(&mut body, self.limits.headroom_x100.unwrap_or(0));
            body.extend_from_slice(&self.limits.vless_pool.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&self.limits.quic_pool.unwrap_or(0).to_be_bytes());
            put_u32(&mut body, self.limits.sessions.unwrap_or(0));
            body.extend_from_slice(&self.limits.quic_window.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&self.limits.stream_window.unwrap_or(0).to_be_bytes());
            body.extend_from_slice(&self.limits.per_conn_cap.unwrap_or(0).to_be_bytes());
        }
        if flags & 0x40 != 0 {
            put_str(&mut body, self.acme_email.as_deref().unwrap_or(""))?;
            put_str(&mut body, self.acme_directory.as_deref().unwrap_or(""))?;
        }
        Ok(body)
    }

    fn decode_body(mut body: &[u8]) -> Result<Self> {
        let mut cfg = Config::default();
        cfg.domain = take_str(&mut body)?;
        let flags = take_u8(&mut body)?;
        if flags & 0x01 != 0 {
            cfg.reality_sk = Some(take_array(&mut body)?);
            cfg.short_id = Some(take_array(&mut body)?);
        }
        let nusers = take_u16(&mut body)? as usize;
        for _ in 0..nusers {
            let name = take_str(&mut body)?;
            if !util::valid_name(&name) {
                return Err(err!("bad user name in database"));
            }
            cfg.users.push(User {
                name,
                uuid: take_array(&mut body)?,
                password: take_str(&mut body)?,
            });
        }
        if flags & 0x02 != 0 {
            cfg.acme_sk_pkcs8 = Some(take_blob(&mut body)?);
        }
        let ncerts = take_u16(&mut body)? as usize;
        for _ in 0..ncerts {
            cfg.certs.push(take_blob(&mut body)?);
        }
        if flags & 0x04 != 0 {
            cfg.cert_key_pkcs8 = Some(take_blob(&mut body)?);
        }
        if flags & 0x08 != 0 {
            cfg.cert_not_before = Some(take_u64(&mut body)?);
            cfg.cert_not_after = Some(take_u64(&mut body)?);
        }
        if flags & 0x10 != 0 {
            cfg.limits.bw_up = Some(take_u64(&mut body)?);
            cfg.limits.bw_down = Some(take_u64(&mut body)?);
        }
        if flags & 0x20 != 0 {
            cfg.limits.fraction_ppm = opt_u32(take_u32(&mut body)?);
            cfg.limits.ceiling = opt_u64(take_u64(&mut body)?);
            cfg.limits.rtt_ms = opt_u32(take_u32(&mut body)?);
            cfg.limits.headroom_x100 = opt_u32(take_u32(&mut body)?);
            cfg.limits.vless_pool = opt_u64(take_u64(&mut body)?);
            cfg.limits.quic_pool = opt_u64(take_u64(&mut body)?);
            cfg.limits.sessions = opt_u32(take_u32(&mut body)?);
            cfg.limits.quic_window = opt_u64(take_u64(&mut body)?);
            cfg.limits.stream_window = opt_u64(take_u64(&mut body)?);
            cfg.limits.per_conn_cap = opt_u64(take_u64(&mut body)?);
        }
        if flags & 0x40 != 0 {
            let email = take_str(&mut body)?;
            let directory = take_str(&mut body)?;
            if !email.is_empty() {
                cfg.acme_email = Some(email);
            }
            if !directory.is_empty() {
                cfg.acme_directory = Some(directory);
            }
        }
        if !body.is_empty() {
            return Err(err!("database trailing bytes"));
        }
        Ok(cfg)
    }

    pub fn store(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.encode()?)
    }

    /// Run-time integrity. A missing certificate is allowed.
    pub fn integrity(&self) -> Result<()> {
        if !util::valid_domain(&self.domain) {
            return Err(err!("domain is missing or not a hostname"));
        }
        if self.reality_sk.is_none() {
            return Err(err!(
                "reality private key is missing (nexus config gen reality)"
            ));
        }
        if self.short_id.is_none() {
            return Err(err!("reality short_id is missing"));
        }
        if self.users.is_empty() {
            return Err(err!(
                "at least one user is required (nexus config gen user <name>)"
            ));
        }
        self.require_bandwidth()?;
        Ok(())
    }

    pub fn require_bandwidth(&self) -> Result<(u64, u64)> {
        match (self.limits.bw_up, self.limits.bw_down) {
            (Some(up), Some(down)) if up > 0 && down > 0 => Ok((up, down)),
            _ => Err(err!(
                "VPS bandwidth is not set (nexus config set bandwidth UP DOWN)"
            )),
        }
    }

    pub fn memory_plan(&self) -> Plan {
        let (up, down) = self.require_bandwidth().unwrap_or((0, 0));
        let host = limit::host_memory();
        limit::size(&Input {
            mem_available: host.mem_available,
            cgroup_limit: host.cgroup_limit,
            bw_up: up,
            bw_down: down,
            fraction_ppm: self.limits.fraction_ppm,
            ceiling: self.limits.ceiling,
            rtt_ms: self.limits.rtt_ms,
            headroom_x100: self.limits.headroom_x100,
            baseline: limit::measure_baseline(),
            vless_pool: self.limits.vless_pool,
            quic_pool: self.limits.quic_pool,
            sessions: self.limits.sessions,
            quic_window: self.limits.quic_window,
            stream_window: self.limits.stream_window,
            per_conn_cap: self.limits.per_conn_cap,
        })
    }

    pub fn reality_public(&self) -> Option<[u8; 32]> {
        self.reality_sk.map(|sk| x25519_public(&sk))
    }

    pub fn user_by_uuid(&self, uuid: &[u8; 16]) -> Option<&User> {
        self.users.iter().find(|u| &u.uuid == uuid)
    }

    pub fn user_by_auth(&self, name: &str, password: &str) -> Option<&User> {
        self.users
            .iter()
            .find(|u| u.name == name && u.password == password)
    }

    pub fn cert_valid(&self, now: u64) -> bool {
        match (
            self.cert_not_before,
            self.cert_not_after,
            self.certs.first(),
            &self.cert_key_pkcs8,
        ) {
            (Some(b), Some(a), Some(_), Some(_)) => now >= b && now + 60 < a,
            _ => false,
        }
    }

    /// Renew when remaining lifetime is under one third of the total.
    pub fn cert_needs_renewal(&self, now: u64) -> bool {
        match (self.cert_not_before, self.cert_not_after) {
            (Some(b), Some(a)) if a > b && a > now => {
                let total = a - b;
                let left = a - now;
                left * 3 < total
            }
            (None, None) => true,
            _ => true,
        }
    }
}

impl Limits {
    fn has_override(&self) -> bool {
        self.fraction_ppm.is_some()
            || self.ceiling.is_some()
            || self.rtt_ms.is_some()
            || self.headroom_x100.is_some()
            || self.vless_pool.is_some()
            || self.quic_pool.is_some()
            || self.sessions.is_some()
            || self.quic_window.is_some()
            || self.stream_window.is_some()
            || self.per_conn_cap.is_some()
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn opt_u32(v: u32) -> Option<u32> {
    if v == 0 {
        None
    } else {
        Some(v)
    }
}

fn opt_u64(v: u64) -> Option<u64> {
    if v == 0 {
        None
    } else {
        Some(v)
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.len() > 255 {
        return Err(err!("string longer than 255 bytes"));
    }
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_blob(out: &mut Vec<u8>, blob: &[u8]) -> Result<()> {
    if blob.len() > 1024 * 1024 {
        return Err(err!("blob larger than 1 MiB"));
    }
    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    out.extend_from_slice(blob);
    Ok(())
}

fn take_u8(buf: &mut &[u8]) -> Result<u8> {
    if buf.is_empty() {
        return Err(err!("database truncated"));
    }
    let v = buf[0];
    *buf = &buf[1..];
    Ok(v)
}

fn take_u16(buf: &mut &[u8]) -> Result<u16> {
    if buf.len() < 2 {
        return Err(err!("database truncated"));
    }
    let v = u16::from_be_bytes([buf[0], buf[1]]);
    *buf = &buf[2..];
    Ok(v)
}

fn take_u32(buf: &mut &[u8]) -> Result<u32> {
    if buf.len() < 4 {
        return Err(err!("database truncated"));
    }
    let v = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(v)
}

fn take_u64(buf: &mut &[u8]) -> Result<u64> {
    if buf.len() < 8 {
        return Err(err!("database truncated"));
    }
    let v = u64::from_be_bytes(buf[..8].try_into().unwrap());
    *buf = &buf[8..];
    Ok(v)
}

fn take_array<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N]> {
    if buf.len() < N {
        return Err(err!("database truncated"));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[..N]);
    *buf = &buf[N..];
    Ok(out)
}

fn take_str(buf: &mut &[u8]) -> Result<String> {
    let n = take_u8(buf)? as usize;
    if buf.len() < n {
        return Err(err!("database truncated"));
    }
    let s = std::str::from_utf8(&buf[..n]).map_err(|_| err!("database string is not utf-8"))?;
    *buf = &buf[n..];
    Ok(s.to_string())
}

fn take_blob(buf: &mut &[u8]) -> Result<Vec<u8>> {
    let n = take_u32(buf)? as usize;
    if n > 1024 * 1024 || buf.len() < n {
        return Err(err!("database blob truncated or oversized"));
    }
    let out = buf[..n].to_vec();
    *buf = &buf[n..];
    Ok(out)
}

/// Exclusive lock on `<db>.lock`, held across a read-modify-write of the
/// DB so the CLI and the daemon's ACME renewal cannot lose each other's
/// changes (M12). Released on drop.
pub struct DbLock {
    _file: File,
}

impl DbLock {
    pub fn acquire(path: &Path) -> Result<DbLock> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".lock");
        let lock_path = path.with_file_name(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?;
        // Same owner as the DB, so a root CLI run does not lock the daemon out.
        if let Ok(meta) = fs::metadata(path) {
            let _ = std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()));
        }
        udpbuf::flock_exclusive(file.as_raw_fd())?;
        Ok(DbLock { _file: file })
    }
}

/// Write `data` to `path` atomically: a uniquely named temp file (O_EXCL)
/// in the same directory, fsync, rename, fsync the directory. An existing
/// file's owner and group are kept (H14): a root `nexus config ...` must
/// not leave the daemon's DB as root:root 0600.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    let owner = fs::metadata(path).ok().map(|m| (m.uid(), m.gid()));
    let tmp = tmp_path(path);
    let written = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Some((uid, gid)) = owner {
            let me = f.metadata()?;
            if me.uid() != uid || me.gid() != gid {
                std::os::unix::fs::fchown(&f, Some(uid), Some(gid)).map_err(|e| {
                    err!("cannot keep the database owner {uid}:{gid} ({e}); run as that user")
                })?;
            }
        }
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            let d = File::open(dir)?;
            d.sync_all()?;
        }
    }
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        hex_encode(&util::random::<6>())
    ));
    path.with_file_name(name)
}

pub fn cmd_set_domain(path: &Path, domain: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    if !util::valid_domain(domain) {
        return Err(err!("invalid domain"));
    }
    let mut cfg = load_or_empty(path)?;
    cfg.domain = domain.to_ascii_lowercase();
    cfg.store(path)?;
    println!("domain {}", cfg.domain);
    Ok(())
}

pub fn cmd_gen_reality(path: &Path, force: bool) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    if cfg.reality_sk.is_some() && !force {
        println!("reality already set");
        if let Some(pk) = cfg.reality_public() {
            println!("public_key {}", hex_encode(&pk));
        }
        if let Some(sid) = cfg.short_id {
            println!("short_id {}", hex_encode(&sid));
        }
        return Ok(());
    }
    let (sk, pk) = crate::crypto::x25519_generate();
    let sid: [u8; 8] = util::random();
    cfg.reality_sk = Some(sk);
    cfg.short_id = Some(sid);
    cfg.store(path)?;
    println!("public_key {}", hex_encode(&pk));
    println!("short_id {}", hex_encode(&sid));
    Ok(())
}

pub fn cmd_gen_user(path: &Path, name: &str, force: bool) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    if !util::valid_name(name) {
        return Err(err!("invalid user name"));
    }
    let mut cfg = load_or_empty(path)?;
    if cfg.users.iter().any(|u| u.name == name) {
        if !force {
            return Err(err!("user {name} already exists"));
        }
        cfg.users.retain(|u| u.name != name);
    }
    let user = User {
        name: name.to_string(),
        uuid: util::uuid_v4(),
        password: util::gen_password(),
    };
    println!("name {}", user.name);
    println!("uuid {}", uuid_format(&user.uuid));
    println!("password {}", user.password);
    cfg.users.push(user);
    cfg.store(path)
}

pub fn cmd_rm_user(path: &Path, name: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    let before = cfg.users.len();
    cfg.users.retain(|u| u.name != name);
    if cfg.users.len() == before {
        return Err(err!("no such user {name}"));
    }
    cfg.store(path)?;
    println!("removed {name}");
    Ok(())
}

pub fn cmd_set_bandwidth(path: &Path, up: &str, down: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let up = limit::parse_rate(up)?;
    let down = limit::parse_rate(down)?;
    if up == 0 || down == 0 {
        return Err(err!("bandwidth must be non-zero"));
    }
    let mut cfg = load_or_empty(path)?;
    cfg.limits.bw_up = Some(up);
    cfg.limits.bw_down = Some(down);
    cfg.store(path)?;
    println!("bandwidth up {up} down {down}");
    Ok(())
}

pub fn cmd_set_limit(path: &Path, key: &str, value: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    match key {
        "fraction" => cfg.limits.fraction_ppm = Some(limit::parse_fraction(value)?),
        "ceiling" => cfg.limits.ceiling = Some(limit::parse_bytes(value)?),
        "rtt" => cfg.limits.rtt_ms = Some(limit::parse_rtt(value)?),
        "headroom" => cfg.limits.headroom_x100 = Some(limit::parse_headroom(value)?),
        "vless-pool" => cfg.limits.vless_pool = Some(limit::parse_bytes(value)?),
        "quic-pool" => cfg.limits.quic_pool = Some(limit::parse_bytes(value)?),
        "sessions" => {
            let n: u32 = value
                .parse()
                .map_err(|_| err!("bad sessions {value}"))?;
            if n == 0 {
                return Err(err!("sessions must be non-zero"));
            }
            cfg.limits.sessions = Some(n);
        }
        "quic-window" => cfg.limits.quic_window = Some(limit::parse_bytes(value)?),
        "stream-window" => cfg.limits.stream_window = Some(limit::parse_bytes(value)?),
        "per-conn" => cfg.limits.per_conn_cap = Some(limit::parse_bytes(value)?),
        _ => {
            return Err(err!(
                "unknown limit {key} (fraction, ceiling, rtt, headroom, vless-pool, quic-pool, sessions, quic-window, stream-window, per-conn)"
            ))
        }
    }
    cfg.store(path)?;
    println!("limit {key} {value}");
    Ok(())
}

pub fn cmd_check(path: &Path) -> Result<()> {
    let cfg = Config::load(path)?;
    cfg.integrity()?;
    println!("ok");
    Ok(())
}

pub fn cmd_set_acme_email(path: &Path, email: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    if !email.contains('@') || email.contains(['"', '\\', ' ']) {
        return Err(err!("invalid acme email"));
    }
    let mut cfg = load_or_empty(path)?;
    cfg.acme_email = Some(email.to_string());
    cfg.store(path)?;
    println!("acme_email {email}");
    Ok(())
}

pub fn cmd_set_acme_directory(path: &Path, url: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    if !url.starts_with("https://") {
        return Err(err!("acme directory must be an https URL"));
    }
    let mut cfg = load_or_empty(path)?;
    cfg.acme_directory = Some(url.to_string());
    cfg.store(path)?;
    println!("acme_directory {url}");
    Ok(())
}

pub fn cmd_del_acme_email(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.acme_email = None;
    cfg.store(path)?;
    println!("acme_email cleared");
    Ok(())
}

pub fn cmd_del_acme_directory(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.acme_directory = None;
    cfg.store(path)?;
    println!("acme_directory cleared");
    Ok(())
}

pub fn cmd_del_limit(path: &Path, key: &str) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    match key {
        "fraction" => cfg.limits.fraction_ppm = None,
        "ceiling" => cfg.limits.ceiling = None,
        "rtt" => cfg.limits.rtt_ms = None,
        "headroom" => cfg.limits.headroom_x100 = None,
        "vless-pool" => cfg.limits.vless_pool = None,
        "quic-pool" => cfg.limits.quic_pool = None,
        "sessions" => cfg.limits.sessions = None,
        "quic-window" => cfg.limits.quic_window = None,
        "stream-window" => cfg.limits.stream_window = None,
        "per-conn" => cfg.limits.per_conn_cap = None,
        _ => return Err(err!("unknown limit {key}")),
    }
    cfg.store(path)?;
    println!("cleared limit {key}");
    Ok(())
}

pub fn cmd_show(path: &Path, reveal: bool) -> Result<()> {
    let cfg = Config::load(path)?;
    println!(
        "domain {}",
        if cfg.domain.is_empty() {
            "-"
        } else {
            &cfg.domain
        }
    );
    match cfg.reality_public() {
        Some(pk) => println!("reality_public {}", hex_encode(&pk)),
        None => println!("reality_public -"),
    }
    match cfg.short_id {
        Some(sid) => println!("short_id {}", hex_encode(&sid)),
        None => println!("short_id -"),
    }
    println!(
        "acme_account {}",
        if cfg.acme_sk_pkcs8.is_some() {
            "present"
        } else {
            "absent"
        }
    );
    match (cfg.cert_not_before, cfg.cert_not_after) {
        (Some(b), Some(a)) => println!(
            "cert not_before {b} not_after {a} chain {}",
            cfg.certs.len()
        ),
        _ => println!("cert absent"),
    }
    if reveal {
        match cfg.reality_sk {
            Some(sk) => println!("reality_private {}", hex_encode(&sk)),
            None => println!("reality_private -"),
        }
    } else {
        println!("reality_private redacted");
    }
    println!(
        "cert_private {}",
        if cfg.cert_key_pkcs8.is_some() {
            "present"
        } else {
            "absent"
        }
    );
    match &cfg.acme_email {
        Some(e) => println!("acme_email {e}"),
        None => println!("acme_email -"),
    }
    match &cfg.acme_directory {
        Some(u) => println!("acme_directory {u}"),
        None => println!("acme_directory default"),
    }
    match (cfg.limits.bw_up, cfg.limits.bw_down) {
        (Some(up), Some(down)) => {
            println!("bandwidth_up {up}");
            println!("bandwidth_down {down}");
            let plan = cfg.memory_plan();
            println!("{}", plan.line());
        }
        _ => println!("bandwidth unset"),
    }
    if let Some(v) = cfg.limits.fraction_ppm {
        println!("override fraction_ppm {v}");
    }
    if let Some(v) = cfg.limits.ceiling {
        println!("override ceiling {v}");
    }
    if let Some(v) = cfg.limits.rtt_ms {
        println!("override rtt_ms {v}");
    }
    if let Some(v) = cfg.limits.headroom_x100 {
        println!("override headroom_x100 {v}");
    }
    if let Some(v) = cfg.limits.vless_pool {
        println!("override vless_pool {v}");
    }
    if let Some(v) = cfg.limits.quic_pool {
        println!("override quic_pool {v}");
    }
    if let Some(v) = cfg.limits.sessions {
        println!("override sessions {v}");
    }
    if let Some(v) = cfg.limits.quic_window {
        println!("override quic_window {v}");
    }
    if let Some(v) = cfg.limits.stream_window {
        println!("override stream_window {v}");
    }
    if let Some(v) = cfg.limits.per_conn_cap {
        println!("override per_conn {v}");
    }
    for u in &cfg.users {
        let password = if reveal { u.password.as_str() } else { "***" };
        println!(
            "user {} uuid {} password {}",
            u.name,
            uuid_format(&u.uuid),
            password
        );
        if !cfg.domain.is_empty() {
            if let Some(pk) = cfg.reality_public() {
                let sid = cfg.short_id.map(|s| hex_encode(&s)).unwrap_or_default();
                println!(
                    "vless://{}@{}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp#{}",
                    uuid_format(&u.uuid),
                    cfg.domain,
                    cfg.domain,
                    hex_encode(&pk),
                    sid,
                    u.name
                );
            }
            if reveal {
                println!(
                    "hy2://{}:{}@{}:443?sni={}&alpn=h3#{}",
                    u.name, u.password, cfg.domain, cfg.domain, u.name
                );
            } else {
                println!(
                    "hy2://{}:***@{}:443?sni={}&alpn=h3#{}",
                    u.name, cfg.domain, cfg.domain, u.name
                );
            }
        }
    }
    Ok(())
}

fn load_or_empty(path: &Path) -> Result<Config> {
    match Config::load(path) {
        Ok(c) => Ok(c),
        Err(Error(msg)) if msg.contains("does not exist") => Ok(Config::default()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_mode() {
        let dir = std::env::temp_dir().join(format!("nexus-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        cmd_gen_reality(&path, false).unwrap();
        cmd_gen_user(&path, "alice", false).unwrap();
        assert!(Config::load(&path).unwrap().integrity().is_err());
        cmd_set_bandwidth(&path, "100mbit", "100mbit").unwrap();
        cmd_set_limit(&path, "rtt", "250ms").unwrap();
        cmd_set_acme_email(&path, "wudixiaotie@users.noreply.github.com").unwrap();
        cmd_set_acme_directory(&path, "https://acme-v02.api.letsencrypt.org/directory").unwrap();
        let before = Config::load(&path).unwrap().reality_sk;
        cmd_gen_reality(&path, false).unwrap();
        assert_eq!(Config::load(&path).unwrap().reality_sk, before);
        cmd_del_limit(&path, "rtt").unwrap();
        let cfg = Config::load(&path).unwrap();
        cfg.integrity().unwrap();
        assert_eq!(cfg.limits.bw_up, Some(12_500_000));
        assert_eq!(cfg.limits.bw_down, Some(12_500_000));
        assert_eq!(cfg.limits.rtt_ms, None);
        assert_eq!(cfg.acme_email.as_deref(), Some("wudixiaotie@users.noreply.github.com"));
        assert!(cfg
            .acme_directory
            .as_deref()
            .unwrap()
            .starts_with("https://"));
        let plan = cfg.memory_plan();
        assert!(plan.pool > 0 && plan.vless_cap > 0 && plan.quic_cap > 0);
        assert_eq!(cfg.domain, "example.com");
        assert!(cfg.reality_public().is_some());
        assert_eq!(cfg.users.len(), 1);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let raw = fs::read(&path).unwrap();
        assert_eq!(&raw[..4], b"NXDB");
        let again = Config::decode(&raw).unwrap();
        assert_eq!(again.users[0].uuid, cfg.users[0].uuid);
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(Config::decode(&tampered).is_err());
        cmd_rm_user(&path, "alice").unwrap();
        assert!(Config::load(&path).unwrap().integrity().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renewal_threshold() {
        let mut cfg = Config::default();
        cfg.cert_not_before = Some(0);
        cfg.cert_not_after = Some(90);
        assert!(!cfg.cert_needs_renewal(50)); // 40 left, total 90, 40*3=120 > 90
        assert!(cfg.cert_needs_renewal(70)); // 20 left, 60 < 90
        assert!(cfg.cert_needs_renewal(90));
    }

    #[test]
    fn db_lock_serializes_writers() {
        let dir = std::env::temp_dir().join(format!("nexus-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = dir.join("nexus.db");
        let held = super::DbLock::acquire(&db).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let db2 = db.clone();
        let t = std::thread::spawn(move || {
            let _l = super::DbLock::acquire(&db2).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "second writer got in"
        );
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("lock released");
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
