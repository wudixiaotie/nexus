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
//! optional bandwidth (up and down, bytes/s), optional memory overrides,
//! optional ACME email and directory, optional last ACME attempt (flag 0x80:
//! unix time, ok byte, short error text). A database written before the last
//! attempt existed simply has no flag 0x80 and reads as "never".
//!
//! Every writer (CLI and daemon) loads the whole struct, changes its own
//! fields and stores it under the database lock, so the attempt record
//! survives `nexus config` edits.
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
    /// Outcome of the last certificate order the daemon tried.
    pub acme_last: Option<AcmeAttempt>,
    /// Offset from UTC, in minutes, that `nexus stat <user>` uses to cut
    /// days. `None` means the default, Beijing time (UTC+8).
    pub tz_offset_min: Option<i16>,
    /// Most simultaneous Hy2 client connections per user. `None` means
    /// [`crate::devices::DEFAULT_LIMIT`].
    pub hy2_devices: Option<u32>,
    /// Most simultaneous VLESS sessions per user. `None` means
    /// [`crate::devices::DEFAULT_VLESS_SESSIONS`].
    pub vless_sessions: Option<u32>,
    /// Hy2 salamander obfuscation password. `None` means obfuscation is off.
    pub obfs_password: Option<String>,
    /// Outbound IPv6 switch (`ipv6 on|off`). Default off: nexus never dials
    /// global IPv6. On: the automatic route detection of v0.6.2 applies.
    pub ipv6_outbound: bool,
}

/// Day boundary offset when none is set and the host's local offset cannot
/// be read: Beijing time.
pub const DEFAULT_TZ_OFFSET_MIN: i16 = 8 * 60;

/// The host's current UTC offset in minutes, from the TZif file
/// `/etc/localtime` (systemd and most distributions; Alpine without tzdata
/// has none). None when it is missing or unreadable.
pub fn host_tz_offset_min() -> Option<i16> {
    let data = fs::read("/etc/localtime").ok()?;
    tzif_offset_at(&data, util::now_unix() as i64).map(|s| (s / 60) as i16)
}

/// Offset used when `timezone` is unset: the host's, else +08:00.
pub fn default_tz_offset_min() -> i16 {
    static TZ: std::sync::OnceLock<i16> = std::sync::OnceLock::new();
    *TZ.get_or_init(|| host_tz_offset_min().unwrap_or(DEFAULT_TZ_OFFSET_MIN))
}

/// UTC offset in seconds in effect at unix time `t` according to a TZif
/// file (RFC 8536): the type of the last transition at or before `t`, or the
/// first type before any transition. Version 2+ files use their 64-bit
/// block. The POSIX footer rule beyond the last transition is not evaluated
/// (zone files carry explicit transitions well past today). Offsets outside
/// ±14 h are rejected.
pub fn tzif_offset_at(data: &[u8], t: i64) -> Option<i32> {
    fn counts(h: &[u8]) -> Option<[usize; 6]> {
        if h.len() < 44 || &h[..4] != b"TZif" {
            return None;
        }
        let mut c = [0usize; 6];
        for (i, v) in c.iter_mut().enumerate() {
            let o = 20 + 4 * i;
            *v = u32::from_be_bytes(h[o..o + 4].try_into().ok()?) as usize;
        }
        Some(c)
    }
    // [isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt]
    let c1 = counts(data)?;
    let v1_len = |c: [usize; 6], tsize: usize| {
        c[3] * tsize + c[3] + c[4] * 6 + c[5] + c[2] * (tsize + 4) + c[1] + c[0]
    };
    let (block, c, tsize) = if data[4] >= b'2' {
        let second = 44 + v1_len(c1, 4);
        let c2 = counts(data.get(second..)?)?;
        (data.get(second + 44..)?, c2, 8)
    } else {
        (&data[44..], c1, 4)
    };
    let (timecnt, typecnt) = (c[3], c[4]);
    if typecnt == 0 || block.len() < timecnt * tsize + timecnt + typecnt * 6 {
        return None;
    }
    let time = |i: usize| -> i64 {
        let b = &block[i * tsize..(i + 1) * tsize];
        if tsize == 8 {
            i64::from_be_bytes(b.try_into().unwrap())
        } else {
            i32::from_be_bytes(b.try_into().unwrap()) as i64
        }
    };
    let idx_base = timecnt * tsize;
    let types = &block[idx_base + timecnt..idx_base + timecnt + typecnt * 6];
    let mut ty = 0usize;
    for i in 0..timecnt {
        if time(i) <= t {
            ty = block[idx_base + i] as usize;
        } else {
            break;
        }
    }
    let rec = types.get(ty * 6..ty * 6 + 6)?;
    let off = i32::from_be_bytes(rec[..4].try_into().ok()?);
    (off.abs() <= 14 * 3600).then_some(off)
}

impl Config {
    pub fn vless_sessions(&self) -> u32 {
        self.vless_sessions
            .unwrap_or(crate::devices::DEFAULT_VLESS_SESSIONS)
    }

    pub fn hy2_devices(&self) -> u32 {
        self.hy2_devices.unwrap_or(crate::devices::DEFAULT_LIMIT)
    }

    pub fn tz_offset_min(&self) -> i16 {
        self.tz_offset_min.unwrap_or_else(default_tz_offset_min)
    }
}

/// Parse `+08:00`, `-5`, `+05:30`, `UTC+8`, `utc`, `8`.
pub fn parse_tz_offset(s: &str) -> Result<i16> {
    let mut t = s.trim().to_ascii_lowercase();
    for p in ["utc", "gmt"] {
        if let Some(r) = t.strip_prefix(p) {
            t = r.trim().to_string();
            break;
        }
    }
    if t.is_empty() {
        return Ok(0);
    }
    let (sign, rest) = match t.as_bytes()[0] {
        b'-' => (-1i32, &t[1..]),
        b'+' => (1, &t[1..]),
        _ => (1, t.as_str()),
    };
    let (h, m) = match rest.split_once(':') {
        Some((h, m)) => (h, m),
        None => (rest, "0"),
    };
    let digits = |x: &str| !x.is_empty() && x.len() <= 2 && x.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) {
        return Err(err!(
            "时区偏移格式不对：{s}（例如 +08:00、-05:00、+05:30、utc）"
        ));
    }
    let (h, m): (i32, i32) = (h.parse().unwrap_or(0), m.parse().unwrap_or(0));
    if m > 59 {
        return Err(err!("时区偏移格式不对：{s}（分钟要小于 60）"));
    }
    let total = sign * (h * 60 + m);
    if !(-14 * 60..=14 * 60).contains(&total) {
        return Err(err!("时区偏移超出范围：{s}（-14:00 到 +14:00）"));
    }
    Ok(total as i16)
}

/// `+08:00`, `-05:30`.
pub fn format_tz_offset(min: i16) -> String {
    let sign = if min < 0 { '-' } else { '+' };
    let a = min.unsigned_abs();
    format!("{sign}{:02}:{:02}", a / 60, a % 60)
}

/// One ACME order attempt: when, whether it produced a certificate, and a
/// short error text when it did not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcmeAttempt {
    pub at: u64,
    pub ok: bool,
    pub error: String,
}

/// Longest error text kept in the database, in bytes.
pub const ACME_ERROR_MAX: usize = 120;

impl AcmeAttempt {
    pub fn success(at: u64) -> Self {
        AcmeAttempt {
            at,
            ok: true,
            error: String::new(),
        }
    }

    /// `error` is flattened to one line and cut at [`ACME_ERROR_MAX`] bytes
    /// on a character boundary.
    pub fn failure(at: u64, error: &str) -> Self {
        let mut text: String = error
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .trim()
            .to_string();
        if text.len() > ACME_ERROR_MAX {
            let mut cut = ACME_ERROR_MAX;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
        AcmeAttempt {
            at,
            ok: false,
            error: text,
        }
    }
}

/// Extension field type: timezone offset in minutes, i16 big-endian.
const EXT_TZ_OFFSET: u8 = 1;
/// Extension field type: Hy2 clients per user, one byte (1..=255).
const EXT_HY2_DEVICES: u8 = 2;
/// Extension field type: VLESS sessions per user, u16 big-endian (1..=65535).
const EXT_VLESS_SESSIONS: u8 = 3;
/// Extension field type: Hy2 salamander password (UTF-8, 4..=255 bytes).
/// Present means obfuscation is on.
const EXT_OBFS_PASSWORD: u8 = 4;
/// Extension field type: outbound IPv6 switch, one byte (1 = on). Absent
/// means off, so databases written before 0.7.0 read as off.
const EXT_IPV6_OUTBOUND: u8 = 5;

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
            acme_last: None,
            tz_offset_min: None,
            hy2_devices: None,
            vless_sessions: None,
            obfs_password: None,
            ipv6_outbound: false,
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
        if self.acme_last.is_some() {
            flags |= 0x80;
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
        if let Some(a) = &self.acme_last {
            body.extend_from_slice(&a.at.to_be_bytes());
            body.push(a.ok as u8);
            put_str(&mut body, &a.error)?;
        }
        // Extension section (v0.4.0): u8 field count, then TLV entries
        // (u8 type, u8 length, value). Readers skip unknown types.
        let mut ext: Vec<Vec<u8>> = Vec::new();
        if let Some(tz) = self.tz_offset_min {
            let mut e = vec![EXT_TZ_OFFSET, 2];
            e.extend_from_slice(&tz.to_be_bytes());
            ext.push(e);
        }
        if let Some(n) = self.hy2_devices {
            ext.push(vec![
                EXT_HY2_DEVICES,
                1,
                n.clamp(1, crate::devices::MAX_LIMIT) as u8,
            ]);
        }
        if let Some(n) = self.vless_sessions {
            let n = n.clamp(1, crate::devices::MAX_VLESS_SESSIONS) as u16;
            let mut e = vec![EXT_VLESS_SESSIONS, 2];
            e.extend_from_slice(&n.to_be_bytes());
            ext.push(e);
        }
        if let Some(p) = &self.obfs_password {
            let b = p.as_bytes();
            if (crate::obfs::MIN_PSK..=255).contains(&b.len()) {
                let mut e = vec![EXT_OBFS_PASSWORD, b.len() as u8];
                e.extend_from_slice(b);
                ext.push(e);
            }
        }
        if self.ipv6_outbound {
            ext.push(vec![EXT_IPV6_OUTBOUND, 1, 1]);
        }
        if !ext.is_empty() {
            body.push(ext.len() as u8);
            for e in ext {
                body.extend_from_slice(&e);
            }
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
        if flags & 0x80 != 0 {
            let at = take_u64(&mut body)?;
            let ok = take_u8(&mut body)? != 0;
            let error = take_str(&mut body)?;
            cfg.acme_last = Some(AcmeAttempt { at, ok, error });
        }
        if !body.is_empty() {
            let n = take_u8(&mut body)?;
            for _ in 0..n {
                let kind = take_u8(&mut body)?;
                let len = take_u8(&mut body)? as usize;
                if body.len() < len {
                    return Err(err!("database truncated"));
                }
                let (value, rest) = body.split_at(len);
                body = rest;
                if kind == EXT_TZ_OFFSET && len == 2 {
                    let tz = i16::from_be_bytes([value[0], value[1]]);
                    if (-14 * 60..=14 * 60).contains(&tz) {
                        cfg.tz_offset_min = Some(tz);
                    }
                }
                if kind == EXT_VLESS_SESSIONS && len == 2 {
                    let n = u16::from_be_bytes([value[0], value[1]]);
                    if n >= 1 {
                        cfg.vless_sessions = Some(n as u32);
                    }
                }
                if kind == EXT_IPV6_OUTBOUND && len == 1 {
                    cfg.ipv6_outbound = value[0] == 1;
                }
                if kind == EXT_OBFS_PASSWORD && len >= crate::obfs::MIN_PSK {
                    if let Ok(p) = std::str::from_utf8(value) {
                        cfg.obfs_password = Some(p.to_string());
                    }
                }
                if kind == EXT_HY2_DEVICES && len == 1 && value[0] >= 1 {
                    cfg.hy2_devices = Some(value[0] as u32);
                }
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
                "at least one user is required (nexus config add user <name>)"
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
            hy2_clients: (self.users.len() as u32)
                .saturating_mul(self.hy2_devices())
                .max(1),
            quic_window: self.limits.quic_window,
            stream_window: self.limits.stream_window,
            per_conn_cap: self.limits.per_conn_cap,
        })
    }

    pub fn reality_public(&self) -> Option<[u8; 32]> {
        self.reality_sk.map(|sk| x25519_public(&sk))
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
        renewal_due(self.cert_not_before, self.cert_not_after, now)
    }
}

/// The renewal rule the daemon's ACME loop and [`Config::cert_needs_renewal`]
/// share: renew when less than one third of the lifetime is left, and
/// whenever the times are missing, inconsistent or already past.
pub fn renewal_due(not_before: Option<u64>, not_after: Option<u64>, now: u64) -> bool {
    match (not_before, not_after) {
        (Some(b), Some(a)) if a > b && a > now => (a - now) * 3 < (a - b),
        _ => true,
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

/// Replace the stored "latest ACME attempt". One record, overwritten each
/// time, so a failing domain never grows the database. The load and store
/// happen under the database lock, so a concurrent `nexus config` edit is
/// kept, and every `nexus config` edit keeps this record because it also
/// loads and stores the whole struct.
pub fn record_acme_attempt(path: &Path, attempt: AcmeAttempt) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.acme_last = Some(attempt);
    cfg.store(path)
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
            println!("public_key {}", crate::util::b64url_encode(&pk));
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
    println!("public_key {}", crate::util::b64url_encode(&pk));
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

pub fn cmd_set_timezone(path: &Path, value: &str) -> Result<()> {
    let tz = parse_tz_offset(value)?;
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    cfg.tz_offset_min = Some(tz);
    cfg.store(path)?;
    println!("timezone {}", format_tz_offset(tz));
    Ok(())
}

/// `+00:00，取自本机时区` or `+08:00，北京时间` (no local zone found).
fn default_tz_label() -> String {
    match host_tz_offset_min() {
        Some(tz) => format!("{}，取自本机时区", format_tz_offset(tz)),
        None => format!("{}，北京时间", format_tz_offset(DEFAULT_TZ_OFFSET_MIN)),
    }
}

pub fn cmd_del_timezone(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.tz_offset_min = None;
    cfg.store(path)?;
    println!("timezone {}（默认）", default_tz_label());
    Ok(())
}

/// Parse the `hy2-devices` value: a whole number, 1 to 255.
pub fn parse_hy2_devices(s: &str) -> Result<u32> {
    match s.trim().parse::<u32>() {
        Ok(n) if (1..=crate::devices::MAX_LIMIT).contains(&n) => Ok(n),
        _ => Err(err!(
            "hy2-devices must be a whole number from 1 to {}",
            crate::devices::MAX_LIMIT
        )),
    }
}

/// Parse the `vless-sessions` value: a whole number, 1 to 65535.
pub fn parse_vless_sessions(s: &str) -> Result<u32> {
    match s.trim().parse::<u32>() {
        Ok(n) if (1..=crate::devices::MAX_VLESS_SESSIONS).contains(&n) => Ok(n),
        _ => Err(err!(
            "vless-sessions must be a whole number from 1 to {}",
            crate::devices::MAX_VLESS_SESSIONS
        )),
    }
}

pub fn cmd_set_vless_sessions(path: &Path, value: &str) -> Result<()> {
    let n = parse_vless_sessions(value)?;
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    cfg.vless_sessions = Some(n);
    cfg.store(path)?;
    println!("vless-sessions {n}");
    Ok(())
}

pub fn cmd_del_vless_sessions(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.vless_sessions = None;
    cfg.store(path)?;
    println!(
        "vless-sessions {}（默认）",
        crate::devices::DEFAULT_VLESS_SESSIONS
    );
    Ok(())
}

/// `config set obfs on|off`. Turning it on always makes a new password, so
/// a leaked one stops working after off, then on.
pub fn cmd_set_obfs(path: &Path, value: &str) -> Result<()> {
    let on = match value.trim().to_ascii_lowercase().as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(err!("obfs must be on or off")),
    };
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    cfg.obfs_password = on.then(crate::obfs::generate_password);
    cfg.store(path)?;
    if on {
        println!("obfs on（已生成新密码；nexus config show --reveal 查看）");
    } else {
        println!("obfs off（密码已删除）");
    }
    Ok(())
}

pub fn cmd_del_obfs(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.obfs_password = None;
    cfg.store(path)?;
    println!("obfs off（密码已删除）");
    Ok(())
}

/// Printed after `config set ipv6 on` is saved.
pub const IPV6_RISK_WARNING: &str =
    "注意：开启 IPv6 出站有很大风险被谷歌判定为中国（送中），除非确认 IPv6 网段干净，否则建议保持关闭。";

/// `config set ipv6 on|off`.
pub fn cmd_set_ipv6(path: &Path, value: &str) -> Result<()> {
    let on = match value.trim().to_ascii_lowercase().as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(err!("ipv6 must be on or off")),
    };
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    cfg.ipv6_outbound = on;
    cfg.store(path)?;
    println!("ipv6 {}", if on { "on" } else { "off" });
    if on {
        println!("{IPV6_RISK_WARNING}");
    }
    Ok(())
}

pub fn cmd_del_ipv6(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.ipv6_outbound = false;
    cfg.store(path)?;
    println!("ipv6 off（默认）");
    Ok(())
}

pub fn cmd_set_hy2_devices(path: &Path, value: &str) -> Result<()> {
    let n = parse_hy2_devices(value)?;
    let _lock = DbLock::acquire(path)?;
    let mut cfg = load_or_empty(path)?;
    cfg.hy2_devices = Some(n);
    cfg.store(path)?;
    println!("hy2-devices {n}");
    Ok(())
}

pub fn cmd_del_hy2_devices(path: &Path) -> Result<()> {
    let _lock = DbLock::acquire(path)?;
    let mut cfg = Config::load(path)?;
    cfg.hy2_devices = None;
    cfg.store(path)?;
    println!("hy2-devices {}（默认）", crate::devices::DEFAULT_LIMIT);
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

/// Display width of a string: CJK characters take two terminal columns.
pub(crate) fn width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let c = c as u32;
            if (0x1100..=0x115f).contains(&c)
                || (0x2e80..=0xa4cf).contains(&c)
                || (0xac00..=0xd7a3).contains(&c)
                || (0xf900..=0xfaff).contains(&c)
                || (0xfe30..=0xfe4f).contains(&c)
                || (0xff00..=0xff60).contains(&c)
                || (0xffe0..=0xffe6).contains(&c)
            {
                2
            } else {
                1
            }
        })
        .sum()
}

pub(crate) fn pad(s: &str, w: usize) -> String {
    let mut out = s.to_string();
    out.push_str(&" ".repeat(w.saturating_sub(width(s))));
    out
}

/// One `  key   value   note` line. The note column starts after the widest
/// value of the section so notes line up.
fn row(key: &str, value: &str, note: &str, vw: usize) -> String {
    let mut line = format!("  {}  {}", pad(key, 18), pad(value, vw));
    if !note.is_empty() {
        line.push_str("  ");
        line.push_str(note);
    }
    line.trim_end().to_string()
}

fn section(title: &str, rows: &[(String, String, String)]) -> String {
    let vw = rows.iter().map(|r| width(&r.1)).max().unwrap_or(0);
    let mut out = format!("{title}\n");
    for (k, v, n) in rows {
        out.push_str(&row(k, v, n, vw));
        out.push('\n');
    }
    out
}

fn mib(bytes: u64) -> String {
    let m = bytes as f64 / (1024.0 * 1024.0);
    if m >= 100.0 {
        format!("{m:.0} MiB")
    } else if m >= 1.0 {
        format!("{m:.1} MiB")
    } else {
        format!("{:.0} KiB", bytes as f64 / 1024.0)
    }
}

/// Decimal megabits per second, the unit of `mbit` on the command line.
fn mbit(bytes_per_sec: u64) -> String {
    let m = bytes_per_sec as f64 * 8.0 / 1_000_000.0;
    if (m - m.round()).abs() < 0.05 {
        format!("{m:.0} Mbit/s")
    } else {
        format!("{m:.1} Mbit/s")
    }
}

/// `YYYY-MM-DD HH:MM UTC` from unix seconds (Howard Hinnant civil date).
pub(crate) fn utc_minute(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let tod = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60
    )
}

fn r3(k: &str, v: String, n: &str) -> (String, String, String) {
    (k.to_string(), v, n.to_string())
}

pub fn cmd_show(path: &Path, reveal: bool) -> Result<()> {
    print!("{}", show_text(path, reveal)?);
    Ok(())
}

pub fn show_text(path: &Path, reveal: bool) -> Result<String> {
    let cfg = Config::load(path)?;
    let mut out = String::new();

    // Server: domain and certificate.
    let mut rows = vec![r3(
        "域名 domain",
        if cfg.domain.is_empty() {
            "未设置".into()
        } else {
            cfg.domain.clone()
        },
        "Reality SNI 与证书名",
    )];
    match (cfg.cert_not_before, cfg.cert_not_after) {
        (Some(b), Some(a)) => {
            let now = crate::util::now_unix();
            let left = if a > now {
                format!("剩 {} 天", (a - now) / 86400)
            } else {
                "已过期".to_string()
            };
            rows.push(r3(
                "证书 certificate",
                format!("{} 至 {}", utc_minute(b), utc_minute(a)),
                &format!(
                    "{left}，到期前自动续期（TLS-ALPN-01），链 {} 张",
                    cfg.certs.len()
                ),
            ));
        }
        _ => rows.push(r3(
            "证书 certificate",
            "未申请".into(),
            "启动后自动申请；此前 VLESS 仍可用，Hy2 等证书",
        )),
    }
    rows.push(r3(
        "证书私钥",
        if cfg.cert_key_pkcs8.is_some() {
            "已保存"
        } else {
            "无"
        }
        .into(),
        "",
    ));
    rows.push(r3(
        "ACME 账户",
        if cfg.acme_sk_pkcs8.is_some() {
            "已注册"
        } else {
            "未注册"
        }
        .into(),
        "",
    ));
    rows.push(r3(
        "ACME 邮箱",
        cfg.acme_email.clone().unwrap_or_else(|| "未设置".into()),
        "",
    ));
    rows.push(r3(
        "ACME 目录",
        cfg.acme_directory
            .clone()
            .unwrap_or_else(|| "默认 Let's Encrypt".into()),
        "",
    ));
    let tz_text = match cfg.tz_offset_min {
        Some(tz) if tz == DEFAULT_TZ_OFFSET_MIN => format!("{}（北京时间）", format_tz_offset(tz)),
        Some(tz) => format_tz_offset(tz),
        None => format!("{}（默认）", default_tz_label()),
    };
    rows.push(r3("时区 timezone", tz_text, "stat <用户> 按此切分每天"));
    rows.push(r3(
        "会话数 vless-sessions",
        match cfg.vless_sessions {
            Some(n) => n.to_string(),
            None => format!("{}（默认）", crate::devices::DEFAULT_VLESS_SESSIONS),
        },
        "每用户同时在线的 VLESS 会话上限",
    ));
    rows.push(r3(
        "设备数 hy2-devices",
        match cfg.hy2_devices {
            Some(n) => n.to_string(),
            None => format!("{}（默认）", crate::devices::DEFAULT_LIMIT),
        },
        "每用户同时在线的 Hy2 客户端上限",
    ));
    rows.push(r3(
        "混淆 obfs",
        match &cfg.obfs_password {
            None => "off（默认）".to_string(),
            Some(_) if !reveal => "on，密码已隐藏（--reveal 显示）".to_string(),
            Some(p) => format!("on，密码 {p}"),
        },
        "Hy2 salamander；开启后 UDP 443 只收混淆包",
    ));
    rows.push(r3(
        "IPv6 出站 ipv6",
        if cfg.ipv6_outbound {
            "开启".to_string()
        } else {
            "关闭（默认）".to_string()
        },
        "开启有较大送中风险，建议关闭",
    ));
    out.push_str(&section("服务器与证书", &rows));

    // Reality.
    let secret = |v: Option<String>| match v {
        None => "未生成".to_string(),
        Some(_) if !reveal => "已隐藏（--reveal 显示）".to_string(),
        Some(v) => v,
    };
    let rows = vec![
        r3(
            "公钥 public key",
            secret(
                cfg.reality_public()
                    .map(|pk| crate::util::b64url_encode(&pk)),
            ),
            "填到客户端 pbk",
        ),
        r3(
            "short id",
            secret(cfg.short_id.map(|s| hex_encode(&s))),
            "填到客户端 sid",
        ),
    ];
    out.push('\n');
    out.push_str(&section("Reality", &rows));

    // Bandwidth and memory plan.
    let mut rows = Vec::new();
    match (cfg.limits.bw_up, cfg.limits.bw_down) {
        (Some(up), Some(down)) => {
            rows.push(r3("上行 upload", mbit(up), "客户端 → 服务器，整机总量"));
            rows.push(r3(
                "下行 download",
                mbit(down),
                "服务器 → 客户端，整机总量；活跃连接平分",
            ));
            let p = cfg.memory_plan();
            rows.push(r3(
                "可用内存",
                mib(p.available),
                if p.cgroup { "cgroup 限制" } else { "" },
            ));
            rows.push(r3(
                "内存预算 budget",
                mib(p.budget),
                &format!(
                    "min(可用 × {}%, {}) − 基线 {}",
                    p.fraction_ppm as f64 / 10_000.0,
                    mib(p.ceiling),
                    mib(p.baseline)
                ),
            ));
            rows.push(r3(
                "缓冲池 pool",
                mib(p.pool),
                &format!(
                    "min(带宽 × {} ms × {:.1}, 预算)，两协议共用",
                    p.rtt_ms,
                    p.headroom_x100 as f64 / 100.0
                ),
            ));
            rows.push(r3(
                "  VLESS 上限/保底",
                format!("{} / {}", mib(p.vless_cap), mib(p.vless_floor)),
                "VLESS 一侧最多占用 / 至少保留",
            ));
            rows.push(r3(
                "  QUIC 上限/保底",
                format!("{} / {}", mib(p.quic_cap), mib(p.quic_floor)),
                "Hy2 一侧最多占用 / 至少保留",
            ));
            rows.push(r3(
                "  QUIC 连接窗口",
                mib(p.quic_window),
                "单连接接收窗口上限，随速率增长",
            ));
            rows.push(r3(
                "  QUIC 流窗口",
                mib(p.stream_window),
                "单流接收窗口上限",
            ));
            rows.push(r3(
                "  单连接读取",
                mib(p.per_conn),
                "VLESS 单连接一次读取的字节数",
            ));
            rows.push(r3(
                "会话上限 sessions",
                format!("VLESS {}", p.vless_sessions),
                "由预算减去缓冲池和 Hy2 客户端的余量推导",
            ));
            rows.push(r3(
                "Hy2 客户端上限",
                p.hy2_clients.to_string(),
                "用户数乘以 hy2-devices，启动时算定",
            ));
        }
        _ => rows.push(r3(
            "带宽 bandwidth",
            "未设置".into(),
            "必填：nexus config set bandwidth <上行> <下行>",
        )),
    }
    let overrides = [
        (
            "fraction",
            cfg.limits
                .fraction_ppm
                .map(|v| format!("{}%", v as f64 / 10_000.0)),
        ),
        ("ceiling", cfg.limits.ceiling.map(mib)),
        ("rtt", cfg.limits.rtt_ms.map(|v| format!("{v} ms"))),
        (
            "headroom",
            cfg.limits
                .headroom_x100
                .map(|v| format!("{:.1}", v as f64 / 100.0)),
        ),
        ("vless-pool", cfg.limits.vless_pool.map(mib)),
        ("quic-pool", cfg.limits.quic_pool.map(mib)),
        ("sessions", cfg.limits.sessions.map(|v| v.to_string())),
        ("quic-window", cfg.limits.quic_window.map(mib)),
        ("stream-window", cfg.limits.stream_window.map(mib)),
        ("per-conn", cfg.limits.per_conn_cap.map(mib)),
    ];
    for (k, v) in overrides {
        if let Some(v) = v {
            rows.push(r3(&format!("覆盖 {k}"), v, "手动设置，替代推导值"));
        }
    }
    out.push('\n');
    out.push_str(&section("带宽与内存", &rows));

    // Users.
    out.push('\n');
    if cfg.users.is_empty() {
        out.push_str("用户\n  无（nexus config add user <名字>）\n");
    } else {
        let names: Vec<String> = cfg.users.iter().map(|u| u.name.clone()).collect();
        let nw = names.iter().map(|n| width(n)).max().unwrap_or(4).max(4);
        let uw = if reveal {
            36
        } else {
            width("已隐藏（--reveal 显示）")
        };
        let pw = if reveal {
            cfg.users
                .iter()
                .map(|u| width(&u.password))
                .max()
                .unwrap_or(8)
                .max(8)
        } else {
            8
        };
        out.push_str(&format!(
            "用户（UUID 用于 VLESS；Hy2 客户端 auth 填 用户名:密码）\n  {}  {}  {}\n",
            pad("名字", nw),
            pad("UUID", uw),
            "密码"
        ));
        for u in &cfg.users {
            let password = if reveal { u.password.as_str() } else { "***" };
            let uuid = if reveal {
                uuid_format(&u.uuid)
            } else {
                "已隐藏（--reveal 显示）".to_string()
            };
            out.push_str(
                format!(
                    "  {}  {}  {}\n",
                    pad(&u.name, nw),
                    pad(&uuid, uw),
                    pad(password, pw)
                )
                .trim_end(),
            );
            out.push('\n');
        }
    }

    let mut out = out.trim_end_matches('\n').to_string();
    out.push('\n');
    Ok(out)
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
    fn acme_attempt_is_one_record_that_config_edits_keep() {
        let dir = std::env::temp_dir().join(format!("nexus-acme-rec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        assert_eq!(Config::load(&path).unwrap().acme_last, None);
        record_acme_attempt(&path, AcmeAttempt::failure(100, "first\nfailure")).unwrap();
        let a = Config::load(&path).unwrap().acme_last.unwrap();
        assert_eq!(
            (a.at, a.ok, a.error.as_str()),
            (100, false, "first failure")
        );
        // A config edit (load, change, store) keeps the record.
        cmd_gen_user(&path, "alice", false).unwrap();
        cmd_set_bandwidth(&path, "100mbit", "100mbit").unwrap();
        assert_eq!(Config::load(&path).unwrap().acme_last.unwrap().at, 100);
        // Later attempts replace it: the file does not grow with failures.
        record_acme_attempt(&path, AcmeAttempt::failure(200, "x".repeat(5000).as_str())).unwrap();
        let size = fs::metadata(&path).unwrap().len();
        for t in 300..320 {
            record_acme_attempt(&path, AcmeAttempt::failure(t, &"x".repeat(5000))).unwrap();
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), size);
        let a = Config::load(&path).unwrap().acme_last.unwrap();
        assert_eq!((a.at, a.ok, a.error.len()), (319, false, ACME_ERROR_MAX));
        record_acme_attempt(&path, AcmeAttempt::success(400)).unwrap();
        assert_eq!(
            Config::load(&path).unwrap().acme_last,
            Some(AcmeAttempt::success(400))
        );
        assert_eq!(Config::load(&path).unwrap().users.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_error_text_is_cut_on_a_char_boundary() {
        let a = AcmeAttempt::failure(1, &"证".repeat(100));
        assert!(a.error.len() <= ACME_ERROR_MAX && a.error.chars().all(|c| c == '证'));
        assert_eq!(AcmeAttempt::failure(1, "  a\tb\r\nc  ").error, "a b  c");
    }

    #[test]
    fn database_without_an_attempt_reads_back_and_has_no_flag() {
        let mut cfg = Config::default();
        cfg.domain = "example.com".into();
        let body = cfg.encode_body().unwrap();
        let flags_at = 1 + cfg.domain.len();
        assert_eq!(body[flags_at] & 0x80, 0, "no attempt, no flag 0x80");
        assert_eq!(Config::decode_body(&body).unwrap().acme_last, None);
        cfg.acme_last = Some(AcmeAttempt::failure(7, "boom"));
        let body = cfg.encode_body().unwrap();
        assert_eq!(body[flags_at] & 0x80, 0x80);
        assert_eq!(Config::decode_body(&body).unwrap().acme_last, cfg.acme_last);
        // A truncated record is rejected, not half-read.
        assert!(Config::decode_body(&body[..body.len() - 2]).is_err());
    }

    #[test]
    fn tzif_offset_follows_transitions() {
        // A v1 TZif: types +01:00 (0) and +02:00 (1), transitions at 1000
        // (to +02:00) and 2000 (back to +01:00).
        let mut d = b"TZif".to_vec();
        d.push(0);
        d.extend_from_slice(&[0u8; 15]);
        for n in [0u32, 0, 0, 2, 2, 4] {
            d.extend_from_slice(&n.to_be_bytes());
        }
        d.extend_from_slice(&1000i32.to_be_bytes());
        d.extend_from_slice(&2000i32.to_be_bytes());
        d.extend_from_slice(&[1, 0]);
        d.extend_from_slice(&3600i32.to_be_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(&7200i32.to_be_bytes());
        d.extend_from_slice(&[1, 0]);
        d.extend_from_slice(b"AB\0\0");
        assert_eq!(tzif_offset_at(&d, 500), Some(3600), "before any transition");
        assert_eq!(tzif_offset_at(&d, 1500), Some(7200));
        assert_eq!(tzif_offset_at(&d, 2500), Some(3600));
        assert_eq!(tzif_offset_at(&d[..30], 1500), None, "truncated");
        assert_eq!(
            tzif_offset_at(b"not a tzif file at all, really not one....", 0),
            None
        );
        // The real zone files, when this machine has them.
        for (zone, want) in [
            ("Asia/Shanghai", 8 * 3600),
            ("UTC", 0),
            ("Asia/Kolkata", 19800),
        ] {
            if let Ok(data) = std::fs::read(format!("/usr/share/zoneinfo/{zone}")) {
                assert_eq!(tzif_offset_at(&data, 1_800_000_000), Some(want), "{zone}");
            }
        }
    }

    #[test]
    fn timezone_offset_roundtrips_and_parses() {
        assert_eq!(parse_tz_offset("+08:00").unwrap(), 480);
        assert_eq!(parse_tz_offset("-5").unwrap(), -300);
        assert_eq!(parse_tz_offset("+05:30").unwrap(), 330);
        assert_eq!(parse_tz_offset("UTC+8").unwrap(), 480);
        assert_eq!(parse_tz_offset("utc").unwrap(), 0);
        assert_eq!(parse_tz_offset("-14:00").unwrap(), -840);
        for bad in ["+15:00", "abc", "+8:60", "+-3", "8:0:0"] {
            assert!(parse_tz_offset(bad).is_err(), "{bad}");
        }
        assert_eq!(format_tz_offset(480), "+08:00");
        assert_eq!(format_tz_offset(-330), "-05:30");
        let mut cfg = Config::default();
        cfg.domain = "example.com".into();
        cfg.acme_last = Some(AcmeAttempt::success(5));
        assert_eq!(cfg.tz_offset_min(), default_tz_offset_min());
        let plain = cfg.encode().unwrap();
        cfg.tz_offset_min = Some(-330);
        let with = cfg.encode().unwrap();
        assert_eq!(Config::decode(&plain).unwrap().tz_offset_min, None);
        assert_eq!(Config::decode(&with).unwrap().tz_offset_min, Some(-330));
        assert_eq!(Config::decode(&with).unwrap().acme_last, cfg.acme_last);
        // An unknown extension type is skipped.
        let mut body = cfg.encode_body().unwrap();
        let n = body.len() - 5;
        body[n] += 1; // one more field
        body.extend_from_slice(&[9, 3, 1, 2, 3]);
        assert_eq!(
            Config::decode_body(&body).unwrap().tz_offset_min,
            Some(-330)
        );
    }

    #[test]
    fn hy2_devices_set_del_roundtrip_and_validation() {
        for bad in ["0", "256", "-1", "abc", "", "1.5"] {
            assert!(parse_hy2_devices(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_hy2_devices("1").unwrap(), 1);
        assert_eq!(parse_hy2_devices(" 255 ").unwrap(), 255);
        // Encoding is independent of the timezone field in either order.
        let mut cfg = Config::default();
        cfg.domain = "example.com".into();
        assert_eq!(cfg.hy2_devices(), crate::devices::DEFAULT_LIMIT);
        let plain = cfg.encode().unwrap();
        cfg.hy2_devices = Some(8);
        let only = cfg.encode().unwrap();
        cfg.tz_offset_min = Some(-300);
        let both = cfg.encode().unwrap();
        assert_eq!(Config::decode(&plain).unwrap().hy2_devices, None);
        let d = Config::decode(&only).unwrap();
        assert_eq!((d.hy2_devices, d.tz_offset_min), (Some(8), None));
        let d = Config::decode(&both).unwrap();
        assert_eq!((d.hy2_devices, d.tz_offset_min), (Some(8), Some(-300)));
        // A 0.4.x database (timezone only) still loads with the default.
        cfg.hy2_devices = None;
        let d = Config::decode(&cfg.encode().unwrap()).unwrap();
        assert_eq!((d.hy2_devices, d.tz_offset_min), (None, Some(-300)));

        let dir = std::env::temp_dir().join(format!("nexus-hy2dev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        cmd_set_hy2_devices(&path, "3").unwrap();
        assert_eq!(Config::load(&path).unwrap().hy2_devices(), 3);
        assert!(cmd_set_hy2_devices(&path, "0").is_err());
        assert_eq!(Config::load(&path).unwrap().hy2_devices(), 3);
        cmd_set_timezone(&path, "+09:00").unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!((c.hy2_devices, c.tz_offset_min), (Some(3), Some(540)));
        cmd_del_hy2_devices(&path).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.hy2_devices, None);
        assert_eq!(c.hy2_devices(), 5);
        assert_eq!(c.tz_offset_min, Some(540));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vless_sessions_set_del_roundtrip_and_validation() {
        for bad in ["0", "65536", "-1", "x", "", "2.5"] {
            assert!(parse_vless_sessions(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_vless_sessions("65535").unwrap(), 65_535);
        let mut cfg = Config::default();
        cfg.domain = "example.com".into();
        assert_eq!(cfg.vless_sessions(), 512);
        cfg.vless_sessions = Some(300);
        cfg.hy2_devices = Some(4);
        cfg.tz_offset_min = Some(60);
        let d = Config::decode(&cfg.encode().unwrap()).unwrap();
        assert_eq!(
            (d.vless_sessions, d.hy2_devices, d.tz_offset_min),
            (Some(300), Some(4), Some(60))
        );
        cfg.hy2_devices = None;
        cfg.tz_offset_min = None;
        let d = Config::decode(&cfg.encode().unwrap()).unwrap();
        assert_eq!((d.vless_sessions, d.hy2_devices), (Some(300), None));

        let dir = std::env::temp_dir().join(format!("nexus-vs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        cmd_set_vless_sessions(&path, "64").unwrap();
        cmd_set_hy2_devices(&path, "2").unwrap();
        assert!(cmd_set_vless_sessions(&path, "0").is_err());
        let c = Config::load(&path).unwrap();
        assert_eq!((c.vless_sessions(), c.hy2_devices()), (64, 2));
        cmd_del_vless_sessions(&path).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!((c.vless_sessions, c.vless_sessions()), (None, 512));
        assert_eq!(c.hy2_devices, Some(2));
        let _ = fs::remove_dir_all(&dir);
    }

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
        cmd_set_acme_email(&path, "admin@example.com").unwrap();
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
        assert_eq!(cfg.acme_email.as_deref(), Some("admin@example.com"));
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

    #[test]
    fn ipv6_switch_defaults_off_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("nexus-ipv6-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        assert!(!Config::load(&path).unwrap().ipv6_outbound, "default off");
        assert!(!Config::default().ipv6_outbound);
        assert!(show_text(&path, false).unwrap().contains("关闭（默认）"));
        assert!(cmd_set_ipv6(&path, "maybe").is_err());
        cmd_set_ipv6(&path, "ON").unwrap();
        assert!(Config::load(&path).unwrap().ipv6_outbound);
        let shown = show_text(&path, false).unwrap();
        assert!(
            shown.contains("IPv6 出站 ipv6") && shown.contains("开启"),
            "{shown}"
        );
        assert!(shown.contains("开启有较大送中风险，建议关闭"), "{shown}");
        assert!(IPV6_RISK_WARNING.contains("送中"));
        cmd_set_obfs(&path, "on").unwrap();
        assert!(
            Config::load(&path).unwrap().ipv6_outbound,
            "obfs keeps ipv6"
        );
        cmd_set_ipv6(&path, "off").unwrap();
        assert!(!Config::load(&path).unwrap().ipv6_outbound);
        cmd_set_ipv6(&path, "on").unwrap();
        cmd_del_ipv6(&path).unwrap();
        assert!(!Config::load(&path).unwrap().ipv6_outbound);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn obfs_on_off_regenerates_hides_and_defaults_off() {
        let dir = std::env::temp_dir().join(format!("nexus-obfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        // Default and older databases: off.
        assert_eq!(Config::load(&path).unwrap().obfs_password, None);
        assert!(show_text(&path, true).unwrap().contains("off（默认）"));
        assert!(cmd_set_obfs(&path, "maybe").is_err());
        assert!(cmd_set_obfs(&path, "").is_err());

        cmd_set_obfs(&path, "on").unwrap();
        let p1 = Config::load(&path).unwrap().obfs_password.unwrap();
        assert!(p1.len() >= 24, "strong password");
        let hidden = show_text(&path, false).unwrap();
        assert!(!hidden.contains(&p1), "hidden without --reveal");
        assert!(hidden.contains("混淆 obfs"));
        assert!(show_text(&path, true).unwrap().contains(&p1));
        assert!(!show_text(&path, true).unwrap().contains("://"));

        // Off deletes it, on again makes a different one.
        cmd_set_obfs(&path, "OFF").unwrap();
        assert_eq!(Config::load(&path).unwrap().obfs_password, None);
        cmd_set_obfs(&path, "on").unwrap();
        let p2 = Config::load(&path).unwrap().obfs_password.unwrap();
        assert_ne!(p1, p2);
        // on while on also rotates.
        cmd_set_obfs(&path, "on").unwrap();
        let p3 = Config::load(&path).unwrap().obfs_password.unwrap();
        assert_ne!(p2, p3);
        cmd_del_obfs(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap().obfs_password, None);
        // Other settings survive and an unknown future TLV is still skipped.
        cmd_set_hy2_devices(&path, "3").unwrap();
        cmd_set_obfs(&path, "on").unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.hy2_devices, Some(3));
        assert!(c.obfs_password.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn obfs_password_roundtrips_in_the_extension_section() {
        let mut cfg = Config::default();
        cfg.obfs_password = Some("abcd".into());
        let d = Config::decode(&cfg.encode().unwrap()).unwrap();
        assert_eq!(d.obfs_password.as_deref(), Some("abcd"));
        // Too short to be valid: stored as off.
        cfg.obfs_password = Some("abc".into());
        let d = Config::decode(&cfg.encode().unwrap()).unwrap();
        assert_eq!(d.obfs_password, None);
    }

    #[test]
    fn show_reveal_prints_full_client_credentials() {
        let dir = std::env::temp_dir().join(format!("nexus-show-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.db");
        cmd_set_domain(&path, "example.com").unwrap();
        cmd_gen_reality(&path, false).unwrap();
        cmd_gen_user(&path, "alice", false).unwrap();
        let cfg = Config::load(&path).unwrap();
        let pk = crate::util::b64url_encode(&cfg.reality_public().unwrap());
        let sid = hex_encode(&cfg.short_id.unwrap());
        let uuid = uuid_format(&cfg.users[0].uuid);
        let pw = cfg.users[0].password.clone();
        assert_eq!(pk.len(), 43, "xray/sing-box public key is 43 chars");
        assert!(pk
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

        let r = show_text(&path, true).unwrap();
        assert!(r.contains(&pk), "full base64url public key");
        assert!(r.contains(&sid));
        assert!(r.contains(&uuid));
        assert!(r.contains(&pw));
        assert!(!r.contains('…'), "no ellipsis");
        assert!(!r.contains("://"), "no client links");
        assert!(!r.contains("私钥 private key"));
        let sk = hex_encode(&cfg.reality_sk.unwrap());
        assert!(!r.contains(&sk), "private key never printed");

        let p = show_text(&path, false).unwrap();
        for secret in [&pk, &sid, &uuid, &pw] {
            assert!(!p.contains(secret.as_str()), "hidden without --reveal");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
