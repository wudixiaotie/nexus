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
//! account key, certificate chain, certificate key, optional validity window.
//!
//! Writes are atomic: temp file in the same directory, fsync, rename, fsync
//! the directory. Mode is 0600.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::crypto::{self, x25519_public};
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
        Ok(())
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

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = tmp_path(path);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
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
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

pub fn cmd_set_domain(path: &Path, domain: &str) -> Result<()> {
    if !util::valid_domain(domain) {
        return Err(err!("invalid domain"));
    }
    let mut cfg = load_or_empty(path)?;
    cfg.domain = domain.to_ascii_lowercase();
    cfg.store(path)?;
    println!("domain {}", cfg.domain);
    Ok(())
}

pub fn cmd_gen_reality(path: &Path) -> Result<()> {
    let mut cfg = load_or_empty(path)?;
    let (sk, pk) = crate::crypto::x25519_generate();
    let sid: [u8; 8] = util::random();
    cfg.reality_sk = Some(sk);
    cfg.short_id = Some(sid);
    cfg.store(path)?;
    println!("public_key {}", hex_encode(&pk));
    println!("short_id {}", hex_encode(&sid));
    Ok(())
}

pub fn cmd_gen_user(path: &Path, name: &str) -> Result<()> {
    if !util::valid_name(name) {
        return Err(err!("invalid user name"));
    }
    let mut cfg = load_or_empty(path)?;
    if cfg.users.iter().any(|u| u.name == name) {
        return Err(err!("user {name} already exists"));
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

pub fn cmd_check(path: &Path) -> Result<()> {
    let cfg = Config::load(path)?;
    cfg.integrity()?;
    println!("ok");
    Ok(())
}

pub fn cmd_show(path: &Path) -> Result<()> {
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
    println!("reality_private redacted");
    println!("cert_private redacted");
    for u in &cfg.users {
        println!("user {} uuid {}", u.name, uuid_format(&u.uuid));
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
            println!(
                "hy2://{}:{}@{}:443?sni={}&alpn=h3#{}",
                u.name, u.password, cfg.domain, cfg.domain, u.name
            );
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
        cmd_gen_reality(&path).unwrap();
        cmd_gen_user(&path, "alice").unwrap();
        let cfg = Config::load(&path).unwrap();
        cfg.integrity().unwrap();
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
}
