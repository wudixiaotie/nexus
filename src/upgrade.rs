//! `nexus upgrade`: replace this binary with the latest GitHub release.
//!
//! Steps: find the latest tag from the `/releases/latest` redirect (no API,
//! so no rate limit), download `nexus-linux-<arch>` and `SHA256SUMS` over
//! HTTPS, check the SHA-256, run the new binary once to see that it starts
//! and reports the expected version, back up the current binary to
//! `<exe>.bak`, rename the new one over it, restart the service, and wait for
//! the daemon to answer on its control socket with the new version. If it does not
//! within [`HEALTH_WAIT`], the old binary is put back and restarted.
//!
//! `SHA256SUMS` comes from the same release as the binary, so the check
//! catches corruption and truncation but not a tampered release: it protects
//! integrity, not authenticity. TLS to github.com is what authenticates the
//! release.
//!
//! A private repository answers 404 to the redirect and the download URLs.
//! With a read-only token (`NEXUS_GITHUB_TOKEN`, else `<db dir>/github.token`)
//! the release is read from `api.github.com` and the assets are downloaded
//! from their API URLs. The token goes to GitHub only: a redirect to another
//! host (the asset storage) is followed without it.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::{acme, crypto, service, stats, Result};

const DEFAULT_BASE: &str = "https://github.com/wudixiaotie/nexus/releases";
/// How long the restarted daemon has to answer before we roll back.
const HEALTH_WAIT: Duration = Duration::from_secs(10);
const MAX_BINARY: usize = 64 * 1024 * 1024;
const MAX_SUMS: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 5;
const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Only report whether a newer release exists.
    pub check: bool,
    /// Install even when the release is not newer.
    pub force: bool,
    /// Replace the binary but leave the service alone.
    pub no_restart: bool,
}

pub fn version_line() -> String {
    format!("nexus {CURRENT}")
}

/// `1.2.3` or `v1.2.3`; nothing else (no pre-release suffixes).
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut it = s.split('.');
    let mut next = || -> Option<u64> {
        let part = it.next()?;
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let v = (next()?, next()?, next()?);
    if it.next().is_some() {
        return None;
    }
    Some(v)
}

/// The release asset for a `std::env::consts::ARCH` value.
pub fn asset_name(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" => Ok("nexus-linux-amd64"),
        "aarch64" => Ok("nexus-linux-arm64"),
        other => Err(err!(
            "没有适用于 {other} 架构的发行版（只有 amd64 和 arm64）"
        )),
    }
}

/// The hash for `asset` in `sha256sum` output (`<64 hex>  <name>`).
pub fn sum_for(sums: &str, asset: &str) -> Option<[u8; 32]> {
    for line in sums.lines() {
        let mut it = line.split_whitespace();
        let (Some(hash), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        if name.trim_start_matches('*') != asset || hash.len() != 64 {
            continue;
        }
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(hash.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        return Some(out);
    }
    None
}

/// The tag in a `/releases/latest` redirect (`.../releases/tag/v0.3.0`).
fn tag_from_location(loc: &str) -> Result<String> {
    let tag = loc
        .split_once("/tag/")
        .map(|(_, t)| t.trim_end_matches('/'))
        .ok_or_else(|| err!("无法从跳转地址读出版本：{loc}"))?;
    if parse_version(tag).is_none() {
        return Err(err!("最新版本号格式不对：{tag}"));
    }
    Ok(tag.to_string())
}

fn resolve_location(current: &str, loc: &str) -> Result<String> {
    if loc.starts_with("https://") {
        Ok(loc.to_string())
    } else if loc.starts_with('/') {
        let rest = current
            .strip_prefix("https://")
            .ok_or_else(|| err!("只允许 HTTPS"))?;
        let host = rest.split('/').next().unwrap_or(rest);
        Ok(format!("https://{host}{loc}"))
    } else {
        Err(err!("拒绝跳转到非 HTTPS 地址：{loc}"))
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?.to_ascii_lowercase();
    let host = host.strip_suffix(":443").unwrap_or(&host).to_string();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Where a redirect goes, and whether the `Authorization` header may go
/// with it: only while every hop stays on the same host. GitHub sends asset
/// downloads on to a storage host that rejects a request carrying GitHub's
/// token, and the token must not leave GitHub anyway. Once dropped it is
/// never added back.
fn next_hop(current: &str, loc: &str, send_auth: bool) -> Result<(String, bool)> {
    let next = resolve_location(current, loc)?;
    let same = match (host_of(current), host_of(&next)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    Ok((next, send_auth && same))
}

type Reply = (u16, Vec<(String, String)>, Vec<u8>);

/// Follow up to [`MAX_REDIRECTS`] redirects from `url`. `fetch(url,
/// send_auth)` does one request. Returns the status and body of the first
/// answer that is not a redirect.
async fn follow<F, Fut>(url: &str, send_auth: bool, mut fetch: F) -> Result<(u16, Vec<u8>)>
where
    F: FnMut(String, bool) -> Fut,
    Fut: std::future::Future<Output = Result<Reply>>,
{
    let mut url = url.to_string();
    let mut send_auth = send_auth;
    for _ in 0..=MAX_REDIRECTS {
        let (status, headers, body) = fetch(url.clone(), send_auth).await?;
        match status {
            301 | 302 | 303 | 307 | 308 => {
                let loc = header(&headers, "location").ok_or_else(|| err!("跳转缺少 Location"))?;
                (url, send_auth) = next_hop(&url, loc, send_auth)?;
            }
            _ => return Ok((status, body)),
        }
    }
    Err(err!("跳转次数过多"))
}

/// A GitHub token and the `Accept` header for one request.
struct Auth<'a> {
    token: &'a str,
    accept: &'a str,
}

/// GET with up to [`MAX_REDIRECTS`] redirects, HTTPS only. With `auth` the
/// token goes to the first host only (see [`next_hop`]). Errors never
/// contain the token.
async fn get(url: &str, max: usize, timeout: Duration, auth: Option<&Auth<'_>>) -> Result<Vec<u8>> {
    let (status, body) = follow(url, auth.is_some(), |u, send| async move {
        match (auth, send) {
            (Some(a), true) => {
                let bearer = format!("Bearer {}", a.token);
                acme::https_get_with(
                    &u,
                    "nexus",
                    &[
                        ("Authorization", &bearer),
                        ("Accept", a.accept),
                        ("X-GitHub-Api-Version", API_VERSION),
                    ],
                    max,
                    timeout,
                )
                .await
            }
            (Some(a), false) => {
                acme::https_get_with(&u, "nexus", &[("Accept", a.accept)], max, timeout).await
            }
            (None, _) => acme::https_get(&u, max, timeout).await,
        }
        .map_err(|e| err!("下载失败 {u}：{e}"))
    })
    .await?;
    match status {
        200 => Ok(body),
        401 | 403 if auth.is_some() => Err(err!(
            "GitHub 拒绝了 Token（HTTP {status}）：请检查 Token 是否过期，以及是否有这个仓库的 Contents: Read-only 权限：{url}"
        )),
        404 => Err(err!("发行版里没有这个文件（HTTP 404）：{url}")),
        other => Err(err!("HTTP {other}：{url}")),
    }
}

/// The text after a 404 without a token: a private repository answers
/// 404 to everyone who is not signed in.
fn private_hint(db: &Path) -> String {
    format!(
        "如果仓库是私有的，请把只读 GitHub Token（Contents: Read-only）保存到 {}（chmod 600），或设置环境变量 {TOKEN_ENV}",
        token_path(db).display()
    )
}

async fn latest_tag(base: &str, hint: &str) -> Result<String> {
    let url = format!("{base}/latest");
    let (status, headers, _) = acme::https_get(&url, 64 * 1024, Duration::from_secs(30))
        .await
        .map_err(|e| err!("查询最新版本失败 {url}：{e}"))?;
    if status == 404 {
        return Err(err!("查询最新版本失败：HTTP 404（{url}）。{hint}"));
    }
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(err!("查询最新版本失败：HTTP {status}（{url}）"));
    }
    let loc =
        header(&headers, "location").ok_or_else(|| err!("查询最新版本失败：没有 Location"))?;
    tag_from_location(loc)
}

/// Environment variable with a GitHub token for a private repository.
const TOKEN_ENV: &str = "NEXUS_GITHUB_TOKEN";
const TOKEN_FILE: &str = "github.token";
const API_LATEST: &str = "https://api.github.com/repos/wudixiaotie/nexus/releases/latest";
const API_ASSET_PREFIX: &str = "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/";
const API_VERSION: &str = "2022-11-28";

/// `<db dir>/github.token`, next to the database.
fn token_path(db: &Path) -> PathBuf {
    match db.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.join(TOKEN_FILE),
        _ => PathBuf::from(TOKEN_FILE),
    }
}

/// A token is printable ASCII without spaces (`github_pat_...`, `ghp_...`).
fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic())
}

/// The GitHub token, if any: `NEXUS_GITHUB_TOKEN` first, else the first
/// line of `<db dir>/github.token`. Blank values and a missing file mean
/// "no token" (a public repository). The token is never part of an error.
pub fn load_token(db: &Path) -> Result<Option<String>> {
    token_from(std::env::var(TOKEN_ENV).ok().as_deref(), db)
}

fn token_from(env: Option<&str>, db: &Path) -> Result<Option<String>> {
    if let Some(t) = env.map(str::trim).filter(|t| !t.is_empty()) {
        if !valid_token(t) {
            return Err(err!("环境变量 {TOKEN_ENV} 里的 Token 含有空白或不可见字符"));
        }
        return Ok(Some(t.to_string()));
    }
    let path = token_path(db);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err!("无法读取 {}：{e}", path.display())),
    };
    let Some(t) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return Ok(None);
    };
    if !valid_token(t) {
        return Err(err!("{} 里的 Token 含有空白或不可见字符", path.display()));
    }
    Ok(Some(t.to_string()))
}

/// A release as the API reports it: the tag and its assets (name, API URL).
#[derive(Debug, PartialEq, Eq)]
struct Release {
    tag: String,
    assets: Vec<(String, String)>,
}

impl Release {
    /// The API URL of asset `name`; only GitHub's own asset URLs, so the
    /// token cannot be sent anywhere else.
    fn asset_url(&self, name: &str) -> Result<&str> {
        let (_, url) = self
            .assets
            .iter()
            .find(|(n, _)| n == name)
            .ok_or_else(|| err!("发行版 {} 里没有 {name}", self.tag))?;
        if !url.starts_with(API_ASSET_PREFIX) {
            return Err(err!(
                "发行版里 {name} 的下载地址不是 GitHub 资源地址：{url}"
            ));
        }
        Ok(url)
    }
}

/// Just enough JSON for a release: strings, objects and arrays; other
/// values (numbers, true, false, null) are skipped.
#[derive(Debug)]
enum Json {
    Str(String),
    Obj(Vec<(String, Json)>),
    Arr(Vec<Json>),
    Other,
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(v) => v.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct JsonReader<'a> {
    b: &'a [u8],
    i: usize,
}

impl JsonReader<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<()> {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(err!("发行版 JSON 格式不对"))
        }
    }

    fn string(&mut self) -> Result<String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self
                .b
                .get(self.i)
                .ok_or_else(|| err!("发行版 JSON 不完整"))?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self
                        .b
                        .get(self.i)
                        .ok_or_else(|| err!("发行版 JSON 不完整"))?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = self
                                .b
                                .get(self.i..self.i + 4)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .ok_or_else(|| err!("发行版 JSON 格式不对"))?;
                            self.i += 4;
                            let ch = char::from_u32(hex).unwrap_or('\u{fffd}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| err!("发行版 JSON 不是 UTF-8"))
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > 16 {
            return Err(err!("发行版 JSON 嵌套太深"));
        }
        self.ws();
        match self.b.get(self.i) {
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'{') => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(v));
                }
                loop {
                    let k = self.string()?;
                    self.eat(b':')?;
                    v.push((k, self.value(depth + 1)?));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(v));
                        }
                        _ => return Err(err!("发行版 JSON 格式不对")),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(v));
                }
                loop {
                    v.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(v));
                        }
                        _ => return Err(err!("发行版 JSON 格式不对")),
                    }
                }
            }
            Some(_) => {
                let start = self.i;
                while self.i < self.b.len() && !b",]} \t\r\n".contains(&self.b[self.i]) {
                    self.i += 1;
                }
                if self.i == start {
                    return Err(err!("发行版 JSON 格式不对"));
                }
                Ok(Json::Other)
            }
            None => Err(err!("发行版 JSON 不完整")),
        }
    }
}

/// `tag_name` and the `name` / `url` of every asset from the body of
/// `GET /repos/.../releases/latest`. The asset `url` is the API address
/// (`.../releases/assets/<id>`), not the browser download address.
fn parse_release(body: &str) -> Result<Release> {
    let mut r = JsonReader {
        b: body.as_bytes(),
        i: 0,
    };
    let root = r.value(0)?;
    let tag = root
        .get("tag_name")
        .and_then(Json::str)
        .ok_or_else(|| err!("发行版 JSON 里没有 tag_name"))?;
    if parse_version(tag).is_none() {
        return Err(err!("最新版本号格式不对：{tag}"));
    }
    let mut assets = Vec::new();
    if let Some(Json::Arr(list)) = root.get("assets") {
        for a in list {
            if let (Some(n), Some(u)) = (
                a.get("name").and_then(Json::str),
                a.get("url").and_then(Json::str),
            ) {
                assets.push((n.to_string(), u.to_string()));
            }
        }
    }
    Ok(Release {
        tag: tag.to_string(),
        assets,
    })
}

async fn fetch_release(token: &str) -> Result<Release> {
    let auth = Auth {
        token,
        accept: "application/vnd.github+json",
    };
    let body = get(
        API_LATEST,
        1024 * 1024,
        Duration::from_secs(30),
        Some(&auth),
    )
    .await?;
    parse_release(&String::from_utf8_lossy(&body))
}

fn euid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

fn is_root() -> bool {
    // NEXUS_UPGRADE_ALLOW_NONROOT exists for the end-to-end test only.
    std::env::var_os("NEXUS_UPGRADE_ALLOW_NONROOT").is_some() || euid() == Some(0)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Write `data` to a new 0755 file next to `exe` and flush it to disk.
fn write_beside(exe: &Path, tag: &str, data: &[u8]) -> Result<PathBuf> {
    let tmp = with_suffix(exe, &format!(".{tag}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)
        .map_err(|e| err!("无法在 {} 旁创建临时文件：{e}", tmp.display()))?;
    let res = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err!("写入 {} 失败：{e}", tmp.display()));
    }
    // The umask may have cleared bits at creation.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    Ok(tmp)
}

fn sync_dir(path: &Path) {
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

/// Run `exe version` and return the version it prints.
fn probe_version(exe: &Path) -> Result<String> {
    let out = Command::new(exe)
        .arg("version")
        .output()
        .map_err(|e| err!("新二进制无法运行：{e}"))?;
    if !out.status.success() {
        return Err(err!("新二进制 version 命令失败：{}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .strip_prefix("nexus ")
        .map(str::to_string)
        .ok_or_else(|| err!("新二进制输出异常：{}", text.trim()))
}

/// How to restart the daemon, if we know how: `systemctl restart nexus`
/// when systemd has the unit (deploy_ubuntu.sh), `rc-service nexus restart`
/// when OpenRC has the service (deploy.sh). Also the matching status command
/// for messages.
fn restart_command() -> Option<(Vec<String>, String)> {
    // NEXUS_UPGRADE_RESTART is a shell command, for the end-to-end test only.
    if let Ok(cmd) = std::env::var("NEXUS_UPGRADE_RESTART") {
        return Some((vec!["sh".into(), "-c".into(), cmd], "nexus stat".into()));
    }
    service::detect().map(|m| (m.command("restart"), m.hint("status")))
}

fn restart(cmd: &[String]) -> Result<()> {
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .map_err(|e| err!("无法执行 {}：{e}", cmd.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(err!(
            "{} 失败（{}）：{}",
            cmd.join(" "),
            out.status,
            msg.trim()
        ))
    }
}

/// Wait for the daemon to answer on its control socket. With `want`, it must
/// also report that version (a daemon older than 0.3.0 reports none, so the
/// rollback to one only needs an answer).
fn wait_healthy(db: &Path, want: Option<&str>, wait: Duration) -> Option<String> {
    let start = Instant::now();
    loop {
        if let Ok(Some(got)) = stats::daemon_version(db) {
            if want.map(|w| w == got).unwrap_or(true) {
                return Some(got);
            }
        }
        if start.elapsed() >= wait {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn daemon_running(db: &Path) -> bool {
    matches!(stats::daemon_version(db), Ok(Some(_)))
}

fn copy_atomic(from: &Path, to: &Path) -> Result<()> {
    let tmp = with_suffix(to, &format!(".{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> Result<()> {
        std::fs::copy(from, &tmp)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::File::open(&tmp)?.sync_all()?;
        std::fs::rename(&tmp, to)?;
        sync_dir(to);
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

pub fn run(db: &Path, opts: Options) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| err!("runtime: {e}"))?;
    let base = std::env::var("NEXUS_UPGRADE_BASE")
        .unwrap_or_else(|_| DEFAULT_BASE.to_string())
        .trim_end_matches('/')
        .to_string();
    let current = parse_version(CURRENT).ok_or_else(|| err!("本程序版本号异常：{CURRENT}"))?;
    println!("当前版本  v{CURRENT}");
    if !opts.check && !is_root() {
        return Err(err!(
            "升级需要 root 权限（要替换 /usr/local/bin/nexus 并重启服务），请用 root 运行"
        ));
    }
    let token = load_token(db)?;
    let release = match &token {
        Some(t) => {
            println!("访问方式  使用 GitHub Token（私有仓库）");
            Some(rt.block_on(fetch_release(t))?)
        }
        None => None,
    };
    let tag = match &release {
        Some(r) => r.tag.clone(),
        None => rt.block_on(latest_tag(&base, &private_hint(db)))?,
    };
    let latest = parse_version(&tag).ok_or_else(|| err!("最新版本号格式不对：{tag}"))?;
    println!("最新版本  {tag}");
    if latest <= current && !opts.force {
        println!("已是最新");
        return Ok(());
    }
    if opts.check {
        if latest > current {
            println!("有新版本，运行 nexus upgrade 升级");
        } else {
            println!("已是最新");
        }
        return Ok(());
    }
    if latest <= current {
        println!("--force：重新安装 {tag}");
    }

    let asset = asset_name(std::env::consts::ARCH)?;
    let download = |name: &str, max: usize, timeout: Duration| -> Result<Vec<u8>> {
        match (&token, &release) {
            (Some(t), Some(r)) => {
                let auth = Auth {
                    token: t,
                    accept: "application/octet-stream",
                };
                rt.block_on(get(r.asset_url(name)?, max, timeout, Some(&auth)))
            }
            _ => rt.block_on(get(
                &format!("{base}/download/{tag}/{name}"),
                max,
                timeout,
                None,
            )),
        }
    };
    let sums = download("SHA256SUMS", MAX_SUMS, Duration::from_secs(30))?;
    let sums = String::from_utf8_lossy(&sums);
    let want = sum_for(&sums, asset).ok_or_else(|| err!("SHA256SUMS 里没有 {asset}"))?;
    let bin = download(asset, MAX_BINARY, Duration::from_secs(300))?;
    println!("已下载    {asset}（{}）", stats::human(bin.len() as u64));
    if crypto::sha256(&bin) != want {
        return Err(err!(
            "SHA256 校验失败：下载的文件与 SHA256SUMS 不符，已放弃升级"
        ));
    }
    if bin.len() < 1024 || &bin[..4] != b"\x7fELF" {
        return Err(err!("下载的文件不是可执行程序，已放弃升级"));
    }
    println!("SHA256    校验通过");

    let exe = std::env::current_exe().map_err(|e| err!("找不到当前程序路径：{e}"))?;
    let new = write_beside(&exe, &tag, &bin)?;
    let target = tag.trim_start_matches('v').to_string();
    match probe_version(&new) {
        Ok(v) if v == target => {}
        Ok(v) => {
            let _ = std::fs::remove_file(&new);
            return Err(err!(
                "新二进制自称版本 {v}，与发行版 {target} 不符，已放弃升级"
            ));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&new);
            return Err(e);
        }
    }
    let bak = with_suffix(&exe, ".bak");
    let was_running = daemon_running(db);
    let installed = copy_atomic(&exe, &bak).and_then(|_| {
        std::fs::rename(&new, &exe)?;
        sync_dir(&exe);
        Ok(())
    });
    if let Err(e) = installed {
        let _ = std::fs::remove_file(&new);
        return Err(err!("替换 {} 失败：{e}", exe.display()));
    }
    println!(
        "已替换    {}（旧版本备份为 {}）",
        exe.display(),
        bak.display()
    );

    if opts.no_restart {
        println!("未重启    已按 --no-restart 跳过；重启服务后新版本才生效");
        return Ok(());
    }
    if !was_running {
        println!(
            "未重启    守护进程当前没有运行；需要时手动启动：{}",
            service::likely().hint("start")
        );
        return Ok(());
    }
    let Some((cmd, status)) = restart_command() else {
        println!("未重启    没有找到 nexus 服务（systemd 或 OpenRC），请手动重启后新版本才生效");
        return Ok(());
    };
    let started = restart(&cmd);
    if let Err(e) = &started {
        println!("重启命令出错：{e}");
    }
    if started.is_ok() {
        if let Some(v) = wait_healthy(db, Some(&target), HEALTH_WAIT) {
            println!("已重启    {}", cmd.join(" "));
            println!("守护进程  已在运行 v{v}");
            return Ok(());
        }
    }
    println!("守护进程  重启后 {} 秒内没有就绪", HEALTH_WAIT.as_secs());
    rollback(db, &exe, &bak, &cmd, &status)?;
    Err(err!(
        "升级到 {tag} 失败，已回滚到 v{CURRENT}；请查看日志 /var/log/nexus/nexus.log"
    ))
}

fn rollback(db: &Path, exe: &Path, bak: &Path, cmd: &[String], status: &str) -> Result<()> {
    copy_atomic(bak, exe).map_err(|e| {
        err!(
            "回滚失败：无法恢复 {}（{e}）。请手动执行：cp {} {}",
            exe.display(),
            bak.display(),
            exe.display()
        )
    })?;
    println!("已回滚    {} 恢复为旧版本", exe.display());
    match restart(cmd) {
        Ok(()) => match wait_healthy(db, None, HEALTH_WAIT) {
            Some(_) => println!("守护进程  旧版本已重新运行"),
            None => println!("守护进程  旧版本也没有就绪，请检查：{status}"),
        },
        Err(e) => println!("重启旧版本失败：{e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_and_compare() {
        assert_eq!(parse_version("v0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_version("1.12.7"), Some((1, 12, 7)));
        for bad in [
            "",
            "v",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1.2.3-rc1",
            "v1..3",
            "-1.2.3",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert!(parse_version("v0.10.0") > parse_version("v0.9.9"));
        assert!(parse_version("v0.3.0") > parse_version("v0.2.1"));
        assert!(parse_version(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn arch_maps_to_asset() {
        assert_eq!(asset_name("x86_64").unwrap(), "nexus-linux-amd64");
        assert_eq!(asset_name("aarch64").unwrap(), "nexus-linux-arm64");
        assert!(asset_name("riscv64").is_err());
    }

    #[test]
    fn sums_file_lookup() {
        let h1 = "aa".repeat(32);
        let h2 = "0f".repeat(32);
        let text = format!("{h1}  nexus-linux-amd64\n{h2} *nexus-linux-arm64\n");
        assert_eq!(sum_for(&text, "nexus-linux-amd64"), Some([0xaa; 32]));
        assert_eq!(sum_for(&text, "nexus-linux-arm64"), Some([0x0f; 32]));
        assert_eq!(sum_for(&text, "nexus-linux-mips"), None);
        assert_eq!(
            sum_for("zz  nexus-linux-amd64\n", "nexus-linux-amd64"),
            None
        );
        assert_eq!(
            sum_for(
                &format!("{}  nexus-linux-amd64", "g".repeat(64)),
                "nexus-linux-amd64"
            ),
            None
        );
    }

    #[test]
    fn latest_redirect_and_locations() {
        assert_eq!(
            tag_from_location("https://github.com/wudixiaotie/nexus/releases/tag/v0.3.0").unwrap(),
            "v0.3.0"
        );
        assert!(tag_from_location("https://github.com/wudixiaotie/nexus/releases").is_err());
        assert!(tag_from_location("https://x/releases/tag/v1.0.0-rc1").is_err());
        assert!(tag_from_location("https://x/releases/tag/../../evil").is_err());
        assert_eq!(
            resolve_location("https://github.com/a/b", "/c/d").unwrap(),
            "https://github.com/c/d"
        );
        assert_eq!(
            resolve_location("https://github.com/a", "https://cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert!(resolve_location("https://github.com/a", "http://cdn.example/x").is_err());
    }

    #[test]
    fn install_is_atomic_and_executable() {
        let dir = std::env::temp_dir().join(format!("nexus-upg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("nexus");
        std::fs::write(&exe, b"old").unwrap();
        let tmp = write_beside(&exe, "v9.9.9", b"new").unwrap();
        assert_eq!(tmp.parent(), exe.parent());
        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let bak = with_suffix(&exe, ".bak");
        copy_atomic(&exe, &bak).unwrap();
        std::fs::rename(&tmp, &exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(std::fs::read(&bak).unwrap(), b"old");
        // Roll back.
        copy_atomic(&bak, &exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        // No stray temp files.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-tok-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn token_comes_from_the_environment_first_then_the_file_beside_the_db() {
        let dir = tmpdir("prio");
        let db = dir.join("nexus.db");
        assert_eq!(token_path(&db), dir.join("github.token"));
        assert_eq!(token_from(None, &db).unwrap(), None, "no file, no token");
        std::fs::write(dir.join("github.token"), "  github_pat_file  \n").unwrap();
        assert_eq!(
            token_from(None, &db).unwrap().as_deref(),
            Some("github_pat_file")
        );
        // The environment wins, trimmed.
        assert_eq!(
            token_from(Some("  ghp_env \n"), &db).unwrap().as_deref(),
            Some("ghp_env")
        );
        // A blank variable falls through to the file.
        assert_eq!(
            token_from(Some("   "), &db).unwrap().as_deref(),
            Some("github_pat_file")
        );
        assert_eq!(
            token_from(Some(""), &db).unwrap().as_deref(),
            Some("github_pat_file")
        );
        // First non-empty line only.
        std::fs::write(dir.join("github.token"), "\n\n tok1 \ntok2\n").unwrap();
        assert_eq!(token_from(None, &db).unwrap().as_deref(), Some("tok1"));
        // An empty or blank file is no token.
        std::fs::write(dir.join("github.token"), " \n\t\n").unwrap();
        assert_eq!(token_from(None, &db).unwrap(), None);
        std::fs::write(dir.join("github.token"), "").unwrap();
        assert_eq!(token_from(None, &db).unwrap(), None);
        // The db may be a bare file name: the file is beside it, in ".".
        assert_eq!(
            token_path(Path::new("nexus.db")),
            PathBuf::from("github.token")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_malformed_token_is_refused_without_echoing_it() {
        let dir = tmpdir("bad");
        let db = dir.join("nexus.db");
        let e = token_from(Some("github_pat_abc def\r\nX-Evil: 1"), &db).unwrap_err();
        let msg = e.to_string();
        assert!(
            !msg.contains("github_pat_abc") && !msg.contains("Evil"),
            "{msg}"
        );
        std::fs::write(dir.join("github.token"), "secret-tok en\n").unwrap();
        let e = token_from(None, &db).unwrap_err();
        assert!(!e.to_string().contains("secret-tok"), "{e}");
        assert!(valid_token("github_pat_11AA_bb"));
        assert!(!valid_token("") && !valid_token("a b") && !valid_token("a\tb"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    const RELEASE_JSON: &str = r#"{
  "url": "https://api.github.com/repos/wudixiaotie/nexus/releases/1",
  "tag_name": "v0.11.2",
  "name": "v0.11.2 \"quoted\"",
  "author": {"login": "wudixiaotie", "url": "https://api.github.com/users/wudixiaotie"},
  "draft": false, "prerelease": false, "id": 42, "body": null,
  "assets": [
    {
      "url": "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/101",
      "id": 101,
      "name": "nexus-linux-amd64",
      "uploader": {"login": "bot", "url": "https://api.github.com/users/bot", "name": "NOT-AN-ASSET"},
      "size": 4444120,
      "browser_download_url": "https://github.com/wudixiaotie/nexus/releases/download/v0.11.2/nexus-linux-amd64"
    },
    {"name": "nexus-linux-arm64", "url": "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/102"},
    {"name": "SHA256SUMS", "url": "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/103", "label": null}
  ]
}"#;

    #[test]
    fn release_json_gives_the_tag_and_the_api_url_of_each_asset() {
        let r = parse_release(RELEASE_JSON).unwrap();
        assert_eq!(r.tag, "v0.11.2");
        assert_eq!(r.assets.len(), 3);
        let base = "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/";
        assert_eq!(
            r.asset_url("nexus-linux-amd64").unwrap(),
            format!("{base}101")
        );
        assert_eq!(
            r.asset_url("nexus-linux-arm64").unwrap(),
            format!("{base}102")
        );
        assert_eq!(r.asset_url("SHA256SUMS").unwrap(), format!("{base}103"));
        assert!(r.asset_url("nexus-linux-mips").is_err());
    }

    #[test]
    fn release_json_edge_cases() {
        // No assets (key missing or empty): still a release, with no asset.
        let r = parse_release(r#"{"tag_name":"v1.2.3"}"#).unwrap();
        assert!(r.assets.is_empty());
        let r = parse_release(r#"{"tag_name":"v1.2.3","assets":[]}"#).unwrap();
        assert!(r.assets.is_empty());
        // Escapes, unicode and a key that only looks like tag_name.
        let r = parse_release(
            r#"{"body":"\"tag_name\": \"v9.9.9\"","tag_name":"v1.2.3","assets":[{"name":"a\u0062c\\d","url":"u"}]}"#,
        )
        .unwrap();
        assert_eq!(r.tag, "v1.2.3");
        assert_eq!(r.assets, vec![("abc\\d".to_string(), "u".to_string())]);
        // Errors.
        for bad in [
            "",
            "{",
            "[]",
            r#"{"assets":[]}"#,
            r#"{"tag_name":"latest"}"#,
            r#"{"tag_name":1}"#,
            r#"{"tag_name":"v1.2.3""#,
            r#"{"tag_name" "v1.2.3"}"#,
            r#"{"tag_name":"v1.2.3","assets":[{"name":"x"#,
        ] {
            assert!(parse_release(bad).is_err(), "{bad:?}");
        }
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert!(parse_release(&deep).is_err());
    }

    #[test]
    fn only_githubs_own_asset_urls_ever_get_the_token() {
        let r = Release {
            tag: "v1.0.0".into(),
            assets: vec![
                (
                    "evil".into(),
                    "https://evil.example/releases/assets/1".into(),
                ),
                (
                    "other-repo".into(),
                    "https://api.github.com/repos/someone/else/releases/assets/1".into(),
                ),
            ],
        };
        assert!(r.asset_url("evil").is_err());
        assert!(r.asset_url("other-repo").is_err());
    }

    #[test]
    fn hosts_compare_without_port_443_case_or_userinfo() {
        assert_eq!(
            host_of("https://API.GitHub.com/a?b#c").as_deref(),
            Some("api.github.com")
        );
        assert_eq!(
            host_of("https://api.github.com:443/a").as_deref(),
            Some("api.github.com")
        );
        assert_eq!(
            host_of("https://api.github.com:8443/a").as_deref(),
            Some("api.github.com:8443")
        );
        assert_eq!(
            host_of("https://api.github.com@evil.example/a").as_deref(),
            Some("evil.example")
        );
        assert_eq!(host_of("http://api.github.com/a"), None);
        assert_eq!(host_of("https:///a"), None);
    }

    #[test]
    fn a_redirect_to_another_host_drops_the_token_and_the_same_host_keeps_it() {
        let api = "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/101";
        let s3 = "https://objects.githubusercontent.com/github-production-release-asset/1?X-Amz-Signature=x";
        // GitHub -> storage: stripped.
        assert_eq!(next_hop(api, s3, true).unwrap(), (s3.to_string(), false));
        // Same host, absolute or relative: kept.
        assert_eq!(
            next_hop(api, "https://api.github.com/other", true).unwrap(),
            ("https://api.github.com/other".to_string(), true)
        );
        assert_eq!(
            next_hop(api, "/other", true).unwrap(),
            ("https://api.github.com/other".to_string(), true)
        );
        // Another port is another host.
        assert!(
            !next_hop(api, "https://api.github.com:8443/x", true)
                .unwrap()
                .1
        );
        // A look-alike host is another host.
        assert!(
            !next_hop(api, "https://api.github.com.evil.example/x", true)
                .unwrap()
                .1
        );
        // Once dropped, never back, even on returning to the first host.
        assert!(!next_hop(s3, api, false).unwrap().1);
        // No token to begin with stays none.
        assert!(!next_hop(api, "/other", false).unwrap().1);
        // Never to plain HTTP.
        assert!(next_hop(api, "http://api.github.com/x", true).is_err());
    }

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>;

    fn fake(
        script: Vec<(u16, Option<&'static str>)>,
        seen: &Seen,
    ) -> impl FnMut(String, bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Reply>>>>
    {
        let seen = std::sync::Arc::clone(seen);
        let mut script = script.into_iter();
        move |url, send| {
            seen.lock().unwrap().push((url, send));
            let (status, loc) = script.next().unwrap_or((500, None));
            let headers = loc
                .map(|l| vec![("location".to_string(), l.to_string())])
                .unwrap_or_default();
            Box::pin(async move { Ok((status, headers, b"body".to_vec())) })
        }
    }

    #[tokio::test]
    async fn the_asset_download_sends_the_token_to_github_and_not_to_the_storage_host() {
        let seen: Seen = Default::default();
        let (status, body) = follow(
            "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/101",
            true,
            fake(
                vec![
                    (302, Some("https://objects.githubusercontent.com/x?sig=1")),
                    (200, None),
                ],
                &seen,
            ),
        )
        .await
        .unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"body"[..]));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                (
                    "https://api.github.com/repos/wudixiaotie/nexus/releases/assets/101"
                        .to_string(),
                    true
                ),
                (
                    "https://objects.githubusercontent.com/x?sig=1".to_string(),
                    false
                ),
            ]
        );
    }

    #[tokio::test]
    async fn same_host_redirects_keep_the_token_and_later_cross_host_hops_lose_it() {
        let seen: Seen = Default::default();
        follow(
            "https://api.github.com/a",
            true,
            fake(
                vec![
                    (301, Some("/b")),
                    (307, Some("https://api.github.com/c")),
                    (308, Some("https://cdn.example/d")),
                    (303, Some("https://api.github.com/e")),
                    (200, None),
                ],
                &seen,
            ),
        )
        .await
        .unwrap();
        let sends: Vec<bool> = seen.lock().unwrap().iter().map(|(_, s)| *s).collect();
        assert_eq!(sends, [true, true, true, false, false]);
        // Without a token nothing is ever sent.
        let seen: Seen = Default::default();
        follow(
            "https://github.com/a",
            false,
            fake(vec![(302, Some("/b")), (200, None)], &seen),
        )
        .await
        .unwrap();
        assert!(seen.lock().unwrap().iter().all(|(_, s)| !*s));
    }

    #[tokio::test]
    async fn redirect_loops_and_missing_locations_are_errors() {
        let seen: Seen = Default::default();
        let script = vec![(302, Some("/again")); MAX_REDIRECTS + 1];
        assert!(
            follow("https://api.github.com/a", true, fake(script, &seen))
                .await
                .is_err()
        );
        let seen: Seen = Default::default();
        assert!(follow(
            "https://api.github.com/a",
            true,
            fake(vec![(302, None)], &seen)
        )
        .await
        .is_err());
        // Non-redirect statuses come back as they are.
        let seen: Seen = Default::default();
        let (status, _) = follow(
            "https://api.github.com/a",
            true,
            fake(vec![(404, None)], &seen),
        )
        .await
        .unwrap();
        assert_eq!(status, 404);
    }

    #[test]
    fn the_404_hint_names_the_token_file_and_variable() {
        let hint = private_hint(Path::new("/var/lib/nexus/nexus.db"));
        assert!(hint.contains("私有"), "{hint}");
        assert!(hint.contains("/var/lib/nexus/github.token"), "{hint}");
        assert!(hint.contains("chmod 600"), "{hint}");
        assert!(hint.contains("NEXUS_GITHUB_TOKEN"), "{hint}");
    }

    #[tokio::test]
    async fn request_headers_with_line_breaks_are_refused_before_any_connection() {
        let e = acme::https_get_with(
            "https://example.invalid/x",
            "nexus",
            &[("Authorization", "Bearer abc\r\nX-Evil: 1")],
            1024,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(!e.to_string().contains("abc"), "{e}");
    }
}
