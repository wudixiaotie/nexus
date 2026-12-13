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

/// GET with up to [`MAX_REDIRECTS`] redirects, HTTPS only.
async fn get(url: &str, max: usize, timeout: Duration) -> Result<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (status, headers, body) = acme::https_get(&url, max, timeout)
            .await
            .map_err(|e| err!("下载失败 {url}：{e}"))?;
        match status {
            200 => return Ok(body),
            301 | 302 | 303 | 307 | 308 => {
                let loc = header(&headers, "location").ok_or_else(|| err!("跳转缺少 Location"))?;
                url = resolve_location(&url, loc)?;
            }
            404 => return Err(err!("发行版里没有这个文件（HTTP 404）：{url}")),
            other => return Err(err!("HTTP {other}：{url}")),
        }
    }
    Err(err!("跳转次数过多"))
}

async fn latest_tag(base: &str) -> Result<String> {
    let url = format!("{base}/latest");
    let (status, headers, _) = acme::https_get(&url, 64 * 1024, Duration::from_secs(30))
        .await
        .map_err(|e| err!("查询最新版本失败 {url}：{e}"))?;
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(err!("查询最新版本失败：HTTP {status}（{url}）"));
    }
    let loc =
        header(&headers, "location").ok_or_else(|| err!("查询最新版本失败：没有 Location"))?;
    tag_from_location(loc)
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
    let tag = rt.block_on(latest_tag(&base))?;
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
    let sums = rt.block_on(get(
        &format!("{base}/download/{tag}/SHA256SUMS"),
        MAX_SUMS,
        Duration::from_secs(30),
    ))?;
    let sums = String::from_utf8_lossy(&sums);
    let want = sum_for(&sums, asset).ok_or_else(|| err!("SHA256SUMS 里没有 {asset}"))?;
    let bin = rt.block_on(get(
        &format!("{base}/download/{tag}/{asset}"),
        MAX_BINARY,
        Duration::from_secs(300),
    ))?;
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
}
