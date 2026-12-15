//! Self-rotating logger implementing [`log::Log`].
//!
//! Writes are buffered. At 32 MiB the buffer is flushed, `nexus.log` is
//! renamed to `nexus.log.1` (replacing any previous generation), the file is
//! reopened, and the counter resets. One generation is kept.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use std::os::unix::fs::OpenOptionsExt;

const MAX_BYTES: usize = 32 * 1024 * 1024;
const BUF_CAP: usize = 64 * 1024;

struct Inner {
    path: PathBuf,
    writer: BufWriter<File>,
    written: usize,
}

pub struct RotatingLog {
    inner: Mutex<Inner>,
}

impl RotatingLog {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(path)?;
        let written = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        Ok(RotatingLog {
            inner: Mutex::new(Inner {
                path: path.to_path_buf(),
                writer: BufWriter::with_capacity(BUF_CAP, file),
                written,
            }),
        })
    }

    fn rotate(inner: &mut Inner) -> std::io::Result<()> {
        inner.writer.flush()?;
        let rotated = rotated_path(&inner.path);
        let _ = std::fs::remove_file(&rotated);
        std::fs::rename(&inner.path, &rotated)?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o640)
            .open(&inner.path)?;
        inner.writer = BufWriter::with_capacity(BUF_CAP, file);
        inner.written = 0;
        Ok(())
    }
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".1");
    PathBuf::from(s)
}

impl log::Log for RotatingLog {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        meta.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {} {}\n", chrono_stamp(), record.level(), record.args());
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if inner.written >= MAX_BYTES {
            if let Err(e) = RotatingLog::rotate(&mut inner) {
                let _ = writeln!(std::io::stderr(), "nexus log rotate: {e}");
            }
        }
        let bytes = line.as_bytes();
        if inner.writer.write_all(bytes).is_ok() {
            inner.written += bytes.len();
            // M15: one write(2) per line would cost a syscall on every
            // INFO line; warnings and errors go out at once, the rest on
            // the 1 s flush tick (server.rs) or when the buffer fills.
            if record.level() <= log::Level::Warn {
                let _ = inner.writer.flush();
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            let _ = inner.writer.flush();
        }
    }
}

/// The configured `timezone` offset in minutes, or `None` (UTC, `Z`) when
/// it is not set. Read once from the database at startup.
static TZ_OFFSET_MIN: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(TZ_UNSET);
const TZ_UNSET: i32 = i32::MIN;

/// Follow the `timezone` setting for later log lines. `None` keeps UTC.
pub fn set_tz_offset(offset_min: Option<i16>) {
    TZ_OFFSET_MIN.store(
        offset_min.map(i32::from).unwrap_or(TZ_UNSET),
        std::sync::atomic::Ordering::Relaxed,
    );
}

fn tz_offset() -> Option<i16> {
    match TZ_OFFSET_MIN.load(std::sync::atomic::Ordering::Relaxed) {
        TZ_UNSET => None,
        m => Some(m as i16),
    }
}

fn chrono_stamp() -> String {
    stamp_at(crate::util::now_unix(), tz_offset())
}

/// `2026-12-14T13:13:16Z`, or with the offset (`...T21:13:16+08:00`).
fn stamp_at(secs: u64, offset_min: Option<i16>) -> String {
    // Avoid a time crate. Format is UTC-ish seconds plus a monotonic-looking
    // wall clock from SystemTime, rendered as unix seconds. Operators still
    // get order and a machine-readable stamp.
    let shifted = secs as i64 + offset_min.unwrap_or(0) as i64 * 60;
    let shifted = shifted.max(0) as u64;
    let days = shifted / 86400;
    let tod = shifted % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant).
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    let zone = match offset_min {
        None => "Z".to_string(),
        Some(m) => crate::config::format_tz_offset(m),
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{zone}")
}

static LOGGER: OnceLock<RotatingLog> = OnceLock::new();

pub fn init(path: &Path) -> std::io::Result<()> {
    let logger = RotatingLog::open(path)?;
    LOGGER.set(logger).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "logger already set")
    })?;
    log::set_logger(LOGGER.get().expect("logger"))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    log::set_max_level(log::LevelFilter::Info);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::Log;
    use std::io::Write;

    #[test]
    fn stamps_follow_the_configured_timezone_and_stay_utc_without_one() {
        // 2026-12-14T13:13:16Z
        let t = 1_797_253_996;
        assert_eq!(stamp_at(t, None), "2026-12-14T13:13:16Z");
        assert_eq!(stamp_at(t, Some(480)), "2026-12-14T21:13:16+08:00");
        assert_eq!(stamp_at(t, Some(0)), "2026-12-14T13:13:16+00:00");
        assert_eq!(stamp_at(t, Some(330)), "2026-12-14T18:43:16+05:30");
        // Negative offsets and day/month/year boundaries.
        assert_eq!(stamp_at(t, Some(-300)), "2026-12-14T08:13:16-05:00");
        assert_eq!(stamp_at(t, Some(-840)), "2026-12-13T23:13:16-14:00");
        assert_eq!(stamp_at(t, Some(840)), "2026-12-15T03:13:16+14:00");
        // 2026-12-31T23:30:00Z + 1 h is the next year.
        assert_eq!(
            stamp_at(1_798_759_800, Some(60)),
            "2027-01-01T00:30:00+01:00"
        );
        // 2026-01-01T00:30:00Z - 1 h is the previous year.
        assert_eq!(
            stamp_at(1_767_227_400, Some(-60)),
            "2025-12-31T23:30:00-01:00"
        );
    }

    #[test]
    fn the_log_offset_defaults_to_utc_and_can_be_set() {
        assert_eq!(tz_offset(), None);
        assert!(chrono_stamp().ends_with('Z'));
        set_tz_offset(Some(480));
        assert_eq!(tz_offset(), Some(480));
        assert!(chrono_stamp().ends_with("+08:00"));
        set_tz_offset(None);
        assert_eq!(tz_offset(), None);
        assert!(chrono_stamp().ends_with('Z'));
    }

    #[test]
    fn rotates_at_cap() {
        let dir = std::env::temp_dir().join(format!("nexus-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nexus.log");
        let log = RotatingLog::open(&path).unwrap();
        {
            let mut inner = log.inner.lock().unwrap();
            inner.writer.write_all(&[b'a'; 64]).unwrap();
            inner.written = MAX_BYTES;
        }
        log.log(
            &log::Record::builder()
                .args(format_args!("rotated"))
                .level(log::Level::Info)
                .target("test")
                .build(),
        );
        log.flush();
        let rotated = rotated_path(&path);
        assert!(rotated.exists(), "old log renamed");
        let fresh = std::fs::read_to_string(&path).unwrap();
        assert!(fresh.contains("rotated"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The service runs as `nexus`, which owns `/var/log/nexus` (0750) but
    /// cannot write `/var/log`. Rotation must work in the owned directory
    /// and fail when the directory is not writable.
    #[test]
    fn rotation_needs_a_writable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("nexus-logdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let owned = base.join("owned");
        let locked = base.join("locked");
        std::fs::create_dir_all(&owned).unwrap();
        std::fs::create_dir_all(&locked).unwrap();
        for (dir, expect_rotated) in [(&owned, true), (&locked, false)] {
            let path = dir.join("nexus.log");
            let log = RotatingLog::open(&path).unwrap();
            if !expect_rotated {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            }
            {
                let mut inner = log.inner.lock().unwrap();
                inner.written = MAX_BYTES;
            }
            log.log(
                &log::Record::builder()
                    .args(format_args!("after"))
                    .level(log::Level::Info)
                    .target("test")
                    .build(),
            );
            log.flush();
            assert_eq!(
                rotated_path(&path).exists(),
                expect_rotated,
                "{}",
                dir.display()
            );
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
