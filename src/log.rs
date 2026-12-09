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

fn chrono_stamp() -> String {
    // Avoid a time crate. Format is UTC-ish seconds plus a monotonic-looking
    // wall clock from SystemTime, rendered as unix seconds. Operators still
    // get order and a machine-readable stamp.
    let secs = crate::util::now_unix();
    let days = secs / 86400;
    let tod = secs % 86400;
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
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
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
