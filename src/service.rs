//! Which service manager runs the daemon: systemd (deploy_ubuntu.sh) or
//! OpenRC (deploy.sh). Used for the restart in `nexus upgrade` and for the
//! commands the CLI suggests.

use std::path::Path;
use std::process::Command;

/// The unit / service name both deploy scripts install.
pub const SERVICE: &str = "nexus";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manager {
    Systemd,
    OpenRc,
}

impl Manager {
    /// `["systemctl", "restart", "nexus"]` or `["rc-service", "nexus", "restart"]`.
    pub fn command(self, action: &str) -> Vec<String> {
        match self {
            Manager::Systemd => vec!["systemctl".into(), action.into(), SERVICE.into()],
            Manager::OpenRc => vec!["rc-service".into(), SERVICE.into(), action.into()],
        }
    }

    /// The same command as one line for a message.
    pub fn hint(self, action: &str) -> String {
        self.command(action).join(" ")
    }

    pub fn name(self) -> &'static str {
        match self {
            Manager::Systemd => "systemd",
            Manager::OpenRc => "OpenRC",
        }
    }
}

/// systemd is PID 1 (sd_booted(3): `/run/systemd/system` exists).
fn systemd_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

fn succeeds(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// The decision, separated for tests: a booted systemd with a `nexus` unit
/// wins, then an OpenRC `nexus` service.
pub fn pick(systemd: bool, systemd_unit: bool, openrc_service: bool) -> Option<Manager> {
    if systemd && systemd_unit {
        Some(Manager::Systemd)
    } else if openrc_service {
        Some(Manager::OpenRc)
    } else {
        None
    }
}

/// The manager that has a `nexus` service installed, if any.
pub fn detect() -> Option<Manager> {
    let systemd = systemd_running();
    let unit = systemd && succeeds("systemctl", &["cat", &format!("{SERVICE}.service")]);
    let openrc = !unit && succeeds("rc-service", &["-e", SERVICE]);
    pick(systemd, unit, openrc)
}

/// The manager to name in a hint: the one with the service, else the one
/// this host boots with (systemd when it is PID 1, otherwise OpenRC).
pub fn likely() -> Manager {
    detect().unwrap_or(if systemd_running() {
        Manager::Systemd
    } else {
        Manager::OpenRc
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_match_each_manager() {
        assert_eq!(Manager::Systemd.hint("restart"), "systemctl restart nexus");
        assert_eq!(Manager::OpenRc.hint("restart"), "rc-service nexus restart");
        assert_eq!(Manager::Systemd.hint("status"), "systemctl status nexus");
        assert_eq!(Manager::OpenRc.hint("start"), "rc-service nexus start");
    }

    #[test]
    fn systemd_unit_wins_then_openrc() {
        assert_eq!(pick(true, true, false), Some(Manager::Systemd));
        assert_eq!(pick(true, true, true), Some(Manager::Systemd));
        assert_eq!(pick(true, false, true), Some(Manager::OpenRc));
        assert_eq!(
            pick(false, true, false),
            None,
            "a unit file without systemd running"
        );
        assert_eq!(pick(false, false, true), Some(Manager::OpenRc));
        assert_eq!(pick(false, false, false), None);
    }
}
