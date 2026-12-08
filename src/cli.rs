//! Hand-rolled argv parser. Flags may appear before the subcommand.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::{Error, Result};

pub const DEFAULT_DB: &str = "/var/lib/nexus/nexus.db";
pub const DEFAULT_LOG: &str = "/var/log/nexus.log";
pub const DEFAULT_ACME: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Clone, Debug)]
pub enum Command {
    Run,
    SetDomain(String),
    SetBandwidth(String, String),
    SetLimit(String, String),
    GenReality,
    GenUser(String),
    RmUser(String),
    Check,
    Show,
}

#[derive(Clone, Debug)]
pub struct Opts {
    pub db: PathBuf,
    pub log: PathBuf,
    pub listen: SocketAddr,
    pub allow_loopback: bool,
    pub acme_directory: String,
    pub cmd: Command,
}

impl Opts {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut db = PathBuf::from(DEFAULT_DB);
        let mut log = PathBuf::from(DEFAULT_LOG);
        let mut listen: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let mut allow_loopback = false;
        let mut acme_directory = DEFAULT_ACME.to_string();
        let mut i = 1;
        let mut rest = Vec::new();
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                rest.extend(args[i + 1..].iter().cloned());
                break;
            }
            if let Some(v) = a.strip_prefix("--db=") {
                db = PathBuf::from(v);
            } else if a == "--db" {
                i += 1;
                db = PathBuf::from(need(&args, i, "--db")?);
            } else if let Some(v) = a.strip_prefix("--log=") {
                log = PathBuf::from(v);
            } else if a == "--log" {
                i += 1;
                log = PathBuf::from(need(&args, i, "--log")?);
            } else if let Some(v) = a.strip_prefix("--listen=") {
                listen = parse_listen(v)?;
            } else if a == "--listen" {
                i += 1;
                listen = parse_listen(need(&args, i, "--listen")?)?;
            } else if let Some(v) = a.strip_prefix("--acme-directory=") {
                acme_directory = v.to_string();
            } else if a == "--acme-directory" {
                i += 1;
                acme_directory = need(&args, i, "--acme-directory")?.to_string();
            } else if a == "--allow-loopback" {
                allow_loopback = true;
            } else if a == "-h" || a == "--help" {
                return Err(Error::new(help()));
            } else if a.starts_with('-') {
                return Err(err!("unknown flag {a}"));
            } else {
                rest.push(a.clone());
            }
            i += 1;
        }
        let cmd = parse_cmd(&rest)?;
        Ok(Opts {
            db,
            log,
            listen,
            allow_loopback,
            acme_directory,
            cmd,
        })
    }
}

fn need<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i)
        .map(|s| s.as_str())
        .ok_or_else(|| err!("{flag} needs a value"))
}

fn parse_listen(s: &str) -> Result<SocketAddr> {
    s.parse().map_err(|_| err!("bad --listen {s}"))
}

fn parse_cmd(rest: &[String]) -> Result<Command> {
    if rest.is_empty() {
        return Ok(Command::Run);
    }
    if rest[0] != "config" {
        return Err(err!("unknown command {}", rest[0]));
    }
    match rest.get(1).map(String::as_str) {
        Some("set") if rest.get(2).map(String::as_str) == Some("domain") && rest.len() == 4 => {
            Ok(Command::SetDomain(rest[3].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("bandwidth") && rest.len() == 5 => {
            Ok(Command::SetBandwidth(rest[3].clone(), rest[4].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("limit") && rest.len() == 5 => {
            Ok(Command::SetLimit(rest[3].clone(), rest[4].clone()))
        }
        Some("gen") if rest.get(2).map(String::as_str) == Some("reality") && rest.len() == 3 => {
            Ok(Command::GenReality)
        }
        Some("gen") if rest.get(2).map(String::as_str) == Some("user") && rest.len() == 4 => {
            Ok(Command::GenUser(rest[3].clone()))
        }
        Some("rm") if rest.get(2).map(String::as_str) == Some("user") && rest.len() == 4 => {
            Ok(Command::RmUser(rest[3].clone()))
        }
        Some("check") if rest.len() == 2 => Ok(Command::Check),
        Some("show") if rest.len() == 2 => Ok(Command::Show),
        _ => Err(Error::new(help())),
    }
}

pub fn help() -> String {
    "\
nexus [--db PATH] [--log PATH] [--listen ADDR] [--acme-directory URL] [--allow-loopback]
nexus config set domain DOMAIN
nexus config set bandwidth UP DOWN
nexus config set limit KEY VALUE
nexus config gen reality
nexus config gen user NAME
nexus config rm user NAME
nexus config check
nexus config show

State lives in one binary database (default /var/lib/nexus/nexus.db). It is
not edited by hand. `nexus config` is the only way to change domain, Reality
keys, users, and the VPS bandwidth. The daemon writes only ACME account and
certificate updates.

`set bandwidth` is required before the daemon will start. UP is the cap on
bytes from clients into nexus, DOWN is the cap on bytes from nexus out to
clients. Both are the server's total, shared by every connection. A bare
integer is bytes/s. Suffixes kbit, mbit, gbit (and kbps, mbps, gbps) are
decimal bits/s.

`set limit` overrides one derived memory value. KEY is fraction (percent),
ceiling, rtt, headroom, vless-pool, quic-pool, sessions, quic-window,
stream-window, or per-conn. Sizes take kib/mib/gib. rtt takes ms. `config
show` prints the bandwidth and the derived plan.

--allow-loopback is a test-only switch. It permits 127.0.0.0/8 and ::1 as
outbound targets and is off by default. It is not stored in the database.
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        std::iter::once("nexus")
            .chain(s.split_whitespace())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn parses_run_and_config() {
        let o = Opts::parse(&args("--db /tmp/n.db --log /tmp/n.log")).unwrap();
        assert!(matches!(o.cmd, Command::Run));
        assert_eq!(o.db, PathBuf::from("/tmp/n.db"));
        let o = Opts::parse(&args("config gen user ada")).unwrap();
        assert!(matches!(o.cmd, Command::GenUser(n) if n == "ada"));
        let o = Opts::parse(&args("config set bandwidth 100mbit 50mbit")).unwrap();
        assert!(matches!(o.cmd, Command::SetBandwidth(u, d) if u == "100mbit" && d == "50mbit"));
        let o = Opts::parse(&args("config set limit ceiling 200mib")).unwrap();
        assert!(matches!(o.cmd, Command::SetLimit(k, v) if k == "ceiling" && v == "200mib"));
        let o = Opts::parse(&args("--allow-loopback --listen 127.0.0.1:8443")).unwrap();
        assert!(o.allow_loopback);
        assert_eq!(o.listen.port(), 8443);
    }
}
