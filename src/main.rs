//! Foreground process. One current-thread runtime, blocking pool of 2.

use std::process::ExitCode;

use nexus::cli::{Command, Opts};
use nexus::config;
use nexus::log;

fn main() -> ExitCode {
    // `nexus config show | grep -q` closes stdout early. A broken pipe is
    // success for a CLI, not a panic.
    std::panic::set_hook(Box::new(|info| {
        let msg = info.to_string();
        if msg.contains("Broken pipe") {
            std::process::exit(0);
        }
        eprintln!("nexus: {msg}");
    }));
    let opts = match Opts::parse(&std::env::args().collect::<Vec<_>>()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Command::Help(text) = &opts.cmd {
        println!("{text}");
        return ExitCode::SUCCESS;
    }
    if matches!(opts.cmd, Command::Version) {
        println!("{}", nexus::upgrade::version_line());
        return ExitCode::SUCCESS;
    }
    if let Command::Upgrade(o) = &opts.cmd {
        return match nexus::upgrade::run(&opts.db, *o) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus: {e}");
                ExitCode::from(1)
            }
        };
    }
    if matches!(opts.cmd, Command::Stats) {
        return match nexus::stats::cmd_stats(&opts.db) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus: {e}");
                ExitCode::from(1)
            }
        };
    }
    if matches!(opts.cmd, Command::DecoyStats) {
        return match nexus::stats::cmd_decoy_stats(&opts.db) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus: {e}");
                ExitCode::from(1)
            }
        };
    }
    if let Command::UserStats(user) = &opts.cmd {
        return match nexus::stats::cmd_user_stats(&opts.db, user) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus: {e}");
                ExitCode::from(1)
            }
        };
    }
    if !matches!(opts.cmd, Command::Run) {
        return match dispatch_config(&opts) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus: {e}");
                ExitCode::from(1)
            }
        };
    }
    if let Err(e) = log::init(&opts.log) {
        eprintln!("nexus: log {}: {e}", opts.log.display());
        return ExitCode::from(1);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(2)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nexus: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(nexus::server::serve(opts)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ::log::error!("{e}");
            eprintln!("nexus: {e}");
            ExitCode::from(1)
        }
    }
}

fn dispatch_config(opts: &Opts) -> nexus::Result<()> {
    let res = dispatch_config_inner(opts);
    // The daemon reads the DB once at startup (M13).
    let changes = !matches!(
        opts.cmd,
        Command::Check | Command::Show { .. } | Command::SetTimezone(_) | Command::DelTimezone
    );
    if res.is_ok() && changes {
        eprintln!(
            "nexus: saved; restart the service to apply ({})",
            nexus::service::likely().hint("restart")
        );
    }
    res
}

fn dispatch_config_inner(opts: &Opts) -> nexus::Result<()> {
    match &opts.cmd {
        Command::SetDomain(d) => config::cmd_set_domain(&opts.db, d),
        Command::SetBandwidth(up, down) => config::cmd_set_bandwidth(&opts.db, up, down),
        Command::SetLimit(k, v) => config::cmd_set_limit(&opts.db, k, v),
        Command::SetAcmeEmail(e) => config::cmd_set_acme_email(&opts.db, e),
        Command::SetTimezone(t) => config::cmd_set_timezone(&opts.db, t),
        Command::DelTimezone => config::cmd_del_timezone(&opts.db),
        Command::SetHy2Devices(n) => config::cmd_set_hy2_devices(&opts.db, n),
        Command::DelHy2Devices => config::cmd_del_hy2_devices(&opts.db),
        Command::SetIpv6(v) => config::cmd_set_ipv6(&opts.db, v),
        Command::DelIpv6 => config::cmd_del_ipv6(&opts.db),
        Command::SetObfs(v) => config::cmd_set_obfs(&opts.db, v),
        Command::DelObfs => config::cmd_del_obfs(&opts.db),
        Command::SetVlessSessions(n) => config::cmd_set_vless_sessions(&opts.db, n),
        Command::DelVlessSessions => config::cmd_del_vless_sessions(&opts.db),
        Command::SetAcmeDirectory(u) => config::cmd_set_acme_directory(&opts.db, u),
        Command::DelLimit(k) => config::cmd_del_limit(&opts.db, k),
        Command::DelAcmeEmail => config::cmd_del_acme_email(&opts.db),
        Command::DelAcmeDirectory => config::cmd_del_acme_directory(&opts.db),
        Command::GenReality { force } => config::cmd_gen_reality(&opts.db, *force),
        Command::AddUser { name, force } => config::cmd_gen_user(&opts.db, name, *force),
        Command::DelUser(n) => config::cmd_rm_user(&opts.db, n),
        Command::Check => config::cmd_check(&opts.db),
        Command::Show { reveal } => config::cmd_show(&opts.db, *reveal),
        Command::Help(_)
        | Command::Run
        | Command::Stats
        | Command::UserStats(_)
        | Command::DecoyStats
        | Command::Upgrade(_)
        | Command::Version => {
            unreachable!()
        }
    }
}
