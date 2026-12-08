//! Foreground process. One current-thread runtime, blocking pool of 2.

use std::process::ExitCode;

use nexus::cli::{Command, Opts};
use nexus::config;
use nexus::log;

fn main() -> ExitCode {
    let opts = match Opts::parse(&std::env::args().collect::<Vec<_>>()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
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
    match &opts.cmd {
        Command::SetDomain(d) => config::cmd_set_domain(&opts.db, d),
        Command::SetBandwidth(up, down) => config::cmd_set_bandwidth(&opts.db, up, down),
        Command::SetLimit(k, v) => config::cmd_set_limit(&opts.db, k, v),
        Command::GenReality => config::cmd_gen_reality(&opts.db),
        Command::GenUser(n) => config::cmd_gen_user(&opts.db, n),
        Command::RmUser(n) => config::cmd_rm_user(&opts.db, n),
        Command::Check => config::cmd_check(&opts.db),
        Command::Show => config::cmd_show(&opts.db),
        Command::Run => unreachable!(),
    }
}
