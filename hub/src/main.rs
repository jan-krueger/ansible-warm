use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use ansible_warm_hub::frame::Limits;
use ansible_warm_hub::log;
use ansible_warm_hub::rundir::{self, Claim};
use ansible_warm_hub::server::{self, Config, Stop};
use ansible_warm_hub::{lifetime, messages};
use ansible_warm_hub::{log_error, log_info};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str =
    "usage: ansible-warm-hub --parent-pid PID --socket-dir DIR [--idle-timeout SECONDS]";

#[derive(Debug)]
struct Args {
    parent_pid: u32,
    socket_dir: PathBuf,
    idle_timeout: Duration,
}

fn parse_args(mut it: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut parent_pid = None;
    let mut socket_dir = None;
    let mut idle_timeout = Duration::from_secs(600);
    while let Some(arg) = it.next() {
        let arg = arg
            .into_string()
            .map_err(|_| "arguments must be valid UTF-8".to_owned())?;
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--parent-pid" => {
                let v = value()?;
                parent_pid = Some(
                    v.to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid --parent-pid")?,
                );
            }
            "--socket-dir" => socket_dir = Some(PathBuf::from(value()?)),
            "--idle-timeout" => {
                let v = value()?;
                let secs: u64 = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid --idle-timeout")?;
                idle_timeout = Duration::from_secs(secs);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let socket_dir = socket_dir.ok_or("--socket-dir is required")?;
    if !socket_dir.is_absolute() {
        return Err("--socket-dir must be an absolute path".to_owned());
    }
    Ok(Args {
        parent_pid: parent_pid.ok_or("--parent-pid is required")?,
        socket_dir,
        idle_timeout,
    })
}

async fn shutdown_signal(parent_pid: u32) {
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        log_error!("cannot install signal handlers");
        return;
    };
    tokio::select! {
        r = lifetime::parent_exit(parent_pid) => match r {
            Ok(()) => log_info!("parent {parent_pid} exited"),
            Err(e) => log_error!("cannot watch parent {parent_pid}: {e}"),
        },
        _ = term.recv() => log_info!("SIGTERM"),
        _ = int.recv() => log_info!("SIGINT"),
    }
}

fn raise_fd_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    if let (Some(current), Some(maximum)) = (limit.current, limit.maximum) {
        if current < maximum {
            let raised = Rlimit {
                current: Some(maximum),
                maximum: Some(maximum),
            };
            if let Err(e) = setrlimit(Resource::Nofile, raised) {
                log_info!("cannot raise the open file limit: {e}");
            }
        }
    }
}

fn main() -> ExitCode {
    log::init_from_env();
    raise_fd_limit();
    let mut argv = std::env::args_os().skip(1).peekable();
    if argv.peek().is_some_and(|a| a == "--version") {
        eprintln!(
            "ansible-warm-hub {} (protocol {})",
            messages::HUB_VERSION,
            messages::PROTO
        );
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let uid = rundir::own_uid();
    let run = match rundir::claim(&args.socket_dir, args.parent_pid, uid) {
        Ok(Claim::Claimed(run)) => run,
        Ok(Claim::AlreadyRunning) => {
            log_info!("a hub for run {} is already running", args.parent_pid);
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            log_error!("cannot use {}: {e}", args.socket_dir.display());
            return ExitCode::from(1);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log_error!("cannot start runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let cfg = Config {
        limits: Limits::default(),
        idle_timeout: args.idle_timeout,
        uid,
    };
    let stop = runtime.block_on(async {
        let listener = run.bind()?;
        log_info!("listening on {}", run.socket_path().display());
        Ok::<Stop, std::io::Error>(
            server::serve(listener, cfg, shutdown_signal(args.parent_pid)).await,
        )
    });
    let code = match stop {
        Ok(stop) => {
            log_info!("stopped: {stop:?}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            log_error!("cannot listen on {}: {e}", run.socket_path().display());
            ExitCode::from(1)
        }
    };
    drop(run);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(OsString::from))
    }

    #[test]
    fn parses_required_and_optional_arguments() {
        let a = args(&[
            "--parent-pid",
            "12",
            "--socket-dir",
            "/run/x",
            "--idle-timeout",
            "5",
        ])
        .unwrap();
        assert_eq!(a.parent_pid, 12);
        assert_eq!(a.idle_timeout, Duration::from_secs(5));
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(args(&["--socket-dir", "/run/x"]).is_err());
        assert!(args(&["--parent-pid", "x", "--socket-dir", "/run/x"]).is_err());
        assert!(args(&["--parent-pid", "1", "--socket-dir", "relative"]).is_err());
        assert!(args(&["--parent-pid", "1", "--socket-dir", "/run/x", "--bogus"]).is_err());
    }
}
