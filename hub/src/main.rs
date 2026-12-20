use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ansible_warm_hub::frame::Limits;
use ansible_warm_hub::log;
use ansible_warm_hub::router::{self, Hub};
use ansible_warm_hub::rundir::{self, Claim};
use ansible_warm_hub::server::{self, Config, Stop};
use ansible_warm_hub::{lifetime, messages};
use ansible_warm_hub::{log_error, log_info};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: ansible-warm-hub --parent-pid PID --socket-dir DIR [--idle-timeout SECONDS] \
     [--agent-idle SECONDS] [--agent-lifetime SECONDS]";

#[derive(Debug)]
struct Args {
    parent_pid: u32,
    socket_dir: PathBuf,
    idle_timeout: Duration,
    agent_idle: Duration,
    agent_lifetime: Duration,
}

fn seconds(v: &OsString, name: &str) -> Result<Duration, String> {
    v.to_str()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs)
        .ok_or_else(|| format!("invalid {name}"))
}

fn parse_args(mut it: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut parent_pid = None;
    let mut socket_dir = None;
    let mut idle_timeout = Duration::from_secs(600);
    let mut agent_idle = router::AGENT_IDLE;
    let mut agent_lifetime = router::AGENT_LIFETIME;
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
            "--idle-timeout" => idle_timeout = seconds(&value()?, "--idle-timeout")?,
            "--agent-idle" => agent_idle = seconds(&value()?, "--agent-idle")?,
            "--agent-lifetime" => agent_lifetime = seconds(&value()?, "--agent-lifetime")?,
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
        agent_idle,
        agent_lifetime,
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

fn keep_secrets_out_of_dumps() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Core);
    let none = Rlimit {
        current: Some(0),
        maximum: limit.maximum,
    };
    if let Err(e) = setrlimit(Resource::Core, none) {
        log_info!("cannot turn off core dumps: {e}");
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        log_info!("cannot mark the hub as not dumpable: {e}");
    }
}

fn main() -> ExitCode {
    log::init_from_env();
    keep_secrets_out_of_dumps();
    raise_fd_limit();
    let mut argv = std::env::args_os().skip(1).peekable();
    if argv.peek().is_some_and(|a| a == "--version") {
        eprintln!(
            "ansible-warm-hub {} (protocol {})",
            messages::HUB_VERSION,
            messages::CLIENT_PROTO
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
            server::serve_with(
                listener,
                cfg,
                Arc::new(Hub::new().with_agent_limits(args.agent_idle, args.agent_lifetime)),
                shutdown_signal(args.parent_pid),
            )
            .await,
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
        assert_eq!(a.agent_idle, router::AGENT_IDLE);
        assert_eq!(a.agent_lifetime, router::AGENT_LIFETIME);
        let a = args(&[
            "--parent-pid",
            "12",
            "--socket-dir",
            "/run/x",
            "--agent-idle",
            "7",
            "--agent-lifetime",
            "9",
        ])
        .unwrap();
        assert_eq!(a.agent_idle, Duration::from_secs(7));
        assert_eq!(a.agent_lifetime, Duration::from_secs(9));
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(args(&["--socket-dir", "/run/x"]).is_err());
        assert!(args(&["--parent-pid", "x", "--socket-dir", "/run/x"]).is_err());
        assert!(args(&["--parent-pid", "1", "--socket-dir", "relative"]).is_err());
        assert!(args(&["--parent-pid", "1", "--socket-dir", "/run/x", "--bogus"]).is_err());
        assert!(
            args(&[
                "--parent-pid",
                "1",
                "--socket-dir",
                "/run/x",
                "--agent-idle",
                "-1"
            ])
            .is_err()
        );
    }
}
