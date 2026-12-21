use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::agent::{self, Agent, AgentError, AgentOptions, BecomeTalk, OutputSink};
use crate::log::one_line;
use crate::log_error;
use crate::messages::ErrorCode;
use crate::util::{elapsed_ms, hex};
use crate::{log_debug, log_info};

mod pool;
mod request;
mod resolve;
mod ssh_args;
mod validate;

pub use pool::{AGENT_IDLE, AGENT_LIFETIME};
use pool::{agent_cap, live};
use request::Launch;
pub use request::{ClientRequest, Container, Engine, ExecRequest, Target, Via};
use resolve::ResolveCache;
use ssh_args::session_args;
pub use validate::{MAX_STDIN, check_target};
use validate::{check_argv, check_remote_path, check_ssh};

const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LAUNCH_TIMEOUT: u64 = 30;
const MAX_LAUNCH_TIMEOUT: u64 = 300;

#[derive(Debug)]
pub enum Reply {
    Done {
        result: Value,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    Failed {
        code: ErrorCode,
        message: String,
    },
}

impl Reply {
    fn ok(result: Value) -> Self {
        Self::Done {
            result,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    fn failed(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Failed {
            code,
            message: crate::log::one_line(&message.into()),
        }
    }
}

type Slot = Arc<AsyncMutex<Option<Agent>>>;
pub type Answers = tokio::sync::mpsc::Receiver<zeroize::Zeroizing<Vec<u8>>>;

#[derive(Debug)]
pub struct Hub {
    agents: Mutex<HashMap<Target, Slot>>,
    become_failures: Mutex<HashMap<Target, ErrorCode>>,
    failed_launches: Mutex<std::collections::HashSet<(Target, String)>>,
    resolved: Mutex<ResolveCache>,
    ssh: Option<OsString>,
    become_salt: Option<String>,
    max_agents: usize,
    agent_idle: Duration,
    agent_lifetime: Duration,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        Self {
            agents: Mutex::default(),
            become_failures: Mutex::default(),
            failed_launches: Mutex::default(),
            resolved: Mutex::default(),
            ssh: None,
            become_salt: random_salt(),
            max_agents: agent_cap(),
            agent_idle: AGENT_IDLE,
            agent_lifetime: AGENT_LIFETIME,
        }
    }

    pub fn with_agent_limits(self, agent_idle: Duration, agent_lifetime: Duration) -> Self {
        Self {
            agent_idle,
            agent_lifetime,
            ..self
        }
    }

    pub fn with_max_agents(self, max_agents: usize) -> Self {
        Self { max_agents, ..self }
    }

    pub fn with_ssh(ssh: OsString) -> Self {
        Self {
            ssh: Some(ssh),
            ..Self::new()
        }
    }

    pub fn become_salt(&self) -> Option<String> {
        self.become_salt.clone()
    }

    fn ssh(&self, requested: Option<&str>) -> OsString {
        requested
            .map(OsString::from)
            .or_else(|| self.ssh.clone())
            .unwrap_or_else(|| "ssh".into())
    }

    fn slot(&self, target: &Target) -> Slot {
        let mut agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(agents.entry(target.clone()).or_default())
    }

    fn remembered_failure(&self, target: &Target) -> Option<ErrorCode> {
        let failed = self
            .become_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failed.get(target).copied()
    }

    fn remember_failure(&self, target: &Target, code: ErrorCode) {
        let mut failed = self
            .become_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failed.insert(target.clone(), code);
    }

    fn forget_become_failures(&self, became: &Target) {
        self.become_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|t, _| t.via != became.via);
    }

    fn launch_failed_before(&self, target: &Target, key: &str) -> bool {
        let failed = self
            .failed_launches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failed.contains(&(target.clone(), key.to_string()))
    }

    fn remember_launch_failure(&self, target: &Target, key: &str) {
        let mut failed = self
            .failed_launches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failed.insert((target.clone(), key.to_string()));
    }

    pub async fn handle(&self, request: ClientRequest, stdin: &[u8]) -> Reply {
        self.route(request, stdin, None, None).await
    }

    pub async fn handle_streaming(
        &self,
        request: ClientRequest,
        stdin: &[u8],
        output: OutputSink,
        answers: Option<Answers>,
    ) -> Reply {
        self.route(request, stdin, Some(output), answers).await
    }

    async fn route(
        &self,
        request: ClientRequest,
        stdin: &[u8],
        output: Option<OutputSink>,
        answers: Option<Answers>,
    ) -> Reply {
        match request {
            ClientRequest::Stage0 { python } => match agent::stage0(&python, agent::AGENT_SOURCE) {
                Ok(stage0) => Reply::ok(json!({
                    "stage0": stage0,
                    "agent_sha256": agent::agent_sha256(),
                })),
                Err(e) => invalid(e.to_string()),
            },
            ClientRequest::Launch {
                target,
                command,
                become_,
                expected_user,
                timeout,
                ssh,
                python,
                argv,
                default_gid,
            } => {
                let opts = AgentOptions {
                    expected_user,
                    audit: target.audit,
                    default_gid,
                    hello_timeout: Duration::from_secs(
                        timeout
                            .unwrap_or(DEFAULT_LAUNCH_TIMEOUT)
                            .clamp(1, MAX_LAUNCH_TIMEOUT),
                    ),
                };
                if let Err(message) = ssh.as_deref().map_or(Ok(()), check_ssh) {
                    return invalid(message);
                }
                let talk = match (become_, output, answers) {
                    (None, _, _) => None,
                    (Some(b), Some(output), Some(answers)) => Some(BecomeTalk {
                        success: b.success,
                        output,
                        answers,
                    }),
                    (Some(_), _, _) => {
                        return invalid("become needs a client that answers prompts");
                    }
                };
                if let Some(Err(message)) = argv.as_deref().map(check_argv) {
                    return invalid(message);
                }
                let launch = Launch {
                    command: &command,
                    argv: argv.as_deref(),
                    failure_key: python.as_deref().unwrap_or(&command),
                };
                self.launch_via(ssh.as_deref(), &target, &launch, talk, &opts)
                    .await
            }
            ClientRequest::Exec(req) => {
                if let Err(r) = req.check(stdin) {
                    return r;
                }
                let mut guard = match self.checkout(&req.target) {
                    Ok(g) => g,
                    Err(r) => return r,
                };
                let Some(agent) = guard.as_mut() else {
                    return need_launch();
                };
                let started = Instant::now();
                let result = agent.exec_streaming(&req.spec(), stdin, output).await;
                let hub_ms = elapsed_ms(started);
                settle(
                    &mut guard,
                    &req.target,
                    result.map(|out| exec_reply(out, hub_ms)),
                )
            }
            ClientRequest::Resolve { args, host, ssh } => self.resolve(ssh, args, host).await,
            ClientRequest::Reset { control_path, host } => self.reset(&control_path, &host),
            ClientRequest::Put {
                target,
                path,
                mode,
                archive,
            } => {
                if let Err(message) = check_remote_path(&path) {
                    return invalid(message);
                }
                if mode.is_some_and(|m| m > 0o777) {
                    return invalid("mode must be at most 0o777");
                }
                if archive.is_some() && mode.is_none() {
                    return invalid("archive needs a mode");
                }
                let mut guard = match self.checkout(&target) {
                    Ok(g) => g,
                    Err(r) => return r,
                };
                let Some(agent) = guard.as_mut() else {
                    return need_launch();
                };
                let started = Instant::now();
                let result = agent.put(&path, stdin, mode, archive).await;
                let hub_ms = elapsed_ms(started);
                settle(
                    &mut guard,
                    &target,
                    result.map(|r| {
                        Reply::ok(json!({
                            "size": r.size,
                            "sha256": r.sha256,
                            "timing": r.timing,
                            "hub_ms": hub_ms,
                        }))
                    }),
                )
            }
        }
    }

    fn reset(&self, control_path: &str, host: &str) -> Reply {
        let matches = |t: &Target| matches!(&t.via, Via::Ssh { control_path: c, host: h, .. } if c == control_path && h == host);
        let dropped = {
            let mut agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
            let before = agents.len();
            agents.retain(|t, _| !matches(t));
            before - agents.len()
        };
        self.become_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|t, _| !matches(t));
        self.failed_launches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(t, _)| !matches(t));
        Reply::ok(json!({ "dropped": dropped }))
    }

    fn lock_slot(&self, target: &Target) -> Result<OwnedMutexGuard<Option<Agent>>, Reply> {
        if let Some(code) = self.remembered_failure(target) {
            return Err(remembered(code));
        }
        self.slot(target).try_lock_owned().map_err(|_| {
            Reply::failed(
                ErrorCode::Busy,
                "the agent for this target is running another request",
            )
        })
    }

    fn checkout(&self, target: &Target) -> Result<OwnedMutexGuard<Option<Agent>>, Reply> {
        let mut guard = self.lock_slot(target)?;
        if live(&mut guard, self.agent_lifetime).is_none() {
            return Err(need_launch());
        }
        Ok(guard)
    }

    #[cfg(test)]
    async fn launch(
        &self,
        target: &Target,
        command: &str,
        talk: Option<BecomeTalk>,
        opts: &AgentOptions,
    ) -> Reply {
        let launch = Launch {
            command,
            argv: None,
            failure_key: command,
        };
        self.launch_via(None, target, &launch, talk, opts).await
    }

    async fn launch_via(
        &self,
        ssh: Option<&str>,
        target: &Target,
        launch: &Launch<'_>,
        talk: Option<BecomeTalk>,
        opts: &AgentOptions,
    ) -> Reply {
        if let Err(message) = check_target(target) {
            return invalid(message);
        }
        if let Some(code) = self.remembered_failure(target) {
            return remembered(code);
        }
        let mut guard = self.slot(target).lock_owned().await;
        if let Some(agent) = live(&mut guard, self.agent_lifetime) {
            return Reply::ok(launch_result(agent, true));
        }
        if let Some(code) = self.remembered_failure(target) {
            return remembered(code);
        }
        if self.launch_failed_before(target, launch.failure_key) {
            return Reply::failed(
                ErrorCode::LaunchFailedEarlier,
                "the agent could not be started earlier with this command",
            );
        }
        let argv = match &target.via {
            Via::Ssh {
                control_path,
                host,
                ssh_args,
            } => {
                let session_args = match session_args(ssh_args) {
                    Ok(a) => a,
                    Err(message) => return invalid(message),
                };
                if let Err(message) = self.check_master(ssh, control_path, host).await {
                    return Reply::failed(ErrorCode::NoMaster, message);
                }
                ssh_argv(
                    self.ssh(ssh),
                    control_path,
                    host,
                    session_args,
                    launch.command,
                )
            }
            Via::Container(c) => match container_argv(c, launch.command, launch.argv) {
                Ok(argv) => argv,
                Err(message) => return invalid(message),
            },
        };
        self.make_room(target);
        log_debug!("launching agent for {}", target.name());
        match Agent::spawn(&argv, opts, talk).await {
            Ok(agent) => {
                if target.become_user.is_some() {
                    self.forget_become_failures(target);
                    self.close_superseded(target);
                }
                let result = launch_result(&agent, false);
                *guard = Some(agent);
                Reply::ok(result)
            }
            Err(AgentError::BecomeIncorrect) => {
                self.remember_failure(target, ErrorCode::BecomeIncorrect);
                Reply::failed(ErrorCode::BecomeIncorrect, "incorrect become password")
            }
            Err(AgentError::BecomeMissing) => {
                self.remember_failure(target, ErrorCode::BecomeMissing);
                Reply::failed(ErrorCode::BecomeMissing, "missing become password")
            }
            Err(AgentError::BecomeUnclear) => {
                self.remember_failure(target, ErrorCode::BecomeUnclear);
                Reply::failed(
                    ErrorCode::BecomeUnclear,
                    "the become outcome was not recognised",
                )
            }
            Err(e @ (AgentError::Spawn(_) | AgentError::TimedOut(_) | AgentError::Ssh(_))) => {
                log_info!("agent for {} not started this time: {e}", target.name());
                Reply::failed(ErrorCode::BootstrapFailed, e.to_string())
            }
            Err(
                e @ (AgentError::Bootstrap(_)
                | AgentError::Handshake(_)
                | AgentError::Protocol(_)
                | AgentError::Frame(_)
                | AgentError::Json(_)
                | AgentError::Remote { .. }
                | AgentError::Broken
                | AgentError::Gone),
            ) => {
                log_info!("agent for {} not started: {e}", target.name());
                self.remember_launch_failure(target, launch.failure_key);
                Reply::failed(ErrorCode::BootstrapFailed, e.to_string())
            }
        }
    }

    async fn check_master(
        &self,
        ssh: Option<&str>,
        control_path: &str,
        host: &str,
    ) -> Result<(), String> {
        let status = Command::new(self.ssh(ssh))
            .arg("-S")
            .arg(control_path)
            .args(["-O", "check", "--"])
            .arg(host)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .status();
        match tokio::time::timeout(CHECK_TIMEOUT, status).await {
            Ok(Ok(s)) if s.success() => Ok(()),
            Ok(Ok(_)) => Err("no ssh master connection on the control path".into()),
            Ok(Err(e)) => Err(format!("cannot run ssh: {e}")),
            Err(_) => Err("ssh master check timed out".into()),
        }
    }
}

fn remembered(code: ErrorCode) -> Reply {
    Reply::failed(
        code,
        "become failed earlier for this host and become settings",
    )
}

fn random_salt() -> Option<String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    if let Err(e) = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)) {
        log_error!("cannot read /dev/urandom for the become salt, become keying is off: {e}");
        return None;
    }
    Some(hex(&bytes))
}

fn exec_reply(out: agent::Output, hub_ms: f64) -> Reply {
    Reply::Done {
        result: json!({
            "rc": out.result.rc,
            "mode": out.result.mode,
            "reason": out.result.reason,
            "timing": out.result.timing,
            "hub_ms": hub_ms,
            "sent": out.sent,
            "received": out.received,
            "encode_ms": out.encode_ms,
        }),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

fn invalid(message: impl Into<String>) -> Reply {
    Reply::failed(ErrorCode::InvalidRequest, message)
}

fn ssh_argv(
    ssh: OsString,
    control_path: &str,
    host: &str,
    session_args: Vec<String>,
    command: &str,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        ssh,
        "-S".into(),
        control_path.into(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ProxyCommand=false".into(),
    ];
    argv.extend(session_args.into_iter().map(OsString::from));
    argv.extend(["-T".into(), "--".into(), host.into(), command.into()]);
    argv
}

fn container_argv(
    c: &Container,
    command: &str,
    words: Option<&[String]>,
) -> Result<Vec<OsString>, &'static str> {
    let docker = c.engine == Engine::Docker;
    let mut argv: Vec<OsString> = vec![c.executable.clone().into()];
    argv.extend(c.engine_args.iter().map(OsString::from));
    argv.push("exec".into());
    if let Some(user) = &c.user {
        argv.extend([if docker { "-u" } else { "--user" }.into(), user.into()]);
    }
    for (k, v) in &c.env {
        argv.extend([
            if docker { "-e" } else { "--env" }.into(),
            format!("{k}={v}").into(),
        ]);
    }
    if let Some(dir) = &c.workdir {
        argv.extend([if docker { "-w" } else { "--workdir" }.into(), dir.into()]);
    }
    if c.privileged {
        argv.push("--privileged".into());
    }
    argv.extend(["-i".into(), "--".into(), c.name.clone().into()]);
    match (&c.shell, words) {
        (Some(shell), None) => argv.extend([shell.into(), "-c".into(), command.into()]),
        (None, Some(words)) => argv.extend(words.iter().map(OsString::from)),
        (Some(_), Some(_)) => return Err("argv is only for a container without a shell"),
        (None, None) => return Err("a container without a shell needs argv"),
    }
    Ok(argv)
}

fn need_launch() -> Reply {
    Reply::failed(ErrorCode::NeedLaunch, "no agent for this target")
}

fn settle(
    guard: &mut OwnedMutexGuard<Option<Agent>>,
    target: &Target,
    result: Result<Reply, AgentError>,
) -> Reply {
    match result {
        Ok(reply) => reply,
        Err(AgentError::Remote { code, message }) if code == agent::REMOTE_STALE => {
            log_debug!("agent for {} retired: {message}", target.name());
            **guard = None;
            Reply::failed(ErrorCode::AgentRetired, message)
        }
        Err(AgentError::Remote { message, .. }) => Reply::failed(ErrorCode::Failed, message),
        Err(AgentError::Gone) => {
            log_info!("agent for {} had exited before the request", target.name());
            **guard = None;
            Reply::failed(
                ErrorCode::NeedLaunch,
                "the agent had exited; start a new one",
            )
        }
        Err(e) => {
            log_info!("agent for {} lost: {e}", target.name());
            **guard = None;
            Reply::failed(ErrorCode::AgentLost, e.to_string())
        }
    }
}

fn launch_result(agent: &Agent, reused: bool) -> Value {
    json!({
        "reused": reused,
        "user": one_line(&agent.hello.user),
        "uid": agent.hello.uid,
        "python": one_line(&agent.hello.python),
        "executable": one_line(&agent.hello.executable),
        "agent_version": one_line(&agent.hello.agent_version),
        "platform": one_line(&agent.hello.platform),
        "dumpable": agent.hello.dumpable,
    })
}

#[cfg(fuzzing)]
pub mod fuzz {
    use super::ssh_args;

    pub const SSH_ARG_OPTIONS: &str = ssh_args::SSH_ARG_OPTIONS;
    pub const SSH_FLAGS: &str = ssh_args::SSH_FLAGS;
    pub const SESSION_FLAGS_DROPPED: &str = ssh_args::SESSION_FLAGS_DROPPED;
    pub const SESSION_OPTIONS_DROPPED: &str = ssh_args::SESSION_OPTIONS_DROPPED;
    pub const SESSION_CONFIG_DROPPED: &[&str] = ssh_args::SESSION_CONFIG_DROPPED;

    pub fn session_args(args: &[String]) -> Result<Vec<String>, String> {
        ssh_args::session_args(args)
    }
}

#[cfg(test)]
mod tests {
    use super::pool::superseded_by;
    use super::*;
    use crate::agent::Archive;
    use crate::frame::FrameType;
    use std::collections::BTreeMap;

    pub(super) fn target() -> Target {
        Target {
            via: Via::Ssh {
                control_path: "/tmp/cp".into(),
                host: "web1".into(),
                ssh_args: Vec::new(),
            },
            become_user: None,
            become_key: None,
            audit: false,
        }
    }

    pub(super) fn ssh_parts(t: &mut Target) -> (&mut String, &mut String, &mut Vec<String>) {
        match &mut t.via {
            Via::Ssh {
                control_path,
                host,
                ssh_args,
            } => (control_path, host, ssh_args),
            Via::Container(_) => panic!("not an ssh target"),
        }
    }

    pub(super) fn edit(mut t: Target, f: impl FnOnce(&mut Target)) -> Target {
        f(&mut t);
        t
    }

    pub(super) fn container(engine: Engine) -> Container {
        Container {
            engine,
            executable: "/usr/bin/docker".into(),
            name: "web".into(),
            engine_args: vec!["--host".into(), "unix:///run/d.sock".into()],
            user: Some("app".into()),
            env: [("A".to_string(), "1 2".to_string())].into(),
            workdir: Some("/srv".into()),
            privileged: true,
            shell: Some("/bin/sh".into()),
        }
    }

    #[test]
    fn container_launches_use_the_engine_s_own_option_spelling_and_keep_stdin_open() {
        let words = |argv: Vec<OsString>| -> Vec<String> {
            argv.into_iter().map(|a| a.into_string().unwrap()).collect()
        };
        assert_eq!(
            words(container_argv(&container(Engine::Docker), "stage0", None).unwrap()),
            [
                "/usr/bin/docker",
                "--host",
                "unix:///run/d.sock",
                "exec",
                "-u",
                "app",
                "-e",
                "A=1 2",
                "-w",
                "/srv",
                "--privileged",
                "-i",
                "--",
                "web",
                "/bin/sh",
                "-c",
                "stage0",
            ]
        );
        let plain = Container {
            user: None,
            env: BTreeMap::new(),
            workdir: None,
            privileged: false,
            engine_args: Vec::new(),
            ..container(Engine::Podman)
        };
        assert_eq!(
            words(container_argv(&container(Engine::Podman), "x", None).unwrap()),
            [
                "/usr/bin/docker",
                "--host",
                "unix:///run/d.sock",
                "exec",
                "--user",
                "app",
                "--env",
                "A=1 2",
                "--workdir",
                "/srv",
                "--privileged",
                "-i",
                "--",
                "web",
                "/bin/sh",
                "-c",
                "x",
            ]
        );
        assert_eq!(
            words(container_argv(&plain, "x", None).unwrap()),
            [
                "/usr/bin/docker",
                "exec",
                "-i",
                "--",
                "web",
                "/bin/sh",
                "-c",
                "x"
            ]
        );
        let bare = Container {
            shell: None,
            ..plain.clone()
        };
        let argv = ["python3".to_string(), "-c".into(), "x y".into()];
        assert_eq!(
            words(container_argv(&bare, "ignored", Some(&argv)).unwrap()),
            [
                "/usr/bin/docker",
                "exec",
                "-i",
                "--",
                "web",
                "python3",
                "-c",
                "x y"
            ]
        );
        assert!(container_argv(&bare, "x", None).is_err());
        assert!(container_argv(&plain, "x", Some(&argv)).is_err());
    }

    #[tokio::test]
    async fn a_container_agent_is_kept_per_container_and_never_reset_by_an_ssh_reset() {
        let dir = tempfile::tempdir().unwrap();
        let engine = dir.path().join("engine");
        crate::util::write_script(
            &engine,
            "#!/bin/sh\nwhile [ \"$1\" != -c ]; do shift; done\nexec sh -c \"$2\"\n",
        );
        let hub = Hub::new();
        let local = Target {
            via: Via::Container(Container {
                executable: engine.display().to_string(),
                ..container(Engine::Docker)
            }),
            become_user: None,
            become_key: None,
            audit: false,
        };
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let opts = AgentOptions::default();
        assert!(matches!(
            hub.launch(&local, &stage0, None, &opts).await,
            Reply::Done { .. }
        ));
        let Reply::Done { result, .. } = hub.launch(&local, &stage0, None, &opts).await else {
            panic!("second launch failed");
        };
        assert_eq!(result["reused"], true);
        let _ = hub.reset("/tmp/cp", "web");
        let Reply::Done { result, .. } = hub.launch(&local, &stage0, None, &opts).await else {
            panic!("launch after an ssh reset failed");
        };
        assert_eq!(result["reused"], true);
    }

    pub(super) fn root(key: char) -> Target {
        Target {
            become_user: Some("root".into()),
            become_key: Some(key.to_string().repeat(64)),
            ..target()
        }
    }

    #[tokio::test]
    async fn failures_are_remembered_per_become_settings() {
        let hub = Hub::with_ssh("false".into());
        hub.remember_failure(&root('a'), ErrorCode::BecomeIncorrect);
        hub.remember_launch_failure(&root('b'), "python3");
        let opts = AgentOptions::default();
        match hub.launch(&root('a'), "python3", None, &opts).await {
            Reply::Failed { code, message } => {
                assert_eq!(code, ErrorCode::BecomeIncorrect);
                assert!(message.contains("become failed"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match hub.launch(&root('b'), "python3", None, &opts).await {
            Reply::Failed { code, message } => {
                assert_eq!(code, ErrorCode::LaunchFailedEarlier);
                assert!(message.contains("could not be started"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match hub.launch(&root('b'), "python3.12", None, &opts).await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NoMaster),
            other => panic!("{other:?}"),
        }
        match hub.launch(&root('c'), "python3", None, &opts).await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NoMaster),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_hub_has_its_own_become_salt() {
        let a = Hub::new().become_salt().unwrap();
        let b = Hub::new().become_salt().unwrap();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn ops_without_an_agent_ask_for_a_launch() {
        let hub = Hub::new();
        let req = ClientRequest::Exec(ExecRequest {
            target: target(),
            cmd: "true".into(),
            session: Default::default(),
            stdin_null: false,
            python: None,
            script: None,
            executable: None,
            env: None,
            tty: false,
            term: None,
        });
        match hub.handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NeedLaunch),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn exec_env_is_checked_before_anything_else() {
        let env = |pairs: &[(&str, &str)]| {
            Some(
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )
        };
        let cases = [
            (Some("python3"), env(&[("1X", "v")])),
            (Some("python3"), env(&[("A-B", "v")])),
            (Some("python3"), env(&[("", "v")])),
            (Some("python3"), env(&[("A", "v\0w")])),
            (None, env(&[("A", "v")])),
        ];
        for (python, env) in cases {
            let req = ClientRequest::Exec(ExecRequest {
                target: target(),
                cmd: "true".into(),
                session: Default::default(),
                stdin_null: false,
                python: python.map(String::from),
                script: None,
                executable: None,
                env,
                tty: false,
                term: None,
            });
            match Hub::new().handle(req, b"").await {
                Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
                other => panic!("{other:?}"),
            }
        }
        let req = ClientRequest::Exec(ExecRequest {
            target: target(),
            cmd: "true".into(),
            session: Default::default(),
            stdin_null: false,
            python: Some("python3".into()),
            script: None,
            executable: None,
            env: env(&[("http_proxy", "http://p:3128"), ("_A1", "it's")]),
            tty: false,
            term: None,
        });
        match Hub::new().handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NeedLaunch),
            other => panic!("{other:?}"),
        }
    }

    pub(super) fn local_ssh(dir: &std::path::Path) -> OsString {
        let ssh = dir.join("ssh");
        crate::util::write_script(
            &ssh,
            "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nfor a; do last=$a; done\nexec sh -c \"$last\"\n",
        );
        ssh.into()
    }

    #[tokio::test]
    async fn a_launch_never_connects_on_its_own_when_the_master_is_gone() {
        if std::process::Command::new("ssh")
            .arg("-V")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("connected");
        let config = dir.path().join("config");
        std::fs::write(
            &config,
            format!(
                "Host web1\n  ProxyCommand sh -c 'touch {}; exit 1'\n",
                marker.display()
            ),
        )
        .unwrap();
        let ssh = dir.path().join("ssh");
        crate::util::write_script(
            &ssh,
            &format!(
                "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nexec ssh -F {} \"$@\"\n",
                config.display()
            ),
        );
        let hub = Hub::with_ssh(ssh.into());
        let gone = edit(target(), |t| {
            *ssh_parts(t).0 = dir.path().join("no-master").display().to_string()
        });
        let reply = hub
            .launch(&gone, "true", None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Failed { .. }), "{reply:?}");
        assert!(!marker.exists(), "ssh connected without the master");
    }

    #[tokio::test]
    async fn the_requested_ssh_executable_is_used_for_resolve_and_launch() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = local_ssh(dir.path());
        let ours = dir.path().join("our-ssh");
        crate::util::write_script(
            &ours,
            &format!(
                "#!/bin/sh\n[ \"$1\" = -G ] && {{ echo 'hostname via-ours'; exit 0; }}\nexec {} \"$@\"\n",
                ssh.to_string_lossy()
            ),
        );
        let ours = ours.to_string_lossy().into_owned();
        let hub = Hub::with_ssh("/nonexistent/ssh".into());
        let resolve = |ssh: Option<&str>| ClientRequest::Resolve {
            args: Vec::new(),
            host: "web1".into(),
            ssh: ssh.map(Into::into),
        };
        match hub.handle(resolve(Some(&ours)), b"").await {
            Reply::Done { result, .. } => assert_eq!(result["hostname"], "via-ours"),
            other => panic!("{other:?}"),
        }
        let launch = |ssh: &str| ClientRequest::Launch {
            target: target(),
            command: agent::stage0("python3", agent::AGENT_SOURCE).unwrap(),
            become_: None,
            expected_user: None,
            timeout: None,
            ssh: Some(ssh.into()),
            python: None,
            argv: None,
            default_gid: None,
        };
        let reply = hub.handle(launch(&ours), b"").await;
        assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        for bad in ["bin/ssh", "", "ssh\0x"] {
            match hub.handle(launch(bad), b"").await {
                Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
                other => panic!("{bad:?}: {other:?}"),
            }
            match hub.handle(resolve(Some(bad)), b"").await {
                Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn resolve_passes_the_arguments_as_given_and_notices_config_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, cfg, runs) = (
            dir.path().join("ssh"),
            dir.path().join("cfg"),
            dir.path().join("runs"),
        );
        crate::util::write_script(
            &ssh,
            &format!(
                "#!/bin/sh\necho >> {runs}\nshift\necho \"controlpath $*\"\nv=$(cat {cfg})\n[ \"$v\" = fail ] && exit 255\necho \"hostname $v\"\n",
                runs = runs.display(),
                cfg = cfg.display()
            ),
        );
        let hub = Hub::with_ssh(ssh.into_os_string());
        let args = vec![
            "-F".to_string(),
            cfg.to_string_lossy().into_owned(),
            "-o".into(),
            "User=\"ops\"".into(),
        ];
        let resolve = || ClientRequest::Resolve {
            args: args.clone(),
            host: "web1".into(),
            ssh: None,
        };
        let runs_so_far = || {
            std::fs::read_to_string(&runs)
                .unwrap_or_default()
                .lines()
                .count()
        };
        let answer = |reply: Reply| match reply {
            Reply::Done { result, .. } => Ok(result),
            Reply::Failed { code, .. } => Err(code),
        };

        std::fs::write(&cfg, "old.example").unwrap();
        let first = answer(hub.handle(resolve(), b"").await).unwrap();
        assert_eq!(first["hostname"], "old.example");
        assert_eq!(
            first["control_path"],
            format!("-F {} -o User=\"ops\" -- web1", cfg.display())
        );
        answer(hub.handle(resolve(), b"").await).unwrap();
        assert_eq!(runs_so_far(), 1);

        std::fs::write(&cfg, "new.example.org").unwrap();
        let changed = answer(hub.handle(resolve(), b"").await).unwrap();
        assert_eq!(changed["hostname"], "new.example.org");
        assert_eq!(runs_so_far(), 2);

        std::fs::write(&cfg, "fail").unwrap();
        assert_eq!(
            answer(hub.handle(resolve(), b"").await).unwrap_err(),
            ErrorCode::ResolveFailed
        );
        assert_eq!(
            answer(hub.handle(resolve(), b"").await).unwrap_err(),
            ErrorCode::ResolveFailed
        );
        assert_eq!(runs_so_far(), 4);
    }

    #[tokio::test]
    async fn an_agent_is_launched_with_the_session_args_and_keyed_on_them() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let opts = AgentOptions::default();
        let with_env = edit(target(), |t| {
            *ssh_parts(t).2 = vec!["-o".into(), "SetEnv=LC_X=1".into()]
        });
        for (t, reused) in [
            (target(), false),
            (with_env.clone(), false),
            (with_env.clone(), true),
        ] {
            match hub.launch(&t, &stage0, None, &opts).await {
                Reply::Done { result, .. } => assert_eq!(result["reused"], reused, "{t:?}"),
                other => panic!("{other:?}"),
            }
        }
        let bad = edit(target(), |t| *ssh_parts(t).2 = vec!["stray".into()]);
        match hub.launch(&bad, &stage0, None, &opts).await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_successful_become_on_the_host_forgets_its_earlier_become_failures() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let other_host = edit(root('a'), |t| *ssh_parts(t).1 = "web2".into());
        hub.remember_failure(&root('a'), ErrorCode::BecomeIncorrect);
        hub.remember_failure(&other_host, ErrorCode::BecomeIncorrect);
        match hub
            .launch(&root('b'), &stage0, None, &AgentOptions::default())
            .await
        {
            Reply::Done { .. } => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(hub.remembered_failure(&root('a')), None);
        assert_eq!(
            hub.remembered_failure(&other_host),
            Some(ErrorCode::BecomeIncorrect)
        );
    }

    #[tokio::test]
    async fn an_agent_is_not_reused_when_audit_changes() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let opts = AgentOptions::default();
        let audited = Target {
            audit: true,
            ..target()
        };
        for (t, reused) in [
            (target(), false),
            (target(), true),
            (audited.clone(), false),
            (audited, true),
        ] {
            match hub.launch(&t, &stage0, None, &opts).await {
                Reply::Done { result, .. } => assert_eq!(result["reused"], reused, "{t:?}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_launch_that_timed_out_is_tried_again_but_a_failed_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let quick = AgentOptions {
            hello_timeout: Duration::from_millis(300),
            ..AgentOptions::default()
        };
        let good = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let slow = hub.launch(&target(), "sleep 5", None, &quick).await;
        assert!(
            matches!(
                slow,
                Reply::Failed {
                    code: ErrorCode::BootstrapFailed,
                    ..
                }
            ),
            "{slow:?}"
        );
        let retried = hub
            .launch(&target(), &good, None, &AgentOptions::default())
            .await;
        assert!(matches!(retried, Reply::Done { .. }), "{retried:?}");

        let other = edit(target(), |t| *ssh_parts(t).1 = "other".into());
        let missing = hub.launch(&other, "exit 127", None, &quick).await;
        assert!(
            matches!(
                missing,
                Reply::Failed {
                    code: ErrorCode::BootstrapFailed,
                    ..
                }
            ),
            "{missing:?}"
        );
        let refused = hub.launch(&other, "exit 127", None, &quick).await;
        assert!(
            matches!(
                refused,
                Reply::Failed {
                    code: ErrorCode::LaunchFailedEarlier,
                    ..
                }
            ),
            "{refused:?}"
        );
        let other_interpreter = hub
            .launch(&other, &good, None, &AgentOptions::default())
            .await;
        assert!(
            matches!(other_interpreter, Reply::Done { .. }),
            "{other_interpreter:?}"
        );
    }

    #[tokio::test]
    async fn an_ssh_failure_at_launch_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        for _ in 0..2 {
            let reply = hub
                .launch(&target(), "exit 255", None, &AgentOptions::default())
                .await;
            assert!(
                matches!(
                    reply,
                    Reply::Failed {
                        code: ErrorCode::BootstrapFailed,
                        ..
                    }
                ),
                "{reply:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_launch_is_remembered_by_its_python_not_its_command() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let launch = |command: &str, python: &str| ClientRequest::Launch {
            target: root('a'),
            command: command.into(),
            become_: None,
            expected_user: None,
            timeout: None,
            ssh: None,
            python: Some(python.into()),
            argv: None,
            default_gid: None,
        };
        let codes = [
            ("exit 127 # first", "python3", ErrorCode::BootstrapFailed),
            (
                "exit 127 # second",
                "python3",
                ErrorCode::LaunchFailedEarlier,
            ),
            ("exit 127 # third", "python3.12", ErrorCode::BootstrapFailed),
        ];
        for (command, python, expected) in codes {
            match hub.handle(launch(command, python), b"").await {
                Reply::Failed { code, .. } => assert_eq!(code, expected, "{command}"),
                other => panic!("{command}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn exec_output_streams_through_the_queue_instead_of_the_reply() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let reply = hub
            .launch(&target(), &command, None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        let exec = ClientRequest::Exec(ExecRequest {
            target: target(),
            cmd: "head -c 3000000 /dev/zero; echo done >&2".into(),
            session: Default::default(),
            stdin_null: false,
            python: None,
            script: None,
            executable: None,
            env: None,
            tty: false,
            term: None,
        });
        let (sink, mut queue): (OutputSink, _) = tokio::sync::mpsc::channel(1);
        let reader = tokio::spawn(async move {
            let (mut out, mut err) = (0usize, Vec::new());
            while let Some((kind, data)) = queue.recv().await {
                tokio::time::sleep(Duration::from_millis(1)).await;
                match kind {
                    FrameType::Stdout => out += data.len(),
                    _ => err.extend_from_slice(&data),
                }
            }
            (out, err)
        });
        let reply = hub.handle_streaming(exec, b"", sink, None).await;
        let Reply::Done {
            result,
            stdout,
            stderr,
        } = reply
        else {
            panic!("{reply:?}")
        };
        assert_eq!(result["rc"], 0);
        assert!(stdout.is_empty() && stderr.is_empty());
        assert_eq!(reader.await.unwrap(), (3_000_000, b"done\n".to_vec()));
    }

    #[tokio::test]
    async fn the_longest_idle_agent_makes_room_when_the_cap_is_reached() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path())).with_max_agents(2);
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let host = |h: &str| edit(target(), |t| *ssh_parts(t).1 = h.into());
        let exec = |h: &str| {
            ClientRequest::Exec(ExecRequest {
                target: host(h),
                cmd: "true".into(),
                session: Default::default(),
                stdin_null: false,
                python: None,
                script: None,
                executable: None,
                env: None,
                tty: false,
                term: None,
            })
        };
        for h in ["a", "b"] {
            let reply = hub
                .launch(&host(h), &command, None, &AgentOptions::default())
                .await;
            let Reply::Done { result, .. } = reply else {
                panic!("{reply:?}")
            };
            if cfg!(target_os = "linux") {
                assert_eq!(result["platform"], "linux");
                assert_eq!(result["dumpable"], false);
            }
        }
        assert!(matches!(
            hub.handle(exec("a"), b"").await,
            Reply::Done { .. }
        ));
        let reply = hub
            .launch(&host("c"), &command, None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        match hub.handle(exec("b"), b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NeedLaunch),
            other => panic!("{other:?}"),
        }
        for h in ["a", "c"] {
            assert!(
                matches!(hub.handle(exec(h), b"").await, Reply::Done { .. }),
                "{h}"
            );
        }
    }

    #[tokio::test]
    async fn a_new_become_key_closes_the_agents_it_supersedes() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let other_host = edit(root('a'), |t| *ssh_parts(t).1 = "web2".into());
        let exec = |t: Target| {
            ClientRequest::Exec(ExecRequest {
                target: t,
                cmd: "true".into(),
                session: Default::default(),
                stdin_null: false,
                python: None,
                script: None,
                executable: None,
                env: None,
                tty: false,
                term: None,
            })
        };
        for t in [target(), root('a'), other_host.clone(), root('b')] {
            let reply = hub
                .launch(&t, &command, None, &AgentOptions::default())
                .await;
            assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        }
        match hub.handle(exec(root('a')), b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NeedLaunch),
            other => panic!("{other:?}"),
        }
        for t in [target(), other_host, root('b')] {
            assert!(
                matches!(hub.handle(exec(t.clone()), b"").await, Reply::Done { .. }),
                "{t:?}"
            );
        }
        assert!(superseded_by(&root('a'), &root('b')));
        assert!(!superseded_by(&root('a'), &root('a')));
        assert!(!superseded_by(&target(), &root('b')));
        let mut flagged = root('a');
        *ssh_parts(&mut flagged).2 = vec!["-oSetEnv=X=1".into()];
        assert!(!superseded_by(&flagged, &root('b')));
    }

    #[tokio::test]
    async fn a_busy_agent_answers_busy_instead_of_queueing() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let reply = hub
            .launch(&target(), &command, None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        let held = hub.slot(&target()).lock_owned().await;
        let requests = [
            ClientRequest::Exec(ExecRequest {
                target: target(),
                cmd: "true".into(),
                session: Default::default(),
                stdin_null: false,
                python: None,
                script: None,
                executable: None,
                env: None,
                tty: false,
                term: None,
            }),
            ClientRequest::Put {
                target: target(),
                path: dir.path().join("f").to_str().unwrap().into(),
                mode: None,
                archive: None,
            },
        ];
        for req in requests {
            match hub.handle(req, b"x").await {
                Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::Busy),
                other => panic!("{other:?}"),
            }
        }
        drop(held);
        let req = ClientRequest::Exec(ExecRequest {
            target: target(),
            cmd: "true".into(),
            session: Default::default(),
            stdin_null: false,
            python: None,
            script: None,
            executable: None,
            env: None,
            tty: false,
            term: None,
        });
        assert!(matches!(hub.handle(req, b"").await, Reply::Done { .. }));
    }

    #[tokio::test]
    async fn agents_end_after_their_lifetime_or_when_idle() {
        let dir = tempfile::tempdir().unwrap();
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let host = |h: &str| edit(target(), |t| *ssh_parts(t).1 = h.into());
        let exec = |h: &str| {
            ClientRequest::Exec(ExecRequest {
                target: host(h),
                cmd: "true".into(),
                session: Default::default(),
                stdin_null: false,
                python: None,
                script: None,
                executable: None,
                env: None,
                tty: false,
                term: None,
            })
        };
        let short = Duration::from_millis(1000);
        let gone = |reply: Reply| {
            matches!(
                reply,
                Reply::Failed {
                    code: ErrorCode::NeedLaunch,
                    ..
                }
            )
        };
        for (idle, lifetime) in [(Duration::ZERO, short), (short, Duration::ZERO)] {
            let hub = Hub::with_ssh(local_ssh(dir.path())).with_agent_limits(idle, lifetime);
            for h in ["old", "busy"] {
                let reply = hub
                    .launch(&host(h), &command, None, &AgentOptions::default())
                    .await;
                assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
            }
            assert!(matches!(
                hub.handle(exec("old"), b"").await,
                Reply::Done { .. }
            ));
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(matches!(
                hub.handle(exec("busy"), b"").await,
                Reply::Done { .. }
            ));
            tokio::time::sleep(Duration::from_millis(650)).await;
            hub.close_expired_agents();
            assert!(
                gone(hub.handle(exec("old"), b"").await),
                "{idle:?} {lifetime:?}"
            );
            let busy = hub.handle(exec("busy"), b"").await;
            assert_eq!(gone(busy), !lifetime.is_zero(), "{idle:?} {lifetime:?}");
        }
    }

    #[tokio::test]
    async fn an_agent_left_by_a_cancelled_request_is_closed_by_the_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let reply = hub
            .launch(&target(), &command, None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
        let started = dir.path().join("started");
        let exec = ClientRequest::Exec(ExecRequest {
            target: target(),
            cmd: format!("touch {}; sleep 5", started.display()),
            session: Default::default(),
            stdin_null: false,
            python: None,
            script: None,
            executable: None,
            env: None,
            tty: false,
            term: None,
        });
        tokio::select! {
            reply = hub.handle(exec, b"") => panic!("{reply:?}"),
            () = async {
                while !started.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        hub.close_expired_agents();
        let slot = {
            let agents = hub.agents.lock().unwrap();
            Arc::clone(agents.get(&target()).unwrap())
        };
        assert!(slot.try_lock().unwrap().is_none());
    }

    #[test]
    fn messages_from_the_target_reach_the_client_on_one_escaped_line() {
        let remote = AgentError::Remote {
            code: "failed".into(),
            message: "x\u{1b}]0;owned\u{7}\n[WARNING]: forged".into(),
        };
        match Reply::failed(ErrorCode::Failed, remote.to_string()) {
            Reply::Failed { message, .. } => {
                assert_eq!(
                    message,
                    "agent error failed: x\\u{1b}]0;owned\\u{7}\\n[WARNING]: forged"
                );
            }
            Reply::Done { .. } => unreachable!(),
        }
    }

    #[test]
    fn the_agent_cap_follows_the_open_file_limit() {
        assert!((1..=4096).contains(&agent_cap()));
    }

    #[tokio::test]
    async fn launch_without_master_is_refused_before_starting_anything() {
        let hub = Hub::with_ssh("false".into());
        let reply = hub
            .launch(&target(), "python3", None, &AgentOptions::default())
            .await;
        match reply {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::NoMaster),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn remembered_become_failure_is_final() {
        let hub = Hub::new();
        hub.remember_failure(&target(), ErrorCode::BecomeIncorrect);
        let reply = hub
            .launch(&target(), "python3", None, &AgentOptions::default())
            .await;
        match reply {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::BecomeIncorrect),
            other => panic!("{other:?}"),
        }
        let req = ClientRequest::Put {
            target: target(),
            path: "/tmp/x".into(),
            mode: Some(0o600),
            archive: None,
        };
        match hub.handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::BecomeIncorrect),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn put_modes_above_0o777_are_refused() {
        let req = ClientRequest::Put {
            target: target(),
            path: "/tmp/x".into(),
            mode: Some(0o4755),
            archive: None,
        };
        match Hub::new().handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_archive_put_needs_a_mode() {
        let req = ClientRequest::Put {
            target: target(),
            path: "/tmp/x".into(),
            mode: None,
            archive: Some(Archive {
                mtime: 1,
                default_group: false,
            }),
        };
        match Hub::new().handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn stale_agent_is_dropped_so_the_next_call_launches_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let command = format!(
            "PYTHONPATH={} {}",
            dir.path().display(),
            agent::stage0("python3", agent::AGENT_SOURCE).unwrap()
        );
        let argv: Vec<OsString> = vec!["sh".into(), "-c".into(), command.into()];
        let started = Agent::spawn(&argv, &AgentOptions::default(), None)
            .await
            .unwrap();
        let mut guard = Arc::new(AsyncMutex::new(Some(started))).lock_owned().await;
        let ok = |out: agent::Output| Reply::ok(json!({ "rc": out.result.rc }));
        let first = guard
            .as_mut()
            .unwrap()
            .exec(&agent::ExecSpec::new("true"), b"")
            .await;
        assert!(matches!(
            settle(&mut guard, &target(), first.map(ok)),
            Reply::Done { .. }
        ));
        std::fs::write(dir.path().join("installed.py"), "").unwrap();
        let second = guard
            .as_mut()
            .unwrap()
            .exec(&agent::ExecSpec::new("true"), b"")
            .await;
        match settle(&mut guard, &target(), second.map(ok)) {
            Reply::Failed { code, message } => {
                assert_eq!(code, ErrorCode::AgentRetired);
                assert!(
                    message.contains("changed since the agent started"),
                    "{message}"
                );
            }
            Reply::Done { .. } => panic!("stale agent ran the command"),
        }
        assert!(guard.is_none());
    }

    #[tokio::test]
    async fn reset_drops_agents_and_failures_for_the_host_only() {
        let hub = Hub::new();
        let other = edit(target(), |t| *ssh_parts(t).1 = "web2".into());
        hub.remember_failure(&target(), ErrorCode::BecomeIncorrect);
        hub.remember_failure(&other, ErrorCode::BecomeIncorrect);
        hub.reset("/tmp/cp", "web1");
        assert_eq!(hub.remembered_failure(&target()), None);
        assert_eq!(
            hub.remembered_failure(&other),
            Some(ErrorCode::BecomeIncorrect)
        );
    }

    #[tokio::test]
    async fn reset_closes_every_agent_of_the_host_and_keeps_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let opts = AgentOptions::default();
        let with_env = edit(target(), |t| {
            *ssh_parts(t).2 = vec!["-o".into(), "SetEnv=LC_X=1".into()]
        });
        let other = edit(target(), |t| *ssh_parts(t).1 = "web2".into());
        let launch = |t: Target| {
            let (hub, stage0, opts) = (&hub, &stage0, &opts);
            async move {
                match hub.launch(&t, stage0, None, opts).await {
                    Reply::Done { result, .. } => result["reused"].clone(),
                    other => panic!("{other:?}"),
                }
            }
        };
        for t in [target(), with_env.clone(), other.clone()] {
            assert_eq!(launch(t).await, json!(false));
        }
        let dropped = |reply: Reply| match reply {
            Reply::Done { result, .. } => result["dropped"].clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(dropped(hub.reset("/tmp/cp", "web1")), json!(2));
        assert_eq!(dropped(hub.reset("/tmp/cp", "web1")), json!(0));
        assert_eq!(launch(target()).await, json!(false));
        assert_eq!(launch(other).await, json!(true));
    }

    #[tokio::test]
    async fn relative_paths_are_refused() {
        let hub = Hub::new();
        let req = ClientRequest::Put {
            target: target(),
            path: "etc/passwd".into(),
            mode: None,
            archive: None,
        };
        match hub.handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
            other => panic!("{other:?}"),
        }
    }
}
