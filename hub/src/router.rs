use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::agent::{
    self, Agent, AgentError, AgentOptions, Become, ExecSpec, OutputSink, Tty, elapsed_ms,
};
use crate::log::one_line;
use crate::log_error;
use crate::messages::ErrorCode;
use crate::{log_debug, log_info};

pub const MAX_STDIN: usize = 64 * 1024 * 1024;
const MAX_PATH: usize = 4096;
const MAX_SSH_ARGS: usize = 128;
const MAX_CONTROL_PATH: usize = 107;
const MAX_ENV: usize = 1024;
const MAX_ENV_BYTES: usize = 1024 * 1024;
const MAX_TERM: usize = 256;
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LAUNCH_TIMEOUT: u64 = 30;
const MAX_LAUNCH_TIMEOUT: u64 = 300;

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub control_path: String,
    pub host: String,
    pub become_user: Option<String>,
    pub become_key: Option<String>,
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub ssh_args: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientRequest {
    Stage0 {
        python: String,
    },
    Launch {
        target: Target,
        command: String,
        #[serde(rename = "become")]
        become_: Option<Become>,
        expected_user: Option<String>,
        timeout: Option<u64>,
        #[serde(default)]
        ssh: Option<String>,
        #[serde(default)]
        python: Option<String>,
    },
    Exec(ExecRequest),
    Resolve {
        args: Vec<String>,
        host: String,
        #[serde(default)]
        ssh: Option<String>,
    },
    Reset {
        control_path: String,
        host: String,
    },
    Put {
        target: Target,
        path: String,
        mode: Option<u32>,
    },
}

impl ClientRequest {
    pub fn takes_stdin(&self) -> bool {
        matches!(self, Self::Exec(_) | Self::Put { .. })
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub target: Target,
    pub cmd: String,
    pub python: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    pub executable: Option<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub term: Option<String>,
}

impl ExecRequest {
    fn check(&self, stdin: &[u8]) -> Result<(), Reply> {
        let python = self.python.is_some();
        check_env(self.env.as_ref(), python)?;
        check_tty(
            self.tty,
            self.term.as_deref(),
            python && self.script.is_none(),
        )?;
        if self
            .executable
            .as_deref()
            .is_some_and(|e| !agent::valid_interpreter(e) || !e.starts_with('/'))
        {
            return Err(Reply::failed(
                ErrorCode::InvalidRequest,
                "invalid executable",
            ));
        }
        check_script(self.script.as_deref(), python, stdin)
    }

    fn spec(&self) -> ExecSpec<'_> {
        ExecSpec {
            cmd: &self.cmd,
            python: self.python.as_deref(),
            script: self.script.as_deref(),
            executable: self.executable.as_deref(),
            env: self.env.as_ref(),
            tty: self.tty.then_some(Tty {
                term: self.term.as_deref(),
            }),
        }
    }
}

struct Launch<'a> {
    command: &'a str,
    failure_key: &'a str,
    become_: Option<&'a Become>,
}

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

#[derive(Debug, Default)]
pub struct Hub {
    agents: Mutex<HashMap<Target, Slot>>,
    failed: Mutex<HashMap<Target, ErrorCode>>,
    failed_launches: Mutex<std::collections::HashSet<(Target, String)>>,
    resolved: Mutex<ResolveCache>,
    ssh: Option<OsString>,
    become_salt: Option<String>,
    max_agents: usize,
    agent_idle: Duration,
    agent_lifetime: Duration,
}

impl Hub {
    pub fn new() -> Self {
        Self {
            become_salt: random_salt(),
            max_agents: agent_cap(),
            agent_idle: AGENT_IDLE,
            agent_lifetime: AGENT_LIFETIME,
            ..Self::default()
        }
    }

    pub fn with_agent_limits(self, agent_idle: Duration, agent_lifetime: Duration) -> Self {
        Self {
            agent_idle,
            agent_lifetime,
            ..self
        }
    }

    fn snapshot_slots(&self, except: Option<&Target>) -> Vec<(Target, Slot)> {
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        agents
            .iter()
            .filter(|(t, _)| Some(*t) != except)
            .map(|(t, s)| (t.clone(), Arc::clone(s)))
            .collect()
    }

    pub fn close_expired_agents(&self) {
        for (target, slot) in self.snapshot_slots(None) {
            let Ok(mut guard) = slot.try_lock_owned() else {
                continue;
            };
            let expired = guard.as_ref().is_some_and(|a| {
                a.is_broken()
                    || (!self.agent_idle.is_zero() && a.last_used().elapsed() >= self.agent_idle)
                    || (!self.agent_lifetime.is_zero() && a.age() >= self.agent_lifetime)
            });
            if expired {
                log_info!(
                    "closing the agent for {}: broken, idle or at its maximum lifetime",
                    target.host
                );
                *guard = None;
            }
        }
    }

    pub fn with_max_agents(self, max_agents: usize) -> Self {
        Self { max_agents, ..self }
    }

    fn make_room(&self, keep: &Target) {
        if self.max_agents == 0 {
            return;
        }
        let mut count: usize = 0;
        let mut idle = Vec::new();
        for (target, slot) in self.snapshot_slots(Some(keep)) {
            match slot.try_lock_owned() {
                Ok(guard) => {
                    if let Some(agent) = guard.as_ref() {
                        count += 1;
                        idle.push((agent.last_used(), target, guard));
                    }
                }
                Err(_) => count += 1,
            }
        }
        idle.sort_by_key(|(used, _, _)| *used);
        let excess = (count + 1).saturating_sub(self.max_agents);
        for (_, target, mut guard) in idle.into_iter().take(excess) {
            log_info!(
                "closing the idle agent for {} to stay within {} agents",
                target.host,
                self.max_agents
            );
            *guard = None;
        }
    }

    fn close_superseded(&self, target: &Target) {
        for (other, slot) in self.snapshot_slots(Some(target)) {
            if !superseded_by(&other, target) {
                continue;
            }
            let Ok(mut guard) = slot.try_lock_owned() else {
                continue;
            };
            if guard.take().is_some() {
                log_info!(
                    "closing the agent for {} as {}: the become settings changed",
                    other.host,
                    other.become_user.as_deref().unwrap_or("?")
                );
            }
        }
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
        let failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        failed.get(target).copied()
    }

    fn remember_failure(&self, target: &Target, code: ErrorCode) {
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        failed.insert(target.clone(), code);
    }

    fn forget_become_failures(&self, became: &Target) {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|t, _| t.control_path != became.control_path || t.host != became.host);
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
        self.route(request, stdin, None).await
    }

    pub async fn handle_streaming(
        &self,
        request: ClientRequest,
        stdin: &[u8],
        output: OutputSink,
    ) -> Reply {
        self.route(request, stdin, Some(output)).await
    }

    async fn route(
        &self,
        request: ClientRequest,
        stdin: &[u8],
        output: Option<OutputSink>,
    ) -> Reply {
        match request {
            ClientRequest::Stage0 { python } => match agent::stage0(&python, agent::AGENT_SOURCE) {
                Ok(stage0) => Reply::ok(json!({
                    "stage0": stage0,
                    "agent_sha256": agent::agent_sha256(),
                })),
                Err(e) => Reply::failed(ErrorCode::InvalidRequest, e.to_string()),
            },
            ClientRequest::Launch {
                target,
                command,
                become_,
                expected_user,
                timeout,
                ssh,
                python,
            } => {
                let opts = AgentOptions {
                    expected_user,
                    audit: target.audit,
                    hello_timeout: Duration::from_secs(
                        timeout
                            .unwrap_or(DEFAULT_LAUNCH_TIMEOUT)
                            .clamp(1, MAX_LAUNCH_TIMEOUT),
                    ),
                };
                if let Err(message) = ssh.as_deref().map_or(Ok(()), check_ssh) {
                    return Reply::failed(ErrorCode::InvalidRequest, message);
                }
                let launch = Launch {
                    command: &command,
                    failure_key: python.as_deref().unwrap_or(&command),
                    become_: become_.as_ref(),
                };
                self.launch_via(ssh.as_deref(), &target, &launch, &opts)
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
                agent.stream_output(output);
                let result = agent.exec(&req.spec(), stdin).await;
                let hub_ms = elapsed_ms(started);
                settle(
                    &mut guard,
                    &req.target,
                    result.map(|out| exec_reply(out, hub_ms)),
                )
            }
            ClientRequest::Resolve { args, host, ssh } => self.resolve(ssh, args, host).await,
            ClientRequest::Reset { control_path, host } => self.reset(&control_path, &host),
            ClientRequest::Put { target, path, mode } => {
                if let Err(r) = check_remote_path(&path) {
                    return r;
                }
                if mode.is_some_and(|m| m > 0o777) {
                    return Reply::failed(ErrorCode::InvalidRequest, "mode must be at most 0o777");
                }
                let mut guard = match self.checkout(&target) {
                    Ok(g) => g,
                    Err(r) => return r,
                };
                let Some(agent) = guard.as_mut() else {
                    return need_launch();
                };
                let started = Instant::now();
                let result = agent.put(&path, stdin, mode).await;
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

    async fn resolve(&self, ssh: Option<String>, args: Vec<String>, host: String) -> Reply {
        if args.len() > MAX_SSH_ARGS || args.iter().any(|a| a.len() > MAX_PATH || a.contains('\0'))
        {
            return Reply::failed(
                ErrorCode::InvalidRequest,
                "too many or too long ssh arguments",
            );
        }
        if let Err(message) = check_host(&host).and(ssh.as_deref().map_or(Ok(()), check_ssh)) {
            return Reply::failed(ErrorCode::InvalidRequest, message);
        }
        let program = self.ssh(ssh.as_deref());
        let mut argv = vec![program.to_string_lossy().into_owned(), "-G".to_string()];
        argv.extend(args);
        argv.extend(["--".into(), host]);
        let state = config_state(&argv);
        let cached = {
            let cache = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
            cache
                .get(&argv)
                .filter(|(seen, _)| *seen == state)
                .map(|(_, resolved)| resolved.clone())
        };
        let resolved = match cached {
            Some(resolved) => resolved,
            None => {
                let output = Command::new(&program)
                    .args(argv.get(1..).unwrap_or_default())
                    .stdin(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .output();
                let resolved = match tokio::time::timeout(CHECK_TIMEOUT, output).await {
                    Ok(Ok(out)) if out.status.success() => Ok(resolved_from_config(&out.stdout)),
                    Ok(Ok(_)) => Err("ssh -G failed".to_string()),
                    Ok(Err(e)) => Err(format!("cannot run ssh: {e}")),
                    Err(_) => Err("ssh -G timed out".to_string()),
                };
                if resolved.is_ok() {
                    let mut cache = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
                    cache.insert(argv, (state, resolved.clone()));
                }
                resolved
            }
        };
        match resolved {
            Ok(resolved) => Reply::ok(resolved),
            Err(message) => Reply::failed(ErrorCode::ResolveFailed, message),
        }
    }

    fn reset(&self, control_path: &str, host: &str) -> Reply {
        let matches = |t: &Target| t.control_path == control_path && t.host == host;
        let dropped = {
            let mut agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
            let before = agents.len();
            agents.retain(|t, _| !matches(t));
            before - agents.len()
        };
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|t, _| !matches(t));
        self.failed_launches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(t, _)| !matches(t));
        Reply::ok(json!({ "dropped": dropped }))
    }

    fn agent(&self, target: &Target) -> Result<OwnedMutexGuard<Option<Agent>>, Reply> {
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
        let mut guard = self.agent(target)?;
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
        become_: Option<&Become>,
        opts: &AgentOptions,
    ) -> Reply {
        let launch = Launch {
            command,
            failure_key: command,
            become_,
        };
        self.launch_via(None, target, &launch, opts).await
    }

    async fn launch_via(
        &self,
        ssh: Option<&str>,
        target: &Target,
        launch: &Launch<'_>,
        opts: &AgentOptions,
    ) -> Reply {
        if let Err(message) = check_target(target) {
            return Reply::failed(ErrorCode::InvalidRequest, message);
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
        let session_args = match session_args(&target.ssh_args) {
            Ok(a) => a,
            Err(message) => return Reply::failed(ErrorCode::InvalidRequest, message),
        };
        if let Err(message) = self.check_master(ssh, target).await {
            return Reply::failed(ErrorCode::NoMaster, message);
        }
        self.make_room(target);
        let mut argv: Vec<OsString> = vec![
            self.ssh(ssh),
            "-S".into(),
            target.control_path.clone().into(),
            "-o".into(),
            "ControlMaster=no".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "ProxyCommand=false".into(),
        ];
        argv.extend(session_args.into_iter().map(OsString::from));
        argv.extend([
            "-T".into(),
            "--".into(),
            target.host.clone().into(),
            launch.command.into(),
        ]);
        log_debug!("launching agent for {}", target.host);
        match Agent::spawn(&argv, opts, launch.become_).await {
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
            Err(e @ (AgentError::Spawn(_) | AgentError::TimedOut(_) | AgentError::Ssh(_))) => {
                log_info!("agent for {} not started this time: {e}", target.host);
                Reply::failed(ErrorCode::BootstrapFailed, e.to_string())
            }
            Err(e) => {
                log_info!("agent for {} not started: {e}", target.host);
                self.remember_launch_failure(target, launch.failure_key);
                Reply::failed(ErrorCode::BootstrapFailed, e.to_string())
            }
        }
    }

    async fn check_master(&self, ssh: Option<&str>, target: &Target) -> Result<(), String> {
        let status = Command::new(self.ssh(ssh))
            .arg("-S")
            .arg(&target.control_path)
            .args(["-O", "check", "--"])
            .arg(&target.host)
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

fn superseded_by(old: &Target, new: &Target) -> bool {
    old.become_user.is_some()
        && old.become_user == new.become_user
        && old.become_key != new.become_key
        && old.control_path == new.control_path
        && old.host == new.host
        && old.audit == new.audit
        && old.ssh_args == new.ssh_args
}

pub const AGENT_IDLE: Duration = Duration::from_secs(600);
pub const AGENT_LIFETIME: Duration = Duration::from_secs(3600);
const FDS_PER_AGENT: u64 = 8;
const RESERVED_FDS: u64 = 64;
const MAX_AGENTS: u64 = 4096;

fn agent_cap() -> usize {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let budget = limit.current.map_or(MAX_AGENTS, |n| {
        n.saturating_sub(RESERVED_FDS) / FDS_PER_AGENT
    });
    usize::try_from(budget.clamp(1, MAX_AGENTS)).unwrap_or(1)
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
    Some(agent::hex(&bytes))
}

fn live(guard: &mut OwnedMutexGuard<Option<Agent>>, lifetime: Duration) -> Option<&mut Agent> {
    if guard
        .as_ref()
        .is_some_and(|a| a.is_broken() || (!lifetime.is_zero() && a.age() >= lifetime))
    {
        **guard = None;
    }
    guard.as_mut()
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
        Err(AgentError::Remote { code, message }) if code == "stale" => {
            log_debug!("agent for {} retired: {message}", target.host);
            **guard = None;
            Reply::failed(ErrorCode::AgentRetired, message)
        }
        Err(AgentError::Remote { message, .. }) => Reply::failed(ErrorCode::Failed, message),
        Err(AgentError::Gone) => {
            log_info!("agent for {} had exited before the request", target.host);
            **guard = None;
            Reply::failed(
                ErrorCode::NeedLaunch,
                "the agent had exited; start a new one",
            )
        }
        Err(e) => {
            log_info!("agent for {} lost: {e}", target.host);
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

fn config_value(output: &str, key: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "none" && v.len() <= MAX_PATH && printable(v))
        .map(str::to_owned)
}

type ConfigState = Vec<Option<(i64, i64, u64, u64)>>;
type ResolveCache = HashMap<Vec<String>, (ConfigState, Result<Value, String>)>;

const SSH_ARG_OPTIONS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
const SSH_FLAGS: &str = "1246AaCfGgKkMNnqsTtVvXxYy";

const SESSION_FLAGS_DROPPED: &str = "fGMNnsTtV";
const SESSION_OPTIONS_DROPPED: &str = "JOQSW";
const SESSION_CONFIG_DROPPED: &[&str] = &[
    "controlmaster",
    "controlpath",
    "controlpersist",
    "forkafterauthentication",
    "proxycommand",
    "proxyjump",
    "remotecommand",
    "requesttty",
    "sessiontype",
    "stdinnull",
];

fn session_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut kept = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') || arg == "-" || arg == "--" || arg.contains('\0') {
            return Err(format!("unexpected ssh argument {}", one_line(arg)));
        }
        for (i, c) in arg.char_indices().skip(1) {
            if !SSH_ARG_OPTIONS.contains(c) {
                if !SSH_FLAGS.contains(c) {
                    return Err(format!("unexpected ssh argument {}", one_line(arg)));
                }
                if !SESSION_FLAGS_DROPPED.contains(c) {
                    kept.push(format!("-{c}"));
                }
                continue;
            }
            let rest = &arg[i + c.len_utf8()..];
            let value = if rest.is_empty() {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("ssh option -{c} needs a value"))?
            } else {
                rest.to_string()
            };
            if value.contains('\0') {
                return Err(format!("ssh option -{c} has a NUL byte"));
            }
            let dropped = SESSION_OPTIONS_DROPPED.contains(c)
                || (c == 'o' && SESSION_CONFIG_DROPPED.contains(&config_keyword(&value)?.as_str()));
            if !dropped {
                kept.push(format!("-{c}"));
                kept.push(value);
            }
            break;
        }
    }
    Ok(kept)
}

const SSH_WHITESPACE: &[char] = &[' ', '\t', '\r', '\n'];

fn config_keyword(value: &str) -> Result<String, String> {
    let rest = value.trim_start_matches(SSH_WHITESPACE);
    let end = rest
        .find(|c: char| SSH_WHITESPACE.contains(&c) || c == '=' || c == '"')
        .unwrap_or(rest.len());
    match (rest.get(..end), rest.get(end..)) {
        (Some(keyword), Some(after)) if !keyword.is_empty() && !after.starts_with('"') => {
            Ok(keyword.to_ascii_lowercase())
        }
        _ => Err(format!(
            "ssh option -o {} is not read the same way by ssh and the hub",
            one_line(value)
        )),
    }
}

fn config_state(argv: &[String]) -> ConfigState {
    let mut files = Vec::new();
    let mut args = argv.iter().skip(2);
    while let Some(arg) = args.next() {
        if arg == "--" || !arg.starts_with('-') {
            break;
        }
        for (i, c) in arg.char_indices().skip(1) {
            if SSH_ARG_OPTIONS.contains(c) {
                let rest = &arg[i + c.len_utf8()..];
                let value = if rest.is_empty() {
                    args.next().cloned()
                } else {
                    Some(rest.to_string())
                };
                if c == 'F' {
                    files.extend(value.map(std::path::PathBuf::from));
                }
                break;
            }
        }
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    if files.is_empty() {
        files.extend(home.iter().map(|h| h.join(".ssh/config")));
        files.push("/etc/ssh/ssh_config".into());
    }
    files.extend(home.iter().map(|h| h.join(".ssh")));
    files.push("/etc/ssh/ssh_config.d".into());
    files
        .iter()
        .map(|path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(path)
                .ok()
                .map(|m| (m.mtime(), m.mtime_nsec(), m.ino(), m.size()))
        })
        .collect()
}

fn resolved_from_config(output: &[u8]) -> Value {
    let output = String::from_utf8_lossy(output);
    json!({
        "control_path": config_value(&output, "controlpath"),
        "hostname": config_value(&output, "hostname"),
        "log_level": config_value(&output, "loglevel"),
    })
}

fn printable(s: &str) -> bool {
    s.chars().all(|c| !c.is_control())
}

fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.starts_with('-')
        || host.len() > 255
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid host".into());
    }
    Ok(())
}

fn check_ssh(ssh: &str) -> Result<(), String> {
    let usable = !ssh.is_empty()
        && ssh.len() <= MAX_PATH
        && !ssh.contains('\0')
        && (ssh.starts_with('/') || !ssh.contains('/'));
    if usable {
        Ok(())
    } else {
        Err("ssh executable must be an absolute path or a bare command name".into())
    }
}

fn check_user(user: &str) -> Result<(), String> {
    if user.is_empty() || !printable(user) || user.len() > 64 {
        return Err("invalid user".into());
    }
    Ok(())
}

pub fn check_target(target: &Target) -> Result<(), String> {
    let cp = &target.control_path;
    if !cp.starts_with('/') || cp.len() > MAX_CONTROL_PATH || !printable(cp) {
        return Err("control_path must be an absolute path of at most 107 bytes".into());
    }
    check_host(&target.host)?;
    if target.ssh_args.len() > MAX_SSH_ARGS
        || target
            .ssh_args
            .iter()
            .any(|a| a.len() > MAX_PATH || a.contains('\0'))
    {
        return Err("too many or too long ssh arguments".into());
    }
    if let Some(user) = &target.become_user {
        check_user(user)?;
    }
    match &target.become_key {
        Some(key) if target.become_user.is_none() => {
            return Err(format!("become_key {key} without become_user"));
        }
        Some(key)
            if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            return Err("become_key must be 64 lowercase hex digits".into());
        }
        None if target.become_user.is_some() => {
            return Err("become_user needs a become_key".into());
        }
        _ => {}
    }
    Ok(())
}

fn check_env(env: Option<&BTreeMap<String, String>>, python: bool) -> Result<(), Reply> {
    let Some(env) = env else {
        return Ok(());
    };
    let invalid = |m: &str| Err(Reply::failed(ErrorCode::InvalidRequest, m));
    if !python {
        return invalid("env needs python");
    }
    if env.len() > MAX_ENV
        || env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_ENV_BYTES
    {
        return invalid("env too large");
    }
    let name = |k: &str| {
        k.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
            && !k.is_empty()
    };
    if env.iter().any(|(k, v)| !name(k) || v.contains('\0')) {
        return invalid("invalid env");
    }
    Ok(())
}

fn check_tty(tty: bool, term: Option<&str>, python: bool) -> Result<(), Reply> {
    let invalid = |m: &str| Err(Reply::failed(ErrorCode::InvalidRequest, m));
    if tty && python {
        return invalid("a module with stdin never gets a tty");
    }
    if let Some(term) = term {
        if !tty {
            return invalid("term needs tty");
        }
        if term.is_empty()
            || term.len() > MAX_TERM
            || !term.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return invalid("invalid term");
        }
    }
    Ok(())
}

fn check_script(script: Option<&str>, python: bool, stdin: &[u8]) -> Result<(), Reply> {
    let Some(script) = script else {
        return Ok(());
    };
    check_remote_path(script)?;
    if !python || !stdin.is_empty() {
        return Err(Reply::failed(
            ErrorCode::InvalidRequest,
            "a script needs python and no stdin",
        ));
    }
    Ok(())
}

fn check_remote_path(path: &str) -> Result<(), Reply> {
    if path.starts_with('/') && path.len() <= MAX_PATH && !path.contains('\0') {
        Ok(())
    } else {
        Err(Reply::failed(
            ErrorCode::InvalidRequest,
            "path must be absolute",
        ))
    }
}

#[cfg(fuzzing)]
pub mod fuzz {
    pub const SSH_ARG_OPTIONS: &str = super::SSH_ARG_OPTIONS;
    pub const SSH_FLAGS: &str = super::SSH_FLAGS;
    pub const SESSION_FLAGS_DROPPED: &str = super::SESSION_FLAGS_DROPPED;
    pub const SESSION_OPTIONS_DROPPED: &str = super::SESSION_OPTIONS_DROPPED;
    pub const SESSION_CONFIG_DROPPED: &[&str] = super::SESSION_CONFIG_DROPPED;

    pub fn session_args(args: &[String]) -> Result<Vec<String>, String> {
        super::session_args(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::FrameType;

    fn target() -> Target {
        Target {
            control_path: "/tmp/cp".into(),
            host: "web1".into(),
            become_user: None,
            become_key: None,
            audit: false,
            ssh_args: Vec::new(),
        }
    }

    fn root(key: char) -> Target {
        Target {
            become_user: Some("root".into()),
            become_key: Some(key.to_string().repeat(64)),
            ..target()
        }
    }

    #[test]
    fn requests_parse_strictly() {
        let r: ClientRequest = serde_json::from_str(
            r#"{"op":"exec","target":{"control_path":"/c","host":"h","become_user":null},"cmd":"true","python":null}"#,
        )
        .unwrap();
        assert!(r.takes_stdin());
        assert!(
            serde_json::from_str::<ClientRequest>(r#"{"op":"stage0","python":"python3","x":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<ClientRequest>(r#"{"op":"shell","cmd":"id"}"#).is_err());
        let launch: ClientRequest = serde_json::from_str(
            r#"{"op":"launch","target":{"control_path":"/c","host":"h","become_user":"root","audit":false},
                "command":"sudo x","become":{"success":"S","prompt":"P","fail":[],"missing":[],"password":"pw"},
                "expected_user":"root","timeout":10}"#,
        )
        .unwrap();
        assert!(!format!("{launch:?}").contains("\"pw\""));
    }

    #[test]
    fn a_script_needs_python_an_absolute_path_and_no_stdin() {
        assert!(check_script(None, false, b"x").is_ok());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), true, b"").is_ok());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), false, b"").is_err());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), true, b"x").is_err());
        assert!(check_script(Some("t/AnsiballZ_ping.py"), true, b"").is_err());
        assert!(check_script(Some("/t/a\0b"), true, b"").is_err());
        let tty_exec = |script: Option<&str>| ExecRequest {
            target: target(),
            cmd: "true".into(),
            python: Some("/usr/bin/python3".into()),
            script: script.map(String::from),
            executable: None,
            env: None,
            tty: true,
            term: Some("xterm".into()),
        };
        assert!(tty_exec(Some("/t/AnsiballZ_ping.py")).check(b"").is_ok());
        assert!(tty_exec(None).check(b"").is_err());
    }

    #[test]
    fn targets_are_validated() {
        assert!(check_target(&target()).is_ok());
        let bad = |f: fn(&mut Target)| {
            let mut t = target();
            f(&mut t);
            check_target(&t).is_err()
        };
        assert!(bad(|t| t.control_path = "relative".into()));
        assert!(bad(|t| t.control_path = format!("/{}", "x".repeat(200))));
        assert!(bad(|t| t.host = "-oProxyCommand=x".into()));
        assert!(bad(|t| t.host = "a b".into()));
        assert!(bad(|t| t.host = String::new()));
        assert!(bad(|t| t.become_user = Some("ro\not".into())));
        assert!(check_target(&root('a')).is_ok());
        assert!(bad(|t| t.become_user = Some("root".into())));
        assert!(bad(|t| t.become_key = Some("a".repeat(64))));
        let mut t = root('a');
        t.become_key = Some("A".repeat(64));
        assert!(check_target(&t).is_err());
        t.become_key = Some("a".repeat(63));
        assert!(check_target(&t).is_err());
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

    fn local_ssh(dir: &std::path::Path) -> OsString {
        use std::os::unix::fs::PermissionsExt;
        let ssh = dir.join("ssh");
        std::fs::write(
            &ssh,
            "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nfor a; do last=$a; done\nexec sh -c \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        ssh.into()
    }

    #[tokio::test]
    async fn a_launch_never_connects_on_its_own_when_the_master_is_gone() {
        use std::os::unix::fs::PermissionsExt;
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
        std::fs::write(
            &ssh,
            format!(
                "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nexec ssh -F {} \"$@\"\n",
                config.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hub = Hub::with_ssh(ssh.into());
        let gone = Target {
            control_path: dir.path().join("no-master").display().to_string(),
            ..target()
        };
        let reply = hub
            .launch(&gone, "true", None, &AgentOptions::default())
            .await;
        assert!(matches!(reply, Reply::Failed { .. }), "{reply:?}");
        assert!(!marker.exists(), "ssh connected without the master");
    }

    #[tokio::test]
    async fn the_requested_ssh_executable_is_used_for_resolve_and_launch() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ssh = local_ssh(dir.path());
        let ours = dir.path().join("our-ssh");
        std::fs::write(
            &ours,
            format!(
                "#!/bin/sh\n[ \"$1\" = -G ] && {{ echo 'hostname via-ours'; exit 0; }}\nexec {} \"$@\"\n",
                ssh.to_string_lossy()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o755)).unwrap();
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
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (ssh, cfg, runs) = (
            dir.path().join("ssh"),
            dir.path().join("cfg"),
            dir.path().join("runs"),
        );
        std::fs::write(
            &ssh,
            format!(
                "#!/bin/sh\necho >> {runs}\nshift\necho \"controlpath $*\"\nv=$(cat {cfg})\n[ \"$v\" = fail ] && exit 255\necho \"hostname $v\"\n",
                runs = runs.display(),
                cfg = cfg.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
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

    #[test]
    fn session_args_keep_what_shapes_the_session_and_drop_what_the_hub_decides() {
        let args: Vec<String> = [
            "-C",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60s",
            "-o",
            "Port=22",
            "-o",
            "User=\"ops\"",
            "-o",
            "SetEnv=LC_X=1",
            "-J",
            "bastion",
            "-o",
            "ProxyJump bastion",
            "-tt",
            "-qA",
            "-oSendEnv=LC_Y",
            "-F",
            "/cfg",
            "-Sx",
            "-o",
            " RequestTTY=force",
            "-o",
            "RemoteCommand=id",
            "-Nn",
            "-W",
            "h:22",
            "-vT",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            session_args(&args).unwrap(),
            [
                "-C",
                "-o",
                "Port=22",
                "-o",
                "User=\"ops\"",
                "-o",
                "SetEnv=LC_X=1",
                "-q",
                "-A",
                "-o",
                "SendEnv=LC_Y",
                "-F",
                "/cfg",
                "-v",
            ]
        );
        assert!(session_args(&["host".into()]).is_err());
        assert!(session_args(&["-o".into()]).is_err());
        assert!(session_args(&["--".into()]).is_err());
        assert!(session_args(&["--S-".into()]).is_err());
        for odd in [
            "\"ProxyCommand\" sh",
            "Proxy\"Command\" sh",
            "=ProxyCommand=sh",
            " = ProxyCommand sh",
            "\"\"ProxyCommand sh",
            "",
            "ControlPath\0x",
        ] {
            assert!(session_args(&["-o".into(), odd.into()]).is_err(), "{odd:?}");
        }
        assert_eq!(
            session_args(&[
                "-o".into(),
                "\tProxyCommand=sh".into(),
                "-o".into(),
                "User=\"a b\"".into()
            ])
            .unwrap(),
            ["-o", "User=\"a b\""]
        );
        assert!(session_args(&["-vZ".into()]).is_err());
    }

    #[tokio::test]
    async fn an_agent_is_launched_with_the_session_args_and_keyed_on_them() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::with_ssh(local_ssh(dir.path()));
        let stage0 = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
        let opts = AgentOptions::default();
        let with_env = Target {
            ssh_args: vec!["-o".into(), "SetEnv=LC_X=1".into()],
            ..target()
        };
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
        let bad = Target {
            ssh_args: vec!["stray".into()],
            ..target()
        };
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
        let other_host = Target {
            host: "web2".into(),
            ..root('a')
        };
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

        let other = Target {
            host: "other".into(),
            ..target()
        };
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
        let reply = hub.handle_streaming(exec, b"", sink).await;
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
        let host = |h: &str| Target {
            host: h.into(),
            ..target()
        };
        let exec = |h: &str| {
            ClientRequest::Exec(ExecRequest {
                target: host(h),
                cmd: "true".into(),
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
        let other_host = Target {
            host: "web2".into(),
            ..root('a')
        };
        let exec = |t: Target| {
            ClientRequest::Exec(ExecRequest {
                target: t,
                cmd: "true".into(),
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
        flagged.ssh_args = vec!["-oSetEnv=X=1".into()];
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
        let host = |h: &str| Target {
            host: h.into(),
            ..target()
        };
        let exec = |h: &str| {
            ClientRequest::Exec(ExecRequest {
                target: host(h),
                cmd: "true".into(),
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

    #[test]
    fn control_path_host_and_log_level_are_read_from_ssh_config_output() {
        assert_eq!(
            resolved_from_config(
                b"user ops\nhostname web1.example\ncontrolpath /tmp/cm-ops@h:22\nloglevel INFO\nport 22\n"
            ),
            json!({"control_path": "/tmp/cm-ops@h:22", "hostname": "web1.example", "log_level": "INFO"})
        );
        assert_eq!(
            resolved_from_config(b"controlpath none\nhostnamex y\nloglevel \x1b[31m\n"),
            json!({"control_path": null, "hostname": null, "log_level": null})
        );
    }

    #[tokio::test]
    async fn reset_drops_agents_and_failures_for_the_host_only() {
        let hub = Hub::new();
        let other = Target {
            host: "web2".into(),
            ..target()
        };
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
        let with_env = Target {
            ssh_args: vec!["-o".into(), "SetEnv=LC_X=1".into()],
            ..target()
        };
        let other = Target {
            host: "web2".into(),
            ..target()
        };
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

    #[test]
    fn requests_with_unknown_fields_are_refused() {
        let target =
            r#"{"control_path":"/tmp/cp","host":"web1","become_user":null,"become_key":null}"#;
        let exec = format!(
            r#"{{"op":"exec","target":{target},"cmd":"true","python":null,"executable":null"#
        );
        let parsed = crate::json::parse::<ClientRequest>(format!("{exec}}}").as_bytes()).unwrap();
        assert!(
            matches!(parsed, ClientRequest::Exec(ref e) if e.cmd == "true" && !e.tty),
            "{parsed:?}"
        );
        for body in [
            format!(r#"{exec},"bogus":1}}"#),
            r#"{"op":"reset","control_path":"/tmp/cp","host":"web1","bogus":1}"#.to_string(),
        ] {
            assert!(
                crate::json::parse::<ClientRequest>(body.as_bytes()).is_err(),
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn relative_paths_are_refused() {
        let hub = Hub::new();
        let req = ClientRequest::Put {
            target: target(),
            path: "etc/passwd".into(),
            mode: None,
        };
        match hub.handle(req, b"").await {
            Reply::Failed { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
            other => panic!("{other:?}"),
        }
    }
}
