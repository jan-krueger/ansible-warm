use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::dedup;
use crate::frame::{self, FrameError, FrameType, Limits};
use crate::json::{self, JsonError};
use crate::util::{elapsed_ms, sha256_hex};
use crate::{log_debug, log_info};

mod prompt;
mod stage0;
mod wire;

pub use prompt::BecomeTalk;
use prompt::{Answer, BecomeOutput, Marker, parse_answer};
use stage0::EXIT_INTEGRITY;
pub use stage0::{AGENT_SOURCE, agent_sha256, stage0, valid_interpreter};
pub use wire::{AgentHello, AgentResult, Archive, Session};
use wire::{HubToAgentHello, RemoteError, WireLimits, clean_result, placeholder_hello};
#[cfg(test)]
use wire::{MAX_REASON, TIMING_ENTRIES, clean_timing, plain_text};

pub const AGENT_PROTO: u32 = 1;
const EXIT_SSH: i32 = 255;
const MAX_OUTPUT: usize = 512 * 1024 * 1024;
const STDERR_TAIL: usize = 4096;
const STDERR_BUDGET: usize = 1 << 20;
const WRITE_BUFFER: usize = 2 * 1024 * 1024;
const KNOWN_CAPABILITIES: &[&str] = &["exec", "put", "dedup", "script"];
pub const REMOTE_STALE: &str = "stale";
const REMOTE_DEDUP_MISMATCH: &str = "dedup_mismatch";

#[derive(Debug)]
pub enum AgentError {
    Spawn(io::Error),
    Bootstrap(String),
    TimedOut(String),
    Ssh(String),
    Handshake(String),
    Protocol(String),
    Frame(FrameError),
    Json(JsonError),
    Remote { code: String, message: String },
    BecomeIncorrect,
    BecomeMissing,
    BecomeUnclear,
    Broken,
    Gone,
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "cannot start agent: {e}"),
            Self::Bootstrap(m) => write!(f, "agent bootstrap failed: {m}"),
            Self::TimedOut(m) | Self::Ssh(m) => write!(f, "agent bootstrap failed: {m}"),
            Self::Handshake(m) => write!(f, "agent handshake failed: {m}"),
            Self::Protocol(m) => write!(f, "agent protocol error: {m}"),
            Self::Frame(e) => write!(f, "agent protocol error: {e}"),
            Self::Json(e) => write!(f, "agent protocol error: {e}"),
            Self::Remote { code, message } => write!(f, "agent error {code}: {message}"),
            Self::BecomeIncorrect => write!(f, "incorrect become password"),
            Self::BecomeMissing => write!(f, "missing become password"),
            Self::BecomeUnclear => write!(f, "the become outcome was not recognised"),
            Self::Broken => write!(f, "agent channel is no longer usable"),
            Self::Gone => write!(f, "the agent had already exited"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<FrameError> for AgentError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<JsonError> for AgentError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExecSpec<'a> {
    pub cmd: &'a str,
    pub session: &'a Session,
    pub stdin_null: bool,
    pub python: Option<&'a str>,
    pub script: Option<&'a str>,
    pub executable: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub tty: Option<Tty<'a>>,
}

#[derive(Debug, Clone, Copy)]
pub struct Tty<'a> {
    pub term: Option<&'a str>,
}

static SSH_SESSION: Session = Session::Ssh;

impl<'a> ExecSpec<'a> {
    pub fn new(cmd: &'a str) -> Self {
        Self {
            cmd,
            session: &SSH_SESSION,
            stdin_null: false,
            python: None,
            script: None,
            executable: None,
            env: None,
            tty: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Output {
    pub result: AgentResult,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub sent: usize,
    pub received: usize,
    pub encode_ms: f64,
}

#[derive(Debug, Clone)]
pub struct AgentOptions {
    pub expected_user: Option<String>,
    pub audit: bool,
    pub hello_timeout: Duration,
    pub default_gid: Option<u32>,
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self {
            expected_user: None,
            audit: false,
            hello_timeout: Duration::from_secs(30),
            default_gid: None,
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Become {
    pub success: String,
}

#[derive(Debug)]
pub struct Agent {
    child: Child,
    writer: BufWriter<ChildStdin>,
    reader: BufReader<ChildStdout>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    stderr_rx: Option<mpsc::Receiver<Vec<u8>>>,
    flooded: Arc<std::sync::atomic::AtomicBool>,
    limits: Limits,
    next_request: u32,
    broken: bool,
    known: HashSet<String>,
    known_bytes: usize,
    used: std::time::Instant,
    born: std::time::Instant,
    prompted: bool,
    became: bool,
    pub hello: AgentHello,
}

const TTY_LEAD: &[u8] = b"\r\n";

pub type OutputSink = mpsc::Sender<(FrameType, Zeroizing<Vec<u8>>)>;

struct CallMode {
    sink: Option<OutputSink>,
    budget: usize,
    tty_lead: bool,
}

impl CallMode {
    fn collect(budget: usize) -> Self {
        Self {
            sink: None,
            budget,
            tty_lead: false,
        }
    }
}

impl Agent {
    pub async fn spawn(
        argv: &[OsString],
        opts: &AgentOptions,
        become_: Option<BecomeTalk>,
    ) -> Result<Self, AgentError> {
        Self::spawn_with_source(argv, AGENT_SOURCE, opts, become_).await
    }

    pub(crate) async fn spawn_with_source(
        argv: &[OsString],
        source: &[u8],
        opts: &AgentOptions,
        become_: Option<BecomeTalk>,
    ) -> Result<Self, AgentError> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| AgentError::Bootstrap("empty command".into()))?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(AgentError::Spawn)?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(AgentError::Bootstrap("missing pipes".into()));
        };
        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        let (stderr_tx, stderr_rx) = mpsc::channel(64);
        let flooded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        tokio::spawn(keep_tail(
            stderr,
            Arc::clone(&stderr_tail),
            stderr_tx,
            Arc::clone(&flooded),
        ));

        let limits = Limits::default();
        let mut agent = Self {
            child,
            writer: BufWriter::with_capacity(WRITE_BUFFER, stdin),
            reader: BufReader::new(stdout),
            stderr_tail,
            stderr_rx: Some(stderr_rx),
            flooded,
            limits,
            next_request: 1,
            broken: false,
            known: HashSet::new(),
            known_bytes: 0,
            prompted: false,
            became: become_.is_some(),
            used: std::time::Instant::now(),
            born: std::time::Instant::now(),
            hello: placeholder_hello(),
        };
        match tokio::time::timeout(opts.hello_timeout, agent.bootstrap(source, opts, become_)).await
        {
            Ok(Ok(hello)) => {
                agent.hello = hello;
                Ok(agent)
            }
            Ok(Err(e)) => Err(agent.explain(e).await),
            Err(_) => Err(AgentError::TimedOut(format!(
                "no answer within {}s{}",
                opts.hello_timeout.as_secs(),
                agent.stderr_suffix()
            ))),
        }
    }

    async fn bootstrap(
        &mut self,
        source: &[u8],
        opts: &AgentOptions,
        become_: Option<BecomeTalk>,
    ) -> Result<AgentHello, AgentError> {
        let stderr_rx = self.stderr_rx.take();
        if let (Some(mut talk), Some(mut rx)) = (become_, stderr_rx) {
            self.become_handshake(&mut talk, &mut rx).await?;
        }
        let hello = json::encode(&HubToAgentHello {
            proto: AGENT_PROTO,
            agent_sha256: &sha256_hex(source),
            limits: WireLimits {
                json: self.limits.json,
                data: self.limits.data,
            },
            audit: opts.audit,
            default_gid: opts.default_gid,
        })?;
        self.writer
            .write_all(source)
            .await
            .map_err(FrameError::from)?;
        frame::write_frame(&mut self.writer, FrameType::Hello, 0, &hello, &self.limits).await?;
        let reply = frame::read_frame(&mut self.reader, &self.limits)
            .await?
            .ok_or_else(|| AgentError::Bootstrap("agent closed the channel".into()))?;
        if reply.kind != FrameType::Hello || reply.request != 0 {
            return Err(AgentError::Handshake(format!(
                "expected HELLO, got {:?}",
                reply.kind
            )));
        }
        let hello: AgentHello = json::parse(&reply.body)?;
        if hello.proto != AGENT_PROTO {
            return Err(AgentError::Handshake(format!(
                "protocol {} not supported",
                hello.proto
            )));
        }
        if let Some(unknown) = hello
            .capabilities
            .iter()
            .find(|c| !KNOWN_CAPABILITIES.contains(&c.as_str()))
        {
            return Err(AgentError::Handshake(format!(
                "unknown capability {unknown:?}"
            )));
        }
        if let Some(want) = &opts.expected_user {
            if &hello.user != want {
                return Err(AgentError::Handshake(format!(
                    "agent runs as {:?}, expected {want:?}",
                    hello.user
                )));
            }
        }
        Ok(hello)
    }

    async fn become_handshake(
        &mut self,
        talk: &mut BecomeTalk,
        stderr: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), AgentError> {
        let mut seen = BecomeOutput::default();
        let mut buf = [0u8; 4096];
        let mut stderr_open = true;
        let mut answered = false;
        let mut succeeded = false;
        loop {
            let (kind, chunk) = tokio::select! {
                n = self.reader.read(&mut buf) => {
                    let n = n.map_err(FrameError::from)?;
                    let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                        return Err(self.become_ended(talk, stderr, &mut seen, succeeded).await);
                    };
                    seen.push_out(chunk)?;
                    (FrameType::Stdout, chunk.to_vec())
                }
                chunk = stderr.recv(), if stderr_open => match chunk {
                    Some(chunk) => {
                        seen.push_err(&chunk)?;
                        (FrameType::Stderr, chunk)
                    }
                    None => {
                        stderr_open = false;
                        continue;
                    }
                },
            };
            if succeeded {
                if kind == FrameType::Stderr {
                    continue;
                }
                match seen.marker(&talk.success) {
                    Marker::Complete => return Ok(()),
                    Marker::Pending => continue,
                    Marker::Absent => return Err(after_marker()),
                }
            }
            match ask(talk, kind, chunk).await? {
                Answer::Wait => {}
                Answer::Password(_) if answered => {
                    return Err(AgentError::Protocol(
                        "the client sent the become password twice".into(),
                    ));
                }
                Answer::Password(password) => {
                    answered = true;
                    let mut line = Zeroizing::new(Vec::with_capacity(password.expose().len() + 1));
                    line.extend_from_slice(password.expose());
                    line.push(b'\n');
                    self.writer.flush().await.map_err(FrameError::from)?;
                    let raw = self.writer.get_mut();
                    raw.write_all(&line).await.map_err(FrameError::from)?;
                    raw.flush().await.map_err(FrameError::from)?;
                    self.prompted = true;
                }
                Answer::Success => match seen.marker(&talk.success) {
                    Marker::Complete => return Ok(()),
                    Marker::Pending => succeeded = true,
                    Marker::Absent => return Err(after_marker()),
                },
                Answer::Incorrect => return Err(AgentError::BecomeIncorrect),
                Answer::Missing => return Err(AgentError::BecomeMissing),
                Answer::Abandon => return Err(AgentError::BecomeUnclear),
            }
        }
    }

    async fn become_ended(
        &mut self,
        talk: &mut BecomeTalk,
        stderr: &mut mpsc::Receiver<Vec<u8>>,
        seen: &mut BecomeOutput,
        succeeded: bool,
    ) -> AgentError {
        while let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(500), stderr.recv()).await
        {
            if succeeded {
                continue;
            }
            if let Err(e) = seen.push_err(&chunk) {
                return e;
            }
            match ask(talk, FrameType::Stderr, chunk).await {
                Ok(Answer::Incorrect) => return AgentError::BecomeIncorrect,
                Ok(Answer::Missing) => return AgentError::BecomeMissing,
                Ok(Answer::Abandon) => return AgentError::BecomeUnclear,
                Ok(_) => {}
                Err(e) => return e,
            }
        }
        AgentError::BecomeUnclear
    }

    async fn explain(&mut self, e: AgentError) -> AgentError {
        let status = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        match status {
            Ok(Ok(s)) if s.code() == Some(EXIT_INTEGRITY) => {
                AgentError::Bootstrap("agent integrity check failed (SHA-256 mismatch)".into())
            }
            Ok(Ok(s)) => match e {
                AgentError::Bootstrap(_)
                | AgentError::Frame(FrameError::Truncated | FrameError::Io(_)) => {
                    let message =
                        format!("agent exited with {}{}", describe(s), self.stderr_suffix());
                    if s.code() == Some(EXIT_SSH) {
                        AgentError::Ssh(message)
                    } else {
                        AgentError::Bootstrap(message)
                    }
                }
                other => other,
            },
            _ => e,
        }
    }

    fn stderr_suffix(&self) -> String {
        let tail = self
            .stderr_tail
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tail.is_empty() {
            String::new()
        } else {
            format!(": {}", String::from_utf8_lossy(&tail).trim())
        }
    }

    fn allocate_request(&mut self) -> u32 {
        let id = self.next_request;
        self.next_request = self.next_request.wrapping_add(1).max(1);
        id
    }

    async fn call(
        &mut self,
        header: &serde_json::Value,
        stdin: Option<&[u8]>,
        mode: &mut CallMode,
    ) -> Result<Output, AgentError> {
        if self.broken {
            return Err(AgentError::Broken);
        }
        self.broken = true;
        if self.flooded.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(AgentError::Protocol(format!(
                "the agent wrote more than {STDERR_BUDGET} bytes to stderr"
            )));
        }
        if !self.reader.buffer().is_empty() || self.readable_while_idle() {
            return match self.reader.fill_buf().await {
                Ok([]) | Err(_) => Err(AgentError::Gone),
                Ok(_) => Err(AgentError::Protocol(
                    "the agent sent frames nobody asked for".into(),
                )),
            };
        }
        let result = self.call_inner(header, stdin, mode).await;
        self.broken = matches!(&result, Err(e) if !matches!(e, AgentError::Remote { .. }));
        self.used = std::time::Instant::now();
        result
    }

    fn readable_while_idle(&self) -> bool {
        let fd = self.reader.get_ref();
        let mut fds = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
        let now = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        matches!(rustix::event::poll(&mut fds, Some(&now)), Ok(n) if n > 0)
    }

    pub fn last_used(&self) -> std::time::Instant {
        self.used
    }

    pub fn age(&self) -> std::time::Duration {
        self.born.elapsed()
    }

    pub fn is_broken(&self) -> bool {
        self.broken || self.flooded.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn deliver(
        out: &mut Output,
        kind: FrameType,
        data: Zeroizing<Vec<u8>>,
        mode: &CallMode,
    ) -> Result<(), AgentError> {
        if let Some(sink) = &mode.sink {
            return sink
                .send((kind, data))
                .await
                .map_err(|_| AgentError::Protocol("the client went away".into()));
        }
        let total = out.stdout.len() + out.stderr.len() + data.len();
        if total > mode.budget {
            return Err(AgentError::Protocol("output exceeds the limit".into()));
        }
        let target = if kind == FrameType::Stdout {
            &mut out.stdout
        } else {
            &mut out.stderr
        };
        target
            .try_reserve(data.len())
            .map_err(|_| AgentError::Protocol("not enough memory for the output".into()))?;
        target.extend_from_slice(&data);
        Ok(())
    }

    async fn call_inner(
        &mut self,
        header: &serde_json::Value,
        stdin: Option<&[u8]>,
        mode: &mut CallMode,
    ) -> Result<Output, AgentError> {
        let id = self.allocate_request();
        let body = json::encode(header)?;
        frame::queue_frame(
            &mut self.writer,
            FrameType::Request,
            id,
            &body,
            &self.limits,
        )
        .await?;
        if let Some(data) = stdin {
            frame::queue_chunks(&mut self.writer, FrameType::Stdin, id, data, &self.limits).await?;
            frame::queue_frame(&mut self.writer, FrameType::StdinEnd, id, &[], &self.limits)
                .await?;
        }
        self.writer.flush().await.map_err(FrameError::from)?;
        let mut out = Output {
            sent: stdin.map_or(0, <[u8]>::len),
            ..Output::default()
        };
        let mut delivered = false;
        loop {
            let f = frame::read_frame(&mut self.reader, &self.limits)
                .await?
                .ok_or_else(|| AgentError::Protocol("agent closed the channel".into()))?;
            out.received += f.body.len() + frame::HEADER_LEN;
            if f.request != id {
                return Err(AgentError::Protocol(format!(
                    "{:?} frame for request {} while waiting for {id}",
                    f.kind, f.request
                )));
            }
            if mode.tty_lead
                && matches!(
                    f.kind,
                    FrameType::Stdout | FrameType::Stderr | FrameType::Result
                )
            {
                mode.tty_lead = false;
                delivered = true;
                Self::deliver(
                    &mut out,
                    FrameType::Stdout,
                    Zeroizing::new(TTY_LEAD.to_vec()),
                    mode,
                )
                .await?;
            }
            match f.kind {
                FrameType::Stdout | FrameType::Stderr => {
                    delivered = true;
                    Self::deliver(&mut out, f.kind, f.body, mode).await?;
                }
                FrameType::Result => {
                    out.result = clean_result(json::parse(&f.body)?);
                    return Ok(out);
                }
                FrameType::Error if delivered => {
                    return Err(AgentError::Protocol(
                        "the agent reported an error after sending output".into(),
                    ));
                }
                FrameType::Error => {
                    let e: RemoteError = json::parse(&f.body)?;
                    return Err(AgentError::Remote {
                        code: e.code,
                        message: e.message,
                    });
                }
                other => return Err(AgentError::Protocol(format!("unexpected {other:?} frame"))),
            }
        }
    }

    pub async fn exec(&mut self, spec: &ExecSpec<'_>, stdin: &[u8]) -> Result<Output, AgentError> {
        self.exec_streaming(spec, stdin, None).await
    }

    pub async fn exec_streaming(
        &mut self,
        spec: &ExecSpec<'_>,
        stdin: &[u8],
        sink: Option<OutputSink>,
    ) -> Result<Output, AgentError> {
        let mut mode = CallMode {
            sink,
            budget: MAX_OUTPUT,
            tty_lead: spec.tty.is_some() && self.prompted,
        };
        let out = self.exec_unchecked(spec, stdin, &mut mode).await?;
        if !out.result.rc.is_some_and(|rc| (-255..=255).contains(&rc)) {
            self.broken = true;
            return Err(AgentError::Protocol(
                "exec result without a valid rc".into(),
            ));
        }
        Ok(out)
    }

    async fn exec_unchecked(
        &mut self,
        spec: &ExecSpec<'_>,
        stdin: &[u8],
        mode: &mut CallMode,
    ) -> Result<Output, AgentError> {
        let ExecSpec {
            cmd,
            session,
            stdin_null,
            python,
            script,
            executable,
            env,
            tty,
        } = *spec;
        let (python, script, env) = if script.is_some() && !self.has_capability("script") {
            (None, None, None)
        } else {
            (python, script, env)
        };
        let mut header = serde_json::json!({
            "op": "exec",
            "cmd": cmd,
            "python": python,
            "executable": executable,
            "env": env,
            "tty": tty.is_some(),
            "term": tty.and_then(|t| t.term),
            "become": self.became,
        });
        if let Some(h) = header.as_object_mut() {
            if *session != Session::Ssh {
                h.insert("session".into(), serde_json::json!(session));
            }
            if stdin_null {
                h.insert("stdin_null".into(), true.into());
            }
        }
        if let (Some(script), Some(h)) = (script, header.as_object_mut()) {
            h.insert("script".into(), script.into());
        }
        if python.is_some() && script.is_none() && self.has_capability("dedup") {
            let budget = dedup::STORE_LIMIT.saturating_sub(self.known_bytes);
            let started = std::time::Instant::now();
            let encoded = dedup::encode(stdin, &self.known, budget, &dedup::RECENT);
            let encode_ms = elapsed_ms(started);
            if let Some(enc) = encoded {
                if let Some(h) = header.as_object_mut() {
                    h.insert("dedup".into(), enc.spec);
                }
                if !self.fits_json_frame(&header) {
                    log_debug!("exec header too large with dedup, sending in full");
                    if let Some(h) = header.as_object_mut() {
                        h.remove("dedup");
                    }
                    return self.call(&header, Some(stdin), mode).await;
                }
                match self.call(&header, Some(&enc.stdin), mode).await {
                    Ok(mut out) => {
                        out.encode_ms = encode_ms;
                        log_debug!(
                            "exec sent {} of {} payload bytes",
                            enc.stdin.len(),
                            stdin.len()
                        );
                        for (hash, len) in enc.new_blobs {
                            self.known_bytes += len;
                            self.known.insert(hash);
                        }
                        return Ok(out);
                    }
                    Err(AgentError::Remote { code, message }) if code == REMOTE_DEDUP_MISMATCH => {
                        log_debug!("dedup mismatch ({message}), resending in full");
                        self.known.clear();
                        self.known_bytes = 0;
                        if let Some(h) = header.as_object_mut() {
                            h.remove("dedup");
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        self.call(&header, Some(stdin), mode).await
    }

    fn has_capability(&self, name: &str) -> bool {
        self.hello.capabilities.iter().any(|c| c == name)
    }

    fn fits_json_frame(&self, header: &serde_json::Value) -> bool {
        json::encode(header)
            .is_ok_and(|body| u32::try_from(body.len()).is_ok_and(|len| len <= self.limits.json))
    }

    pub async fn put(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        archive: Option<Archive>,
    ) -> Result<AgentResult, AgentError> {
        let mut header = serde_json::json!({ "op": "put", "path": path, "mode": mode });
        if let (Some(archive), Some(h)) = (archive, header.as_object_mut()) {
            h.insert("archive".into(), serde_json::json!(archive));
        }
        let out = self
            .call(&header, Some(data), &mut CallMode::collect(0))
            .await?;
        let expected = sha256_hex(data);
        if out.result.sha256.as_deref() != Some(expected.as_str())
            || out.result.size != Some(data.len() as u64)
        {
            self.broken = true;
            return Err(AgentError::Protocol(
                "put: agent reported a different size or hash".into(),
            ));
        }
        Ok(out.result)
    }

    pub async fn ping(&mut self) -> Result<(), AgentError> {
        if self.broken {
            return Err(AgentError::Broken);
        }
        frame::write_frame(&mut self.writer, FrameType::Ping, 0, &[], &self.limits).await?;
        match frame::read_frame(&mut self.reader, &self.limits).await? {
            Some(f) if f.kind == FrameType::Pong => Ok(()),
            _ => {
                self.broken = true;
                Err(AgentError::Protocol("expected PONG".into()))
            }
        }
    }

    pub async fn close(mut self) -> io::Result<ExitStatus> {
        self.writer.shutdown().await?;
        drop(self.writer);
        self.child.wait().await
    }
}

fn describe(status: ExitStatus) -> String {
    match status.code() {
        Some(127) => "status 127 (command not found)".into(),
        Some(code) => format!("status {code}"),
        None => "a signal".into(),
    }
}

async fn ask(talk: &mut BecomeTalk, kind: FrameType, chunk: Vec<u8>) -> Result<Answer, AgentError> {
    talk.output
        .send((kind, Zeroizing::new(chunk)))
        .await
        .map_err(|_| AgentError::Bootstrap("the client left during become".into()))?;
    let body = talk
        .answers
        .recv()
        .await
        .ok_or_else(|| AgentError::Bootstrap("the client left during become".into()))?;
    parse_answer(&body)
}

fn after_marker() -> AgentError {
    AgentError::Handshake("unexpected output after the become marker".into())
}

async fn keep_tail(
    mut stderr: tokio::process::ChildStderr,
    tail: Arc<Mutex<Vec<u8>>>,
    forward: mpsc::Sender<Vec<u8>>,
    flooded: Arc<std::sync::atomic::AtomicBool>,
) {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    while let Ok(n) = stderr.read(&mut buf).await {
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        total += n;
        if total > STDERR_BUDGET {
            flooded.store(true, std::sync::atomic::Ordering::Relaxed);
            log_info!("agent stderr exceeded {STDERR_BUDGET} bytes; dropping the agent");
            break;
        }
        let mut t = tail.lock().unwrap_or_else(PoisonError::into_inner);
        t.extend_from_slice(chunk);
        let excess = t.len().saturating_sub(STDERR_TAIL);
        t.drain(..excess);
        drop(t);
        if !forward.is_closed() {
            let _ = forward.try_send(chunk.to_vec());
        }
    }
}

#[cfg(fuzzing)]
pub mod fuzz {
    use super::{AgentHello, AgentResult, RemoteError, clean_result};
    use crate::json;

    pub const MAX_REASON: usize = super::wire::MAX_REASON;
    pub const TIMING_ENTRIES: usize = super::wire::TIMING_ENTRIES;
    pub const TIMING_NAME: usize = super::wire::TIMING_NAME;

    pub fn result(body: &[u8]) -> Option<AgentResult> {
        json::parse::<AgentResult>(body).ok().map(clean_result)
    }

    pub fn hello(body: &[u8]) -> Option<AgentHello> {
        json::parse(body).ok()
    }

    pub fn remote_error(body: &[u8]) -> Option<(String, String)> {
        json::parse::<RemoteError>(body)
            .ok()
            .map(|e| (e.code, e.message))
    }

    pub fn become_answer(body: &[u8]) -> Option<String> {
        super::parse_answer(body).ok().map(|a| format!("{a:?}"))
    }

    pub fn become_marker(success: &str, out: &[u8]) -> Option<bool> {
        let mut seen = super::BecomeOutput::default();
        seen.push_out(out).ok()?;
        match seen.marker(success) {
            super::Marker::Complete => Some(true),
            super::Marker::Pending => Some(false),
            super::Marker::Absent => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(interpreter: &str, source: &[u8]) -> Vec<OsString> {
        vec![
            "sh".into(),
            "-c".into(),
            stage0(interpreter, source).unwrap().into(),
        ]
    }

    async fn start() -> Agent {
        Agent::spawn(
            &local("python3", AGENT_SOURCE),
            &AgentOptions::default(),
            None,
        )
        .await
        .unwrap()
    }

    async fn start_modified(from: &str, to: &str) -> Agent {
        let source = String::from_utf8(AGENT_SOURCE.to_vec()).unwrap();
        assert_eq!(source.matches(from).count(), 1, "{from}");
        let source = source.replace(from, to).into_bytes();
        Agent::spawn_with_source(
            &local("python3", &source),
            &source,
            &AgentOptions::default(),
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn frames_sent_before_the_request_are_a_protocol_error() {
        let mut agent = start_modified(
            "        self.ch.send_json(RESULT, request, result)\n",
            "        self.ch.send_json(RESULT, request, result)\n        self.ch.send(STDOUT, request + 1, b\"forged\\n\")\n",
        )
        .await;
        assert!(agent.exec(&ExecSpec::new("true"), b"").await.is_ok());
        tokio::time::sleep(Duration::from_millis(100)).await;
        match agent.exec(&ExecSpec::new("true"), b"").await {
            Err(AgentError::Protocol(m)) => assert!(m.contains("nobody asked"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_exec_result_without_rc_is_a_protocol_error() {
        let mut agent = start_modified(
            "result = {\"rc\": rc, \"mode\": mode, \"timing\": timing}",
            "result = {\"rc\": None, \"mode\": mode, \"timing\": timing}",
        )
        .await;
        match agent.exec(&ExecSpec::new("true"), b"").await {
            Err(AgentError::Protocol(m)) => assert!(m.contains("valid rc"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert!(agent.is_broken());
    }

    #[tokio::test]
    async fn an_agent_that_died_while_idle_is_gone_before_anything_is_sent() {
        let mut agent = start().await;
        let pid = rustix::process::Pid::from_raw(i32::try_from(agent.hello.pid).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(matches!(
            agent.exec(&ExecSpec::new("true"), b"").await,
            Err(AgentError::Gone)
        ));
    }

    #[test]
    fn interpreter_paths_are_validated() {
        assert!(valid_interpreter("/usr/bin/python3"));
        assert!(valid_interpreter("python3.11"));
        assert!(!valid_interpreter(""));
        assert!(!valid_interpreter("-c"));
        assert!(!valid_interpreter("python3; rm -rf /"));
        assert!(!valid_interpreter("python3 -c x"));
        assert!(!valid_interpreter("py'thon"));
        assert!(stage0("python3$(id)", AGENT_SOURCE).is_err());
    }

    #[test]
    fn stage0_code_has_no_single_quotes() {
        let cmd = stage0("python3", AGENT_SOURCE).unwrap();
        let inner = cmd
            .trim_start_matches("python3 -c '")
            .trim_end_matches('\'');
        assert!(!inner.contains('\''));
        assert!(inner.contains(agent_sha256()));
    }

    #[tokio::test]
    async fn handshake_reports_the_agent() {
        let agent = start().await;
        assert_eq!(agent.hello.proto, AGENT_PROTO);
        assert_eq!(agent.hello.agent_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(agent.hello.uid, rustix::process::geteuid().as_raw());
        if cfg!(target_os = "linux") {
            assert!(!agent.hello.dumpable);
        }
    }

    #[test]
    fn only_short_plain_text_from_the_host_is_passed_on() {
        assert!(plain_text(
            "interpreter /opt/venv/bin/python, the agent runs /usr/bin/python3",
            MAX_REASON
        ));
        for bad in ["", "\u{1b}[31mred", "line\nbreak", "caf\u{e9}"] {
            assert!(!plain_text(bad, MAX_REASON), "{bad:?}");
        }
        assert!(!plain_text(&"x".repeat(MAX_REASON + 1), MAX_REASON));
    }

    #[test]
    fn timing_keeps_only_plain_names_and_sane_values() {
        let raw: BTreeMap<String, f64> = [
            ("run", 12.5),
            ("Run", 1.0),
            ("\u{1b}[31m", 1.0),
            ("", 1.0),
            ("negative", -1.0),
            ("nan", f64::NAN),
            ("huge", 1e12),
            ("a_very_long_name_beyond_the_limit", 1.0),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let clean = clean_timing(raw);
        assert_eq!(
            clean.into_iter().collect::<Vec<_>>(),
            vec![("run".to_string(), 12.5)]
        );
        let many: BTreeMap<String, f64> = ('a'..='z').map(|c| (c.to_string(), 1.0)).collect();
        assert_eq!(clean_timing(many).len(), TIMING_ENTRIES);
    }

    #[tokio::test]
    async fn exec_passes_stdin_and_returns_output_and_rc() {
        let mut agent = start().await;
        let out = agent
            .exec(&ExecSpec::new("cat; echo err >&2; exit 3"), b"hello")
            .await
            .unwrap();
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.result.rc, Some(3));
        assert_eq!(out.result.mode.as_deref(), Some("shell"));
        assert_eq!(out.sent, 5);
        let timing = out.result.timing.unwrap();
        assert!(timing.get("run").is_some_and(|ms| *ms >= 0.0), "{timing:?}");
        let out = agent.exec(&ExecSpec::new("printf ok"), b"").await.unwrap();
        assert_eq!(
            (out.stdout.as_slice(), out.result.rc),
            (&b"ok"[..], Some(0))
        );
    }

    #[tokio::test]
    async fn python_flag_without_ansiballz_runs_the_command_literally() {
        let mut agent = start().await;
        let exe = agent.hello.executable.clone();
        let out = agent
            .exec(
                &ExecSpec {
                    python: Some(&exe),
                    ..ExecSpec::new(&exe)
                },
                b"#!/usr/bin/python3\nprint('plain')\n",
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, b"plain\n");
        assert_eq!(out.result.mode.as_deref(), Some("shell"));
    }

    #[tokio::test]
    async fn a_dedup_mismatch_forgets_what_the_agent_keeps_and_resends_in_full() {
        let payload = crate::dedup::python_payload("mismatch");
        let mut first = start().await;
        let exe = first.hello.executable.clone();
        let out = first
            .exec(
                &ExecSpec {
                    python: Some(&exe),
                    ..ExecSpec::new(&exe)
                },
                &payload,
            )
            .await
            .unwrap();
        assert!(out.sent < payload.len());
        assert!(!first.known.is_empty());
        let mut fresh = start().await;
        fresh.known = first.known.clone();
        fresh.known_bytes = first.known_bytes;
        let out = fresh
            .exec(
                &ExecSpec {
                    python: Some(&exe),
                    ..ExecSpec::new(&exe)
                },
                &payload,
            )
            .await
            .unwrap();
        assert_eq!(out.sent, payload.len());
        assert!(fresh.known.is_empty());
        assert_eq!(fresh.known_bytes, 0);
        fresh.ping().await.unwrap();
    }

    #[tokio::test]
    async fn dedup_is_dropped_when_it_would_overflow_the_exec_header() {
        let mut agent = start().await;
        let exe = agent.hello.executable.clone();
        let payload = crate::dedup::python_payload("a");
        let mut env = BTreeMap::from([("FILL".to_string(), String::new())]);
        let header = |env: &BTreeMap<String, String>| {
            serde_json::json!({
                "op": "exec", "cmd": exe, "python": exe, "executable": null,
                "env": env, "tty": false, "term": null, "become": false,
            })
        };
        let base = json::encode(&header(&env)).unwrap().len();
        let limit = usize::try_from(agent.limits.json).unwrap();
        env.insert("FILL".into(), "x".repeat(limit - base - 16));
        assert!(agent.fits_json_frame(&header(&env)));
        let out = agent
            .exec(
                &ExecSpec {
                    python: Some(&exe),
                    env: Some(&env),
                    ..ExecSpec::new(&exe)
                },
                &payload,
            )
            .await
            .unwrap();
        assert_eq!(out.sent, payload.len());
        assert!(agent.known.is_empty());
        agent.ping().await.unwrap();
    }

    #[tokio::test]
    async fn put_writes_the_data_with_vanilla_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let path_s = path.to_str().unwrap();
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let mut agent = start().await;
        let r = agent.put(path_s, &data, Some(0o640), None).await.unwrap();
        assert_eq!(r.size, Some(data.len() as u64));
        let timing = r.timing.unwrap();
        assert!(timing.contains_key("receive"));
        assert_eq!(std::fs::read(&path).unwrap(), data);
        use rustix::fs::Mode;
        let mode = |p: &std::path::Path| Mode::from_raw_mode(rustix::fs::stat(p).unwrap().st_mode);
        let umask = rustix::process::umask(Mode::empty());
        rustix::process::umask(umask);
        assert_eq!(mode(&path), Mode::from_raw_mode(0o640) & !umask);
        let other = dir.path().join("other");
        agent
            .put(other.to_str().unwrap(), b"x", None, None)
            .await
            .unwrap();
        assert_eq!(mode(&other), Mode::from_raw_mode(0o666) & !umask);
    }

    #[tokio::test]
    async fn an_archive_put_creates_the_file_like_podman_cp() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let path_s = path.to_str().unwrap();
        let mut agent = start().await;
        let archive = Some(Archive {
            mtime: 1_577_934_246,
            default_group: false,
        });
        agent
            .put(path_s, b"data", Some(0o751), archive)
            .await
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        assert_eq!(meta.mode() & 0o7777, 0o751);
        assert_eq!(meta.gid(), rustix::process::getgid().as_raw());
        assert_eq!((meta.mtime(), meta.mtime_nsec()), (1_577_934_246, 0));
        assert_eq!((meta.atime(), meta.atime_nsec()), (1_577_934_246, 0));
        agent
            .put(path_s, b"other", Some(0o600), archive)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"other");
        let e = agent
            .put(dir.path().to_str().unwrap(), b"x", Some(0o600), archive)
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Remote { .. }), "{e:?}");
        agent.ping().await.unwrap();
    }

    #[tokio::test]
    async fn the_default_group_reaches_the_agent_in_its_hello() {
        let dir = tempfile::tempdir().unwrap();
        let archive = Some(Archive {
            mtime: 1,
            default_group: true,
        });
        let gid = rustix::process::getgid().as_raw();
        for default_gid in [None, Some(gid)] {
            let opts = AgentOptions {
                default_gid,
                ..AgentOptions::default()
            };
            let mut agent = Agent::spawn(&local("python3", AGENT_SOURCE), &opts, None)
                .await
                .unwrap();
            let path = dir.path().join(format!("{default_gid:?}"));
            let result = agent
                .put(path.to_str().unwrap(), b"x", Some(0o600), archive)
                .await;
            assert_eq!(result.is_ok(), default_gid.is_some(), "{result:?}");
            assert_eq!(path.exists(), default_gid.is_some());
        }
    }

    #[tokio::test]
    async fn put_writes_through_a_symlink_like_sftp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut agent = start().await;
        agent
            .put(link.to_str().unwrap(), b"new", None, None)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[tokio::test]
    async fn an_abandoned_call_leaves_the_agent_broken() {
        let mut agent = start().await;
        let spec = ExecSpec::new("sleep 5");
        let call = agent.exec(&spec, b"");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), call)
                .await
                .is_err()
        );
        assert!(agent.is_broken());
        assert!(matches!(
            agent.exec(&ExecSpec::new("true"), b"").await,
            Err(AgentError::Broken)
        ));
    }

    #[tokio::test]
    async fn operation_errors_keep_the_agent_usable() {
        let mut agent = start().await;
        let e = agent
            .put("relative/path", b"x", None, None)
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Remote { .. }), "{e}");
        let e = agent
            .put("/nonexistent/ansible-warm/x", b"x", None, None)
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Remote { .. }), "{e}");
        agent.ping().await.unwrap();
        assert_eq!(
            agent
                .exec(&ExecSpec::new("true"), b"")
                .await
                .unwrap()
                .result
                .rc,
            Some(0)
        );
    }

    #[tokio::test]
    async fn tampered_agent_source_is_refused_by_stage0() {
        let honest = stage0("python3", AGENT_SOURCE).unwrap();
        let mut tampered = AGENT_SOURCE.to_vec();
        if let Some(b) = tampered.iter_mut().rev().find(|b| **b == b'0') {
            *b = b'1';
        }
        let argv = vec!["sh".into(), "-c".into(), honest.into()];
        let e = Agent::spawn_with_source(&argv, &tampered, &AgentOptions::default(), None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("integrity check failed"), "{e}");
    }

    #[tokio::test]
    async fn missing_interpreter_is_a_bootstrap_failure() {
        let e = Agent::spawn(
            &local("/nonexistent/python3", AGENT_SOURCE),
            &AgentOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, AgentError::Bootstrap(_)), "{e}");
        assert!(e.to_string().contains("127"), "{e}");
    }

    #[tokio::test]
    async fn wrong_user_is_refused() {
        let opts = AgentOptions {
            expected_user: Some("definitely-not-this-user".into()),
            ..AgentOptions::default()
        };
        let e = Agent::spawn(&local("python3", AGENT_SOURCE), &opts, None)
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Handshake(_)), "{e}");
    }

    #[tokio::test]
    async fn agent_exits_on_eof() {
        let agent = start().await;
        let status = tokio::time::timeout(Duration::from_secs(5), agent.close())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }

    fn fake_agent(script: &str) -> Vec<OsString> {
        let code = format!(
            "import sys,struct;sys.stdin.buffer.read({});w=sys.stdout.buffer;{script};w.flush()",
            AGENT_SOURCE.len()
        );
        vec!["python3".into(), "-c".into(), code.into()]
    }

    #[tokio::test]
    async fn hostile_agent_with_oversized_frame_is_rejected() {
        let argv = fake_agent("w.write(struct.pack('>IBI',0xffffffff,1,0))");
        let e = Agent::spawn_with_source(&argv, AGENT_SOURCE, &AgentOptions::default(), None)
            .await
            .unwrap_err();
        assert!(
            matches!(e, AgentError::Frame(FrameError::TooLarge { .. })),
            "{e}"
        );
    }

    #[tokio::test]
    async fn hostile_agent_with_unknown_hello_fields_is_rejected() {
        let body = r#"{"proto":1,"agent_version":"0","python":"3","executable":"/x","platform":"linux","uid":0,"user":"root","pid":1,"dumpable":false,"capabilities":[],"evil":1}"#;
        let argv = fake_agent(&format!(
            "b=b'{body}';w.write(struct.pack('>IBI',len(b)+5,1,0)+b)"
        ));
        let e = Agent::spawn_with_source(&argv, AGENT_SOURCE, &AgentOptions::default(), None)
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Json(_)), "{e}");
    }

    #[tokio::test]
    async fn silent_agent_times_out() {
        let argv = vec!["sleep".into(), "10".into()];
        let opts = AgentOptions {
            hello_timeout: Duration::from_millis(300),
            ..AgentOptions::default()
        };
        let e = Agent::spawn_with_source(&argv, AGENT_SOURCE, &opts, None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("no answer"), "{e}");
    }

    const FAKE_SUDO: &str = r#"
printf '[sudo via ansible, key=k1] password:' >&2
IFS= read -r pw || exit 1
echo "$pw" >> "$2"
if [ "$pw" = good ]; then echo BECOME-SUCCESS-k1; eval "$1"; fi
case "$3" in
  silent) sleep 10 ;;
  reprompt) printf '[sudo via ansible, key=k1] password:' >&2; IFS= read -r pw; echo "$pw" >> "$2" ;;
  *) echo 'Sorry, try again.' >&2; printf '[sudo via ansible, key=k1] password:' >&2; IFS= read -r pw; echo "$pw" >> "$2" ;;
esac
exit 1
"#;

    const PROMPT: &str = "[sudo via ansible, key=k1] password:";

    fn sudo_client(password: Option<&str>) -> (BecomeTalk, tokio::task::JoinHandle<Vec<String>>) {
        let (output, mut questions): (OutputSink, _) = mpsc::channel(4);
        let (answer, answers) = mpsc::channel(1);
        let password = password.map(str::to_owned);
        let client = tokio::spawn(async move {
            let mut seen = (Vec::new(), Vec::new());
            let mut said = Vec::new();
            let mut answered = false;
            while let Some((kind, chunk)) = questions.recv().await {
                let stream = if kind == FrameType::Stdout {
                    &mut seen.0
                } else {
                    &mut seen.1
                };
                stream.extend_from_slice(&chunk);
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&seen.0),
                    String::from_utf8_lossy(&seen.1)
                );
                let prompts = text.matches(PROMPT).count();
                let reply = if text.contains("Sorry, try again.") || (answered && prompts > 1) {
                    serde_json::json!({"become": "incorrect"})
                } else if text.contains("sudo: a password is required") {
                    serde_json::json!({"become": "missing"})
                } else if text.lines().any(|l| l.trim() == "BECOME-SUCCESS-k1") {
                    serde_json::json!({"become": "success"})
                } else if prompts > 0 && !answered {
                    answered = true;
                    match &password {
                        Some(p) => serde_json::json!({"become": "password", "password": p}),
                        None => serde_json::json!({"become": "missing"}),
                    }
                } else {
                    serde_json::json!({"become": "wait"})
                };
                said.push(reply["become"].as_str().unwrap().to_owned());
                if answer
                    .send(Zeroizing::new(reply.to_string().into_bytes()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            said
        });
        let talk = BecomeTalk {
            success: "BECOME-SUCCESS-k1".into(),
            output,
            answers,
        };
        (talk, client)
    }

    fn become_talk() -> BecomeTalk {
        sudo_client(None).0
    }

    async fn fake_sudo(
        password: Option<&str>,
        variant: &str,
    ) -> (Result<Agent, AgentError>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("answers");
        std::fs::write(&log, b"").unwrap();
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            FAKE_SUDO.into(),
            "fake-sudo".into(),
            stage0("python3", AGENT_SOURCE).unwrap().into(),
            log.clone().into(),
            variant.into(),
        ];
        let opts = AgentOptions {
            hello_timeout: Duration::from_secs(5),
            ..AgentOptions::default()
        };
        let (talk, _client) = sudo_client(password);
        let r = Agent::spawn(&argv, &opts, Some(talk)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        (r, std::fs::read(&log).unwrap())
    }

    #[tokio::test]
    async fn become_stderr_closing_first_does_not_wait_for_the_timeout() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo 'sh: 1: sudo: not found' >&2; exec 2>&-; sleep 0.3; exit 127".into(),
        ];
        let opts = AgentOptions {
            hello_timeout: Duration::from_secs(10),
            ..AgentOptions::default()
        };
        let started = std::time::Instant::now();
        let (talk, _client) = sudo_client(Some("pw"));
        let e = Agent::spawn(&argv, &opts, Some(talk)).await.unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(matches!(e, AgentError::BecomeUnclear), "{e}");
    }

    #[tokio::test]
    async fn the_client_can_abandon_a_become_it_does_not_recognise() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo 'su: incorrect password' >&2; sleep 5".into(),
        ];
        let (output, mut questions): (OutputSink, _) = mpsc::channel(4);
        let (answer, answers) = mpsc::channel(1);
        let talk = BecomeTalk {
            success: "BECOME-SUCCESS-k1".into(),
            output,
            answers,
        };
        tokio::spawn(async move {
            while questions.recv().await.is_some() {
                let body = br#"{"become":"abandon"}"#.to_vec();
                if answer.send(Zeroizing::new(body)).await.is_err() {
                    break;
                }
            }
        });
        let started = std::time::Instant::now();
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(talk))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::BecomeUnclear), "{e}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn become_answers_the_prompt_once_and_starts_the_agent() {
        let (r, answers) = fake_sudo(Some("good"), "").await;
        let mut agent = r.unwrap();
        assert_eq!(answers, b"good\n");
        agent.ping().await.unwrap();
        assert_eq!(
            agent
                .exec(&ExecSpec::new("echo ok"), b"")
                .await
                .unwrap()
                .stdout,
            b"ok\n"
        );
    }

    #[tokio::test]
    async fn an_agent_flooding_its_stderr_is_dropped() {
        let mut agent = start_modified(
            "    def serve(self):\n",
            "    def serve(self):\n        import threading\n        threading.Thread(target=lambda: [os.write(2, b'x' * 65536) for _ in range(64)], daemon=True).start()\n",
        )
        .await;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !agent.is_broken() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(agent.is_broken());
        let e = agent.exec(&ExecSpec::new("true"), b"").await.unwrap_err();
        assert!(matches!(e, AgentError::Protocol(_)), "{e:?}");
    }

    #[tokio::test]
    async fn an_error_after_output_means_the_command_ran_and_the_agent_is_lost() {
        let mut agent = start_modified(
            "        self.ch.send_data(STDERR, request, err)\n",
            "        self.ch.send_data(STDERR, request, err)\n        raise OpError(\"late\")\n",
        )
        .await;
        let e = agent
            .exec(&ExecSpec::new("echo ran"), b"")
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Protocol(_)), "{e:?}");
        assert!(agent.is_broken());
    }

    #[tokio::test]
    async fn output_in_reply_to_a_put_is_refused_without_buffering_it() {
        let mut agent = start_modified(
            "    def op_put(self, request, header):\n",
            "    def op_put(self, request, header):\n        self.ch.send_data(STDOUT, request, b\"x\" * 4096)\n",
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let e = agent
            .put(path.to_str().unwrap(), b"data", None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, AgentError::Protocol(m) if m.contains("output exceeds")),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn tty_runs_after_a_password_prompt_start_with_the_newline_sudo_prints() {
        let (r, _) = fake_sudo(Some("good"), "").await;
        let mut agent = r.unwrap();
        let tty = agent
            .exec(
                &ExecSpec {
                    tty: Some(Tty { term: None }),
                    ..ExecSpec::new("echo ok")
                },
                b"",
            )
            .await
            .unwrap();
        assert_eq!(tty.stdout, b"\r\nok\r\n");
        let piped = agent.exec(&ExecSpec::new("echo ok"), b"").await.unwrap();
        assert_eq!(piped.stdout, b"ok\n");
        let (sink, mut queue): (OutputSink, _) = mpsc::channel(8);
        let silent = agent
            .exec_streaming(
                &ExecSpec {
                    tty: Some(Tty { term: None }),
                    ..ExecSpec::new("exit 3")
                },
                b"",
                Some(sink),
            )
            .await
            .unwrap();
        assert_eq!(silent.result.rc, Some(3));
        let (kind, data) = queue.recv().await.unwrap();
        assert_eq!((kind, data.as_slice()), (FrameType::Stdout, &b"\r\n"[..]));
        assert!(queue.recv().await.is_none());

        let mut plain = start().await;
        let tty = plain
            .exec(
                &ExecSpec {
                    tty: Some(Tty { term: None }),
                    ..ExecSpec::new("echo ok")
                },
                b"",
            )
            .await
            .unwrap();
        assert_eq!(tty.stdout, b"ok\r\n");
    }

    #[tokio::test]
    async fn wrong_become_password_is_tried_once_and_reported_as_incorrect() {
        let (r, answers) = fake_sudo(Some("bad"), "").await;
        assert!(matches!(r.unwrap_err(), AgentError::BecomeIncorrect));
        assert_eq!(answers, b"bad\n");
    }

    #[tokio::test]
    async fn second_prompt_without_fail_string_is_incorrect() {
        let (r, answers) = fake_sudo(Some("bad"), "reprompt").await;
        assert!(matches!(r.unwrap_err(), AgentError::BecomeIncorrect));
        assert_eq!(answers, b"bad\n");
    }

    #[tokio::test]
    async fn prompt_without_password_is_missing() {
        let (r, answers) = fake_sudo(None, "").await;
        assert!(matches!(r.unwrap_err(), AgentError::BecomeMissing));
        assert_eq!(answers, b"");
    }

    #[tokio::test]
    async fn missing_string_before_exit_is_reported_as_missing() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo 'sudo: a password is required' >&2; exit 1".into(),
        ];
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(become_talk()))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::BecomeMissing), "{e}");
    }

    #[tokio::test]
    async fn password_with_newline_is_never_sent() {
        let (r, answers) = fake_sudo(Some("good\nprint(1)"), "").await;
        assert!(r.unwrap_err().to_string().contains("newline"));
        assert_eq!(answers, b"");
    }

    #[tokio::test]
    async fn output_after_the_marker_is_refused() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "printf 'BECOME-SUCCESS-k1\\njunk\\n'; sleep 5".into(),
        ];
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(become_talk()))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Handshake(_)), "{e}");
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo BECOME-SUCCESS-k1; sleep 0.2; echo junk; sleep 1".into(),
        ];
        let r = Agent::spawn(&argv, &AgentOptions::default(), Some(become_talk())).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn the_marker_may_arrive_before_its_newline() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "printf BECOME-SUCCESS-k1; sleep 0.2; echo; eval \"$1\"".into(),
            "split".into(),
            stage0("python3", AGENT_SOURCE).unwrap().into(),
        ];
        let (talk, client) = sudo_client(None);
        let mut agent = Agent::spawn(&argv, &AgentOptions::default(), Some(talk))
            .await
            .unwrap();
        agent.ping().await.unwrap();
        assert_eq!(client.await.unwrap(), ["success"]);
    }

    #[tokio::test]
    async fn every_become_chunk_waits_for_its_answer() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo one >&2; sleep 0.2; echo two; sleep 0.2; echo BECOME-SUCCESS-k1; eval \"$1\""
                .into(),
            "chunks".into(),
            stage0("python3", AGENT_SOURCE).unwrap().into(),
        ];
        let (talk, client) = sudo_client(None);
        let agent = Agent::spawn(&argv, &AgentOptions::default(), Some(talk)).await;
        assert!(agent.is_ok());
        assert_eq!(client.await.unwrap(), ["wait", "wait", "success"]);
    }

    #[tokio::test]
    async fn a_client_leaving_during_become_ends_the_launch() {
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            format!("printf '{PROMPT}' >&2; sleep 10").into(),
        ];
        let (output, mut questions): (OutputSink, _) = mpsc::channel(4);
        let (answer, answers) = mpsc::channel(1);
        let talk = BecomeTalk {
            success: "BECOME-SUCCESS-k1".into(),
            output,
            answers,
        };
        tokio::spawn(async move {
            questions.recv().await;
            drop(answer);
        });
        let started = std::time::Instant::now();
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(talk))
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(e.to_string().contains("client left"), "{e}");
    }

    #[tokio::test]
    async fn a_second_password_answer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("answers");
        std::fs::write(&log, b"").unwrap();
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            FAKE_SUDO.into(),
            "fake-sudo".into(),
            "true".into(),
            log.clone().into(),
            "reprompt".into(),
        ];
        let (output, mut questions): (OutputSink, _) = mpsc::channel(4);
        let (answer, answers) = mpsc::channel(1);
        let talk = BecomeTalk {
            success: "BECOME-SUCCESS-k1".into(),
            output,
            answers,
        };
        tokio::spawn(async move {
            while questions.recv().await.is_some() {
                let body = br#"{"become":"password","password":"bad"}"#.to_vec();
                if answer.send(Zeroizing::new(body)).await.is_err() {
                    break;
                }
            }
        });
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(talk))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Protocol(_)), "{e}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(std::fs::read(&log).unwrap(), b"bad\n");
    }
}
