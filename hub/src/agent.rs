use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::dedup;
use crate::frame::{self, FrameError, FrameType, Limits};
use crate::json::{self, JsonError};
use crate::secret::Secret;
use crate::{log_debug, log_info};

pub const AGENT_SOURCE: &[u8] = include_bytes!("../../agent/ansible_warm_agent.py");
pub const PROTO: u32 = 1;
const EXIT_INTEGRITY: i32 = 97;
const EXIT_SSH: i32 = 255;
const MAX_OUTPUT: usize = 512 * 1024 * 1024;
const STDERR_TAIL: usize = 4096;
const STDERR_BUDGET: usize = 1 << 20;
const BECOME_OUTPUT: usize = 64 * 1024;
const WRITE_BUFFER: usize = 2 * 1024 * 1024;
const KNOWN_CAPABILITIES: &[&str] = &["exec", "put", "dedup", "script"];

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn elapsed_ms(started: std::time::Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 10_000.0).round() / 10.0
}

pub fn agent_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| sha256_hex(AGENT_SOURCE))
}

pub fn valid_interpreter(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && !path.starts_with('-')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
}

pub fn stage0(interpreter: &str, source: &[u8]) -> Result<String, AgentError> {
    if !valid_interpreter(interpreter) {
        return Err(AgentError::Bootstrap(format!(
            "invalid interpreter path {interpreter:?}"
        )));
    }
    let n = source.len();
    let hash = sha256_hex(source);
    let code = format!(
        "import sys,hashlib;d=sys.stdin.buffer.read({n});\
         (len(d)=={n} and hashlib.sha256(d).hexdigest()==\"{hash}\") or sys.exit({EXIT_INTEGRITY});\
         exec(compile(d,\"ansible-warm-agent\",\"exec\"),{{\"__name__\":\"ansible_warm_agent\"}})"
    );
    Ok(format!("{interpreter} -c '{code}'"))
}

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

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AgentHello {
    pub proto: u32,
    pub agent_version: String,
    pub python: String,
    pub executable: String,
    pub platform: String,
    pub uid: u32,
    pub user: String,
    pub pid: u32,
    pub dumpable: bool,
    pub capabilities: Vec<String>,
}

#[derive(Serialize, Debug)]
struct HubToAgentHello<'a> {
    proto: u32,
    agent_sha256: &'a str,
    limits: WireLimits,
    audit: bool,
}

#[derive(Serialize, Debug)]
struct WireLimits {
    json: u32,
    data: u32,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentResult {
    pub rc: Option<i32>,
    pub mode: Option<String>,
    pub reason: Option<String>,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub timing: Option<BTreeMap<String, f64>>,
}

const TIMING_ENTRIES: usize = 8;
const MAX_REASON: usize = 512;

fn plain_text(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}
const TIMING_NAME: usize = 24;

fn clean_result(mut result: AgentResult) -> AgentResult {
    result.mode = result.mode.take().filter(|m| plain_text(m, TIMING_NAME));
    result.reason = result.reason.take().filter(|r| plain_text(r, MAX_REASON));
    result.timing = result
        .timing
        .take()
        .map(clean_timing)
        .filter(|t| !t.is_empty());
    result
}

fn clean_timing(timing: BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    timing
        .into_iter()
        .filter(|(name, ms)| {
            !name.is_empty()
                && name.len() <= TIMING_NAME
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                && ms.is_finite()
                && (0.0..=86_400_000.0).contains(ms)
        })
        .take(TIMING_ENTRIES)
        .collect()
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RemoteError {
    code: String,
    message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ExecSpec<'a> {
    pub cmd: &'a str,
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

impl<'a> ExecSpec<'a> {
    pub fn new(cmd: &'a str) -> Self {
        Self {
            cmd,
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
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self {
            expected_user: None,
            audit: false,
            hello_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Become {
    pub success: String,
    pub prompt: Option<String>,
    pub fail: Vec<String>,
    pub missing: Vec<String>,
    pub password: Option<Secret>,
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
        become_: Option<&Become>,
    ) -> Result<Self, AgentError> {
        Self::spawn_with_source(argv, AGENT_SOURCE, opts, become_).await
    }

    pub(crate) async fn spawn_with_source(
        argv: &[OsString],
        source: &[u8],
        opts: &AgentOptions,
        become_: Option<&Become>,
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
        become_: Option<&Become>,
    ) -> Result<AgentHello, AgentError> {
        let stderr_rx = self.stderr_rx.take();
        if let (Some(b), Some(mut rx)) = (become_, stderr_rx) {
            self.become_handshake(b, &mut rx).await?;
        }
        let hello = json::encode(&HubToAgentHello {
            proto: PROTO,
            agent_sha256: &sha256_hex(source),
            limits: WireLimits {
                json: self.limits.json,
                data: self.limits.data,
            },
            audit: opts.audit,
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
        if hello.proto != PROTO {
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
        b: &Become,
        stderr: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), AgentError> {
        if b.password
            .as_ref()
            .is_some_and(|p| p.expose().contains(&b'\n'))
        {
            return Err(AgentError::Bootstrap(
                "become password contains a newline".into(),
            ));
        }
        let mut st = BecomeState::default();
        let mut buf = [0u8; 4096];
        let mut stderr_open = true;
        loop {
            tokio::select! {
                n = self.reader.read(&mut buf) => {
                    let n = n.map_err(FrameError::from)?;
                    let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                        while let Ok(Some(chunk)) =
                            tokio::time::timeout(Duration::from_millis(500), stderr.recv()).await
                        {
                            st.push_err(&chunk)?;
                        }
                        st.check_failures(b, st.out.len())?;
                        return Err(AgentError::Bootstrap("connection closed during become".into()));
                    };
                    st.push_out(chunk)?;
                }
                chunk = stderr.recv(), if stderr_open => match chunk {
                    Some(chunk) => st.push_err(&chunk)?,
                    None => stderr_open = false,
                },
            }
            match st.step(b)? {
                Step::Wait => {}
                Step::Done => return Ok(()),
                Step::Answer => {
                    let Some(password) = &b.password else {
                        return Err(AgentError::BecomeMissing);
                    };
                    let mut line = Zeroizing::new(Vec::with_capacity(password.expose().len() + 1));
                    line.extend_from_slice(password.expose());
                    line.push(b'\n');
                    self.writer.flush().await.map_err(FrameError::from)?;
                    let raw = self.writer.get_mut();
                    raw.write_all(&line).await.map_err(FrameError::from)?;
                    raw.flush().await.map_err(FrameError::from)?;
                    self.prompted = true;
                }
            }
        }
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
            let chunk = usize::try_from(self.limits.data).unwrap_or(usize::MAX);
            for part in data.chunks(chunk) {
                frame::queue_frame(&mut self.writer, FrameType::Stdin, id, part, &self.limits)
                    .await?;
            }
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
            out.received += f.body.len() + 9;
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
            python,
            script,
            executable,
            env,
            tty,
        } = *spec;
        let (python, script, env) =
            if script.is_some() && !self.hello.capabilities.iter().any(|c| c == "script") {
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
        if let (Some(script), Some(h)) = (script, header.as_object_mut()) {
            h.insert("script".into(), script.into());
        }
        if python.is_some()
            && script.is_none()
            && self.hello.capabilities.iter().any(|c| c == "dedup")
        {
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
                    Err(AgentError::Remote { code, message }) if code == "dedup_mismatch" => {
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

    fn fits_json_frame(&self, header: &serde_json::Value) -> bool {
        json::encode(header)
            .is_ok_and(|body| u32::try_from(body.len()).is_ok_and(|len| len <= self.limits.json))
    }

    pub async fn put(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> Result<AgentResult, AgentError> {
        let header = serde_json::json!({ "op": "put", "path": path, "mode": mode });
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

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Wait,
    Answer,
    Done,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PromptScan {
    #[default]
    LineStart,
    Matching(usize),
    Elsewhere,
}

impl PromptScan {
    fn feed(&mut self, bytes: &[u8], prompt: &[u8]) -> bool {
        for &c in bytes {
            if c == b'\n' {
                *self = Self::LineStart;
                continue;
            }
            let k = match *self {
                Self::LineStart if c.is_ascii_whitespace() => continue,
                Self::LineStart => 0,
                Self::Matching(k) => k,
                Self::Elsewhere => continue,
            };
            *self = if prompt.get(k) == Some(&c) {
                Self::Matching(k + 1)
            } else {
                Self::Elsewhere
            };
            if *self == Self::Matching(prompt.len()) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default)]
struct BecomeState {
    out: Vec<u8>,
    err: Vec<u8>,
    line_start: usize,
    lines_seen: usize,
    out_checked: usize,
    err_checked: usize,
    prompt_out: (usize, PromptScan),
    prompt_err: (usize, PromptScan),
    answered: bool,
}

impl BecomeState {
    fn push_out(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.out, chunk)
    }

    fn push_err(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.err, chunk)
    }

    fn check_failures(&mut self, b: &Become, out_end: usize) -> Result<(), AgentError> {
        let (out_from, err_from) = (self.out_checked, self.err_checked);
        self.out_checked = out_end;
        self.err_checked = self.err.len();
        let out = self.out.get(..out_end).unwrap_or_default();
        let seen = |needles: &[String]| {
            needles.iter().filter(|n| !n.is_empty()).any(|n| {
                let n = n.as_bytes();
                contains_from(&self.err, err_from, n) || contains_from(out, out_from, n)
            })
        };
        if seen(&b.fail) {
            return Err(AgentError::BecomeIncorrect);
        }
        if seen(&b.missing) {
            return Err(AgentError::BecomeMissing);
        }
        Ok(())
    }

    fn step(&mut self, b: &Become) -> Result<Step, AgentError> {
        let marker = b.success.as_bytes();
        while let Some(i) = self
            .out
            .get(self.lines_seen..)
            .and_then(|new| new.iter().position(|c| *c == b'\n'))
        {
            let end = self.lines_seen + i + 1;
            let line = self.out.get(self.line_start..end).unwrap_or_default();
            if !marker.is_empty() && line.trim_ascii() == marker {
                self.check_failures(b, self.line_start)?;
                return if self.out.len() == end {
                    Ok(Step::Done)
                } else {
                    Err(AgentError::Handshake(
                        "unexpected output after the become marker".into(),
                    ))
                };
            }
            self.line_start = end;
            self.lines_seen = end;
        }
        self.lines_seen = self.out.len();
        self.check_failures(b, self.out.len())?;
        let Some(prompt) = b.prompt.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
            return Ok(Step::Wait);
        };
        let mut prompted = false;
        for (buf, (pos, scan)) in [
            (&self.err, &mut self.prompt_err),
            (&self.out, &mut self.prompt_out),
        ] {
            prompted |= scan.feed(buf.get(*pos..).unwrap_or_default(), prompt.as_bytes());
            *pos = buf.len();
        }
        if !prompted {
            return Ok(Step::Wait);
        }
        if self.answered {
            return Err(AgentError::BecomeIncorrect);
        }
        self.answered = true;
        self.prompt_err.1 = PromptScan::LineStart;
        self.prompt_out.1 = PromptScan::LineStart;
        Ok(Step::Answer)
    }
}

fn push_limited(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), AgentError> {
    if buf.len() + chunk.len() > BECOME_OUTPUT {
        return Err(AgentError::Handshake(
            "too much output during become".into(),
        ));
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

fn contains_from(haystack: &[u8], from: usize, needle: &[u8]) -> bool {
    let start = from.saturating_sub(needle.len().saturating_sub(1));
    !needle.is_empty()
        && haystack
            .get(start..)
            .is_some_and(|h| h.windows(needle.len()).any(|w| w == needle))
}

fn placeholder_hello() -> AgentHello {
    AgentHello {
        proto: 0,
        agent_version: String::new(),
        python: String::new(),
        executable: String::new(),
        platform: String::new(),
        uid: 0,
        user: String::new(),
        pid: 0,
        dumpable: true,
        capabilities: Vec::new(),
    }
}

fn describe(status: ExitStatus) -> String {
    match status.code() {
        Some(127) => "status 127 (command not found)".into(),
        Some(code) => format!("status {code}"),
        None => "a signal".into(),
    }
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
    use super::{AgentHello, AgentResult, Become, BecomeState, RemoteError, Step, clean_result};
    use crate::json;

    pub const MAX_REASON: usize = super::MAX_REASON;
    pub const TIMING_ENTRIES: usize = super::TIMING_ENTRIES;
    pub const TIMING_NAME: usize = super::TIMING_NAME;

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

    #[derive(Debug, PartialEq, Eq)]
    pub enum Event {
        Wait,
        Answer,
        Done,
        Failed,
    }

    #[derive(Debug)]
    pub struct BecomeDriver {
        state: BecomeState,
        become_: Become,
    }

    impl BecomeDriver {
        pub fn new(
            success: String,
            prompt: Option<String>,
            fail: Vec<String>,
            missing: Vec<String>,
        ) -> Self {
            Self {
                state: BecomeState::default(),
                become_: Become {
                    success,
                    prompt,
                    fail,
                    missing,
                    password: None,
                },
            }
        }

        pub fn push(&mut self, to_stderr: bool, chunk: &[u8]) -> Event {
            let pushed = if to_stderr {
                self.state.push_err(chunk)
            } else {
                self.state.push_out(chunk)
            };
            if pushed.is_err() {
                return Event::Failed;
            }
            match self.state.step(&self.become_) {
                Ok(Step::Wait) => Event::Wait,
                Ok(Step::Answer) => Event::Answer,
                Ok(Step::Done) => Event::Done,
                Err(_) => Event::Failed,
            }
        }

        pub fn stdout(&self) -> &[u8] {
            &self.state.out
        }

        pub fn stderr(&self) -> &[u8] {
            &self.state.err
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
        assert_eq!(agent.hello.proto, PROTO);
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
        let r = agent.put(path_s, &data, Some(0o640)).await.unwrap();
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
            .put(other.to_str().unwrap(), b"x", None)
            .await
            .unwrap();
        assert_eq!(mode(&other), Mode::from_raw_mode(0o666) & !umask);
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
            .put(link.to_str().unwrap(), b"new", None)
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
        let e = agent.put("relative/path", b"x", None).await.unwrap_err();
        assert!(matches!(e, AgentError::Remote { .. }), "{e}");
        let e = agent
            .put("/nonexistent/ansible-warm/x", b"x", None)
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

    fn become_spec(password: Option<&str>) -> Become {
        Become {
            success: "BECOME-SUCCESS-k1".into(),
            prompt: Some("[sudo via ansible, key=k1] password:".into()),
            fail: vec!["Sorry, try again.".into()],
            missing: vec!["sudo: a password is required".into()],
            password: password.map(|p| serde_json::from_value(serde_json::json!(p)).unwrap()),
        }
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
        let r = Agent::spawn(&argv, &opts, Some(&become_spec(password))).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        (r, std::fs::read(&log).unwrap())
    }

    fn feed(st: &mut BecomeState, b: &Become, out: &[u8], err: &[u8]) -> Result<Step, AgentError> {
        let mut step = Ok(Step::Wait);
        for c in out {
            st.push_out(std::slice::from_ref(c))?;
            step = st.step(b);
            if !matches!(step, Ok(Step::Wait)) {
                return step;
            }
        }
        for c in err {
            st.push_err(std::slice::from_ref(c))?;
            step = st.step(b);
            if !matches!(step, Ok(Step::Wait)) {
                return step;
            }
        }
        step
    }

    #[test]
    fn become_output_is_matched_byte_by_byte_like_whole_lines() {
        let b = become_spec(Some("pw"));
        let cases: &[(&[u8], &[u8], &str)] = &[
            (b"", b"  [sudo via ansible, key=k1] password:", "Ok(Answer)"),
            (
                b"",
                b"motd [sudo via ansible, key=k1] password:",
                "Ok(Wait)",
            ),
            (b"noise\nBECOME-SUCCESS-k1\n", b"", "Ok(Done)"),
            (b"xBECOME-SUCCESS-k1\n", b"", "Ok(Wait)"),
            (b"", b"sudo: a password is required\n", "Err(BecomeMissing)"),
            (b"Sorry, try again.", b"", "Err(BecomeIncorrect)"),
        ];
        for (out, err, expected) in cases {
            let got = format!("{:?}", feed(&mut BecomeState::default(), &b, out, err));
            assert!(got.starts_with(expected), "{got} for {out:?} {err:?}");
        }
        let mut st = BecomeState::default();
        st.push_out(b"BECOME-SUCCESS-k1\nextra").unwrap();
        assert!(matches!(st.step(&b), Err(AgentError::Handshake(_))));
        let mut st = BecomeState::default();
        st.push_out(b"Sorry, try again.\nBECOME-SUCCESS-k1\n")
            .unwrap();
        assert!(matches!(st.step(&b), Err(AgentError::BecomeIncorrect)));
        let mut st = BecomeState::default();
        assert_eq!(
            feed(&mut st, &b, b"", b"[sudo via ansible, key=k1] password:").unwrap(),
            Step::Answer
        );
        assert!(matches!(
            feed(&mut st, &b, b"", b"\n[sudo via ansible, key=k1] password:"),
            Err(AgentError::BecomeIncorrect)
        ));
    }

    #[test]
    fn dripped_become_output_takes_linear_time() {
        let b = become_spec(None);
        let mut st = BecomeState::default();
        let started = std::time::Instant::now();
        for i in 0..BECOME_OUTPUT / 2 {
            let c = if i % 4000 == 3999 { b'\n' } else { b'x' };
            st.push_out(&[c]).unwrap();
            st.push_err(&[c]).unwrap();
            assert_eq!(st.step(&b).unwrap(), Step::Wait);
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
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
        let e = Agent::spawn(&argv, &opts, Some(&become_spec(Some("pw"))))
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(e.to_string().contains("sudo: not found"), "{e}");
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
            .put(path.to_str().unwrap(), b"data", None)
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
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(&become_spec(None)))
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
        let e = Agent::spawn(&argv, &AgentOptions::default(), Some(&become_spec(None)))
            .await
            .unwrap_err();
        assert!(matches!(e, AgentError::Handshake(_)), "{e}");
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            "echo BECOME-SUCCESS-k1; sleep 0.2; echo junk; sleep 1".into(),
        ];
        let r = Agent::spawn(&argv, &AgentOptions::default(), Some(&become_spec(None))).await;
        assert!(r.is_err());
    }

    #[test]
    fn marker_must_be_a_whole_line() {
        let b = become_spec(None);
        let mut st = BecomeState::default();
        st.push_out(b"xBECOME-SUCCESS-k1\n").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Wait);
        let mut st = BecomeState::default();
        st.push_out(b"motd\nBECOME-SUCCESS-k1").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Wait);
        st.push_out(b"\r\n").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Done);
    }

    #[test]
    fn become_debug_output_hides_the_password() {
        let shown = format!("{:?}", become_spec(Some("hunter2")));
        assert!(!shown.contains("hunter2"));
    }
}
