use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::frame::{self, FrameError, FrameReader, FrameType, Limits};
use crate::json::{self, JsonError};
use crate::messages::{CLIENT_PROTO, ClientHello, ErrorBody, ErrorCode, HubHello};
use crate::router::{ClientRequest, Hub, MAX_STDIN, Reply};
use crate::{log_debug, log_error, log_info};

#[derive(Debug, Clone)]
pub struct Config {
    pub limits: Limits,
    pub idle_timeout: Duration,
    pub uid: u32,
}

#[derive(Debug)]
struct Activity {
    state: Mutex<(usize, Instant)>,
}

impl Activity {
    fn new() -> Self {
        Self {
            state: Mutex::new((0, Instant::now())),
        }
    }

    fn update(&self, delta: isize) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.0 = s.0.saturating_add_signed(delta);
        s.1 = Instant::now();
    }

    fn idle_longer_than(&self, limit: Duration) -> bool {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !limit.is_zero() && s.0 == 0 && s.1.elapsed() >= limit
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    Shutdown,
    Idle,
}

const AGENT_SWEEP: Duration = Duration::from_secs(10);

pub fn authorized(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

pub async fn serve_with(
    listener: UnixListener,
    cfg: Config,
    hub: Arc<Hub>,
    shutdown: impl Future<Output = ()>,
) -> Stop {
    let cfg = Arc::new(cfg);
    let activity = Arc::new(Activity::new());
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut swept = tokio::time::Instant::now();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => return Stop::Shutdown,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let peer = stream.peer_cred().map(|c| c.uid());
                    match peer {
                        Ok(uid) if authorized(uid, cfg.uid) => {}
                        Ok(uid) => {
                            log_error!("refused connection from uid {uid}");
                            continue;
                        }
                        Err(e) => {
                            log_error!("refused connection, peer credentials unavailable: {e}");
                            continue;
                        }
                    }
                    activity.update(1);
                    let cfg = Arc::clone(&cfg);
                    let activity = Arc::clone(&activity);
                    let hub = Arc::clone(&hub);
                    tokio::spawn(async move {
                        if let Err(e) = handle(stream, &cfg, &hub).await {
                            log_info!("client connection closed: {e}");
                        }
                        activity.update(-1);
                    });
                }
                Err(e) => {
                    log_error!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = tick.tick() => {
                if swept.elapsed() >= AGENT_SWEEP {
                    hub.close_expired_agents();
                    swept = tokio::time::Instant::now();
                }
                if activity.idle_longer_than(cfg.idle_timeout) {
                    return Stop::Idle;
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum ConnError {
    Frame(FrameError),
    Json(JsonError),
    Protocol(&'static str),
    Unsupported,
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "{e}"),
            Self::Json(e) => write!(f, "{e}"),
            Self::Protocol(m) => f.write_str(m),
            Self::Unsupported => f.write_str("unsupported protocol version"),
        }
    }
}

impl From<FrameError> for ConnError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<JsonError> for ConnError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

async fn handle(stream: UnixStream, cfg: &Config, hub: &Hub) -> Result<(), ConnError> {
    let (mut reader, mut writer) = stream.into_split();
    let result = session(&mut reader, &mut writer, cfg, hub).await;
    if let Err(e) = &result {
        let code = match e {
            ConnError::Unsupported => ErrorCode::Unsupported,
            _ => ErrorCode::Protocol,
        };
        let _ = send_error(&mut writer, 0, code, &e.to_string(), &cfg.limits).await;
    }
    result
}

async fn send_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: u32,
    code: ErrorCode,
    message: &str,
    limits: &Limits,
) -> Result<(), ConnError> {
    let body = json::encode(&ErrorBody {
        code,
        message: message.to_owned(),
    })?;
    frame::write_frame(writer, FrameType::Error, request, &body, limits).await?;
    Ok(())
}

async fn session<R, W>(
    reader: &mut R,
    writer: &mut W,
    cfg: &Config,
    hub: &Hub,
) -> Result<(), ConnError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let limits = &cfg.limits;
    let mut frames = FrameReader::new(reader);
    let Some(first) = frames.next(limits).await? else {
        return Ok(());
    };
    if first.kind != FrameType::Hello {
        return Err(ConnError::Protocol("first frame must be HELLO"));
    }
    let hello: ClientHello = json::parse(&first.body)?;
    if hello.proto != CLIENT_PROTO {
        return Err(ConnError::Unsupported);
    }
    log_debug!("client {} {} connected", hello.client, hello.version);
    let reply = json::encode(&HubHello::new(limits, hub.become_salt()))?;
    frame::write_frame(writer, FrameType::Hello, 0, &reply, limits).await?;

    let mut late = (0, 0);
    while let Some(f) = frames.next(limits).await? {
        match f.kind {
            FrameType::Ping => frame::write_frame(writer, FrameType::Pong, 0, &[], limits).await?,
            FrameType::Request => {
                let request: ClientRequest = match json::parse(&f.body) {
                    Ok(r) => r,
                    Err(e) => {
                        let message = format!("invalid request: {e}");
                        send_error(
                            writer,
                            f.request,
                            ErrorCode::InvalidRequest,
                            &message,
                            limits,
                        )
                        .await?;
                        return Ok(());
                    }
                };
                let stdin = if request.takes_stdin() {
                    collect_stdin(&mut frames, f.request, limits).await?
                } else {
                    Zeroizing::new(Vec::new())
                };
                let converses = request.converses();
                let (output, mut queued) = mpsc::channel(OUTPUT_QUEUE);
                let (answer, answers) = mpsc::channel(1);
                let mut questions = 0usize;
                let reply = {
                    let work =
                        hub.handle_streaming(request, &stdin, output, converses.then_some(answers));
                    tokio::pin!(work);
                    loop {
                        tokio::select! {
                            reply = &mut work => break reply,
                            Some((kind, data)) = queued.recv() => {
                                frame::write_frame(writer, kind, f.request, &data, limits).await?;
                                questions += usize::from(converses);
                            }
                            incoming = frames.next(limits) => match incoming? {
                                None => {
                                    log_debug!("client left during request {}", f.request);
                                    return Ok(());
                                }
                                Some(a) if converses
                                    && a.kind == FrameType::Stdin
                                    && a.request == f.request
                                    && questions > 0 =>
                                {
                                    questions -= 1;
                                    if let Err(mpsc::error::TrySendError::Full(_)) =
                                        answer.try_send(a.body)
                                    {
                                        return Err(ConnError::Protocol(
                                            "become answer not expected",
                                        ));
                                    }
                                }
                                Some(_) => {
                                    return Err(ConnError::Protocol(
                                        "frame sent during a running request",
                                    ));
                                }
                            }
                        }
                    }
                };
                while let Some((kind, data)) = queued.recv().await {
                    frame::write_frame(writer, kind, f.request, &data, limits).await?;
                    questions += usize::from(converses);
                }
                late = (f.request, questions);
                drop(stdin);
                send_reply(writer, f.request, reply, limits).await?;
            }
            FrameType::Stdin if f.request == late.0 && late.1 > 0 => late.1 -= 1,
            FrameType::Hello => return Err(ConnError::Protocol("HELLO sent twice")),
            FrameType::Stdin | FrameType::StdinEnd => {
                return Err(ConnError::Protocol("frame for an unknown request"));
            }
            FrameType::Stdout
            | FrameType::Stderr
            | FrameType::Result
            | FrameType::Error
            | FrameType::Pong => {
                return Err(ConnError::Protocol("frame type not allowed from a client"));
            }
        }
    }
    Ok(())
}

const OUTPUT_QUEUE: usize = 4;

async fn collect_stdin<R: AsyncRead + Unpin>(
    frames: &mut FrameReader<R>,
    request: u32,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, ConnError> {
    let mut data = Zeroizing::new(Vec::new());
    loop {
        let f = frames
            .next(limits)
            .await?
            .ok_or(ConnError::Protocol("connection closed during stdin"))?;
        if f.request != request {
            return Err(ConnError::Protocol(
                "frame for another request during stdin",
            ));
        }
        match f.kind {
            FrameType::Stdin => {
                let needed = data.len() + f.body.len();
                if needed > MAX_STDIN {
                    return Err(ConnError::Protocol("stdin exceeds the limit"));
                }
                if needed > data.capacity() {
                    let mut grown = Zeroizing::new(Vec::with_capacity(
                        needed.max(data.capacity() * 2).min(MAX_STDIN),
                    ));
                    grown.extend_from_slice(&data);
                    data = grown;
                }
                data.extend_from_slice(&f.body);
            }
            FrameType::StdinEnd => return Ok(data),
            _ => return Err(ConnError::Protocol("expected STDIN or STDIN_END")),
        }
    }
}

async fn send_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: u32,
    reply: Reply,
    limits: &Limits,
) -> Result<(), ConnError> {
    match reply {
        Reply::Done {
            result,
            stdout,
            stderr,
        } => {
            frame::queue_chunks(writer, FrameType::Stdout, request, &stdout, limits).await?;
            frame::queue_chunks(writer, FrameType::Stderr, request, &stderr, limits).await?;
            let body = json::encode(&result)?;
            frame::write_frame(writer, FrameType::Result, request, &body, limits).await?;
            Ok(())
        }
        Reply::Failed { code, message } => {
            send_error(writer, request, code, &message, limits).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_client_leaving_mid_request_ends_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        crate::util::write_script(&ssh, "#!/bin/sh\nsleep 30\n");
        let hub = Hub::with_ssh(ssh.into_os_string());
        let cfg = Config {
            limits: Limits::default(),
            idle_timeout: Duration::from_secs(60),
            uid: 0,
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let limits = cfg.limits;
        let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
        let driver = async move {
            let hello = format!(r#"{{"proto":{CLIENT_PROTO},"client":"test","version":"0"}}"#);
            frame::write_frame(
                &mut client_w,
                FrameType::Hello,
                0,
                hello.as_bytes(),
                &limits,
            )
            .await
            .unwrap();
            frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            let launch = br#"{"op":"launch","target":{"via":{"ssh":{"control_path":"/tmp/cp","host":"h"}},"become_user":null,"become_key":null,"audit":false},"command":"python3","become":null,"expected_user":null,"timeout":10}"#;
            frame::write_frame(&mut client_w, FrameType::Request, 1, launch, &limits)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(client_w);
            drop(client_r);
        };
        let started = Instant::now();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(session, driver)
        })
        .await
        .unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    const BECOME_TARGET: &str = r#"{"via":{"ssh":{"control_path":"/tmp/cp","host":"h"}},"become_user":"root","become_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;

    fn become_launch(command: &str, timeout: u64) -> String {
        format!(
            r#"{{"op":"launch","target":{BECOME_TARGET},"command":{},"become":{{"success":"BECOME-SUCCESS-t"}},"expected_user":null,"timeout":{timeout}}}"#,
            serde_json::json!(command)
        )
    }

    async fn answer<W: AsyncWrite + Unpin>(w: &mut W, id: u32, body: serde_json::Value) {
        frame::write_frame(
            w,
            FrameType::Stdin,
            id,
            body.to_string().as_bytes(),
            &Limits::default(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_become_launch_asks_the_client_and_runs_as_the_launched_agent() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let cfg = test_config();
        let stage0 = crate::agent::stage0("python3", crate::agent::AGENT_SOURCE).unwrap();
        let command = format!(
            "printf 'Password: ' >&2; IFS= read -r pw; [ \"$pw\" = good ] || exit 1; echo BECOME-SUCCESS-t; {stage0}"
        );
        let (client, server) = tokio::io::duplex(1 << 20);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
        let driver = async move {
            let limits = Limits::default();
            hello(&mut client_r, &mut client_w).await;
            request(&mut client_w, 1, &become_launch(&command, 10), false).await;
            let mut said = Vec::new();
            let reply = loop {
                let f = frame::read_frame(&mut client_r, &limits)
                    .await
                    .unwrap()
                    .unwrap();
                let reply = match f.kind {
                    FrameType::Stderr if f.body.starts_with(b"Password") => {
                        serde_json::json!({"become": "password", "password": "good"})
                    }
                    FrameType::Stdout if f.body.starts_with(b"BECOME-SUCCESS-t") => {
                        serde_json::json!({"become": "success"})
                    }
                    FrameType::Stdout | FrameType::Stderr => serde_json::json!({"become": "wait"}),
                    _ => break f,
                };
                said.push(reply["become"].as_str().unwrap().to_owned());
                answer(&mut client_w, 1, reply).await;
            };
            assert_eq!(
                reply.kind,
                FrameType::Result,
                "{:?}",
                String::from_utf8_lossy(&reply.body)
            );
            assert_eq!(said, ["password", "success"]);
            let run = format!(r#"{{"op":"exec","target":{BECOME_TARGET},"cmd":"echo warm"}}"#);
            request(&mut client_w, 2, &run, true).await;
            let out = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (out.kind, out.body.as_slice()),
                (FrameType::Stdout, &b"warm\n"[..])
            );
            drop(client_w);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(session, driver)
        })
        .await
        .unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn an_answer_nobody_asked_for_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let unasked = session_error(
            &hub,
            vec![
                (
                    FrameType::Request,
                    1,
                    become_launch("sleep 5", 10).into_bytes(),
                ),
                (FrameType::Stdin, 1, br#"{"become":"wait"}"#.to_vec()),
            ],
            Duration::from_millis(200),
        )
        .await;
        assert!(
            unasked.contains("frame sent during a running request"),
            "{unasked}"
        );
    }

    #[tokio::test]
    async fn an_answer_arriving_after_the_launch_gave_up_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let cfg = test_config();
        let (client, server) = tokio::io::duplex(1 << 20);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
        let driver = async move {
            let limits = Limits::default();
            hello(&mut client_r, &mut client_w).await;
            let command = "printf 'Password: ' >&2; sleep 10";
            request(&mut client_w, 1, &become_launch(command, 1), false).await;
            let asked = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(asked.kind, FrameType::Stderr);
            tokio::time::sleep(Duration::from_millis(1500)).await;
            answer(&mut client_w, 1, serde_json::json!({"become": "wait"})).await;
            let gave_up = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(gave_up.kind, FrameType::Error);
            frame::write_frame(&mut client_w, FrameType::Ping, 0, &[], &limits)
                .await
                .unwrap();
            let pong = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(pong.kind, FrameType::Pong);
            drop(client_w);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(session, driver)
        })
        .await
        .unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    fn local_hub(dir: &std::path::Path) -> Hub {
        let ssh = dir.join("ssh");
        crate::util::write_script(
            &ssh,
            "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nfor a; do last=$a; done\nexec sh -c \"$last\"\n",
        );
        Hub::with_ssh(ssh.into_os_string())
    }

    fn test_config() -> Config {
        Config {
            limits: Limits::default(),
            idle_timeout: Duration::from_secs(60),
            uid: 0,
        }
    }

    const TARGET: &str = r#"{"via":{"ssh":{"control_path":"/tmp/cp","host":"h"}},"become_user":null,"become_key":null}"#;

    async fn hello<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W) {
        let limits = Limits::default();
        let hello = format!(r#"{{"proto":{CLIENT_PROTO},"client":"test","version":"0"}}"#);
        frame::write_frame(w, FrameType::Hello, 0, hello.as_bytes(), &limits)
            .await
            .unwrap();
        frame::read_frame(r, &limits).await.unwrap().unwrap();
    }

    async fn request<W: AsyncWrite + Unpin>(w: &mut W, id: u32, body: &str, stdin: bool) {
        let limits = Limits::default();
        frame::write_frame(w, FrameType::Request, id, body.as_bytes(), &limits)
            .await
            .unwrap();
        if stdin {
            frame::write_frame(w, FrameType::StdinEnd, id, &[], &limits)
                .await
                .unwrap();
        }
    }

    fn exec(cmd: &str) -> String {
        format!(
            r#"{{"op":"exec","target":{TARGET},"cmd":{}}}"#,
            serde_json::json!(cmd)
        )
    }

    async fn session_error(
        hub: &Hub,
        frames: Vec<(FrameType, u32, Vec<u8>)>,
        pause: Duration,
    ) -> String {
        let cfg = test_config();
        let (client, server) = tokio::io::duplex(1 << 20);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let session = async { session(&mut server_r, &mut server_w, &cfg, hub).await };
        let driver = async move {
            let limits = Limits::default();
            hello(&mut client_r, &mut client_w).await;
            for (i, (kind, id, body)) in frames.into_iter().enumerate() {
                if i == 1 {
                    tokio::time::sleep(pause).await;
                }
                if frame::write_frame(&mut client_w, kind, id, &body, &limits)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            (client_r, client_w)
        };
        let (result, _client) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(session, driver)
        })
        .await
        .unwrap();
        match result {
            Err(e) => e.to_string(),
            Ok(()) => panic!("the session ended without an error"),
        }
    }

    #[tokio::test]
    async fn only_stdin_for_the_same_request_may_follow_a_request_that_takes_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let exec = || (FrameType::Request, 1, exec("true").into_bytes());
        let other = vec![exec(), (FrameType::Stdin, 2, b"x".to_vec())];
        assert_eq!(
            session_error(&hub, other, Duration::ZERO).await,
            "frame for another request during stdin"
        );
        let twice = vec![exec(), exec()];
        assert_eq!(
            session_error(&hub, twice, Duration::ZERO).await,
            "expected STDIN or STDIN_END"
        );
    }

    #[tokio::test]
    async fn stdin_over_the_limit_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let chunk = vec![0u8; usize::try_from(Limits::default().data).unwrap()];
        let mut frames = vec![(FrameType::Request, 1, exec("true").into_bytes())];
        frames.extend(std::iter::repeat_n(
            (FrameType::Stdin, 1, chunk.clone()),
            MAX_STDIN / chunk.len() + 1,
        ));
        assert_eq!(
            session_error(&hub, frames, Duration::ZERO).await,
            "stdin exceeds the limit"
        );
    }

    #[tokio::test]
    async fn a_frame_sent_while_a_request_runs_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        crate::util::write_script(&ssh, "#!/bin/sh\nsleep 30\n");
        let hub = Hub::with_ssh(ssh.into_os_string());
        let launch =
            format!(r#"{{"op":"launch","target":{TARGET},"command":"python3","timeout":10}}"#);
        let frames = vec![
            (FrameType::Request, 1, launch.into_bytes()),
            (FrameType::Ping, 0, Vec::new()),
        ];
        assert_eq!(
            session_error(&hub, frames, Duration::from_millis(200)).await,
            "frame sent during a running request"
        );
    }

    #[tokio::test]
    async fn exec_output_reaches_the_client_in_order_before_the_result() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let cfg = test_config();
        let (client, server) = tokio::io::duplex(4096);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
        let driver = async move {
            let limits = Limits::default();
            hello(&mut client_r, &mut client_w).await;
            let stage0 = crate::agent::stage0("python3", crate::agent::AGENT_SOURCE).unwrap();
            let launch = format!(
                r#"{{"op":"launch","target":{TARGET},"command":{},"timeout":10}}"#,
                serde_json::json!(stage0)
            );
            request(&mut client_w, 1, &launch, false).await;
            let f = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                f.kind,
                FrameType::Result,
                "{:?}",
                String::from_utf8_lossy(&f.body)
            );
            request(
                &mut client_w,
                2,
                &exec("head -c 3000000 /dev/zero; echo done >&2"),
                true,
            )
            .await;
            let (mut out, mut err) = (0usize, Vec::new());
            loop {
                tokio::time::sleep(Duration::from_micros(200)).await;
                let f = frame::read_frame(&mut client_r, &limits)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(f.request, 2);
                match f.kind {
                    FrameType::Stdout => out += f.body.len(),
                    FrameType::Stderr => err.extend_from_slice(&f.body),
                    FrameType::Result => break,
                    other => panic!("{other:?}: {}", String::from_utf8_lossy(&f.body)),
                }
            }
            assert_eq!((out, err.as_slice()), (3_000_000, &b"done\n"[..]));
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(session, driver)
        })
        .await
        .unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn a_client_leaving_while_output_streams_drops_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let hub = local_hub(dir.path());
        let cfg = test_config();
        let limits = Limits::default();
        {
            let (client, server) = tokio::io::duplex(4096);
            let (mut client_r, mut client_w) = tokio::io::split(client);
            let (mut server_r, mut server_w) = tokio::io::split(server);
            let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
            let driver = async move {
                hello(&mut client_r, &mut client_w).await;
                let stage0 = crate::agent::stage0("python3", crate::agent::AGENT_SOURCE).unwrap();
                let launch = format!(
                    r#"{{"op":"launch","target":{TARGET},"command":{},"timeout":10}}"#,
                    serde_json::json!(stage0)
                );
                request(&mut client_w, 1, &launch, false).await;
                frame::read_frame(&mut client_r, &limits)
                    .await
                    .unwrap()
                    .unwrap();
                request(&mut client_w, 2, &exec("head -c 30000000 /dev/zero"), true).await;
                let f = frame::read_frame(&mut client_r, &limits)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(f.kind, FrameType::Stdout);
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(session, driver)
            })
            .await
            .unwrap();
            assert!(result.is_ok(), "{result:?}");
        }
        let (client, server) = tokio::io::duplex(4096);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(server);
        let session = async { session(&mut server_r, &mut server_w, &cfg, &hub).await };
        let driver = async move {
            hello(&mut client_r, &mut client_w).await;
            request(&mut client_w, 3, &exec("echo again"), true).await;
            let f = frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f.kind, FrameType::Error);
            assert!(
                String::from_utf8_lossy(&f.body).contains("need_launch"),
                "{:?}",
                f.body
            );
        };
        let (_result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::select! {
                r = session => (r, ()),
                () = driver => (Ok(()), ()),
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn an_idle_timeout_of_zero_never_stops_the_hub() {
        let activity = Activity::new();
        assert!(!activity.idle_longer_than(Duration::ZERO));
        assert!(activity.idle_longer_than(Duration::from_nanos(1)));
    }

    #[test]
    fn only_the_same_uid_is_authorized() {
        assert!(authorized(1000, 1000));
        assert!(!authorized(0, 1000));
        assert!(!authorized(1001, 1000));
    }
}
