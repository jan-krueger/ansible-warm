use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};

use crate::frame::{self, FrameError, FrameType, Limits};
use crate::json::{self, JsonError};
use crate::messages::{ClientHello, ErrorBody, ErrorCode, HubHello, PROTO};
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
        s.0 == 0 && s.1.elapsed() >= limit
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

pub async fn serve(
    listener: UnixListener,
    cfg: Config,
    shutdown: impl Future<Output = ()>,
) -> Stop {
    serve_with(listener, cfg, Arc::new(Hub::new()), shutdown).await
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
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "{e}"),
            Self::Json(e) => write!(f, "{e}"),
            Self::Protocol(m) => f.write_str(m),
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
            ConnError::Protocol("unsupported protocol version") => ErrorCode::Unsupported,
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
    let Some(first) = frame::read_frame(reader, limits).await? else {
        return Ok(());
    };
    if first.kind != FrameType::Hello {
        return Err(ConnError::Protocol("first frame must be HELLO"));
    }
    let hello: ClientHello = json::parse(&first.body)?;
    if hello.proto != PROTO {
        return Err(ConnError::Protocol("unsupported protocol version"));
    }
    log_debug!("client {} {} connected", hello.client, hello.version);
    let reply = json::encode(&HubHello::new(limits, hub.become_salt()))?;
    frame::write_frame(writer, FrameType::Hello, 0, &reply, limits).await?;

    while let Some(f) = frame::read_frame(reader, limits).await? {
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
                    collect_stdin(reader, f.request, limits).await?
                } else {
                    Zeroizing::new(Vec::new())
                };
                let (output, mut queued) = tokio::sync::mpsc::channel(OUTPUT_QUEUE);
                let reply = {
                    let work = hub.handle_streaming(request, &stdin, output);
                    tokio::pin!(work);
                    loop {
                        tokio::select! {
                            reply = &mut work => break reply,
                            Some((kind, data)) = queued.recv() => {
                                frame::write_frame(writer, kind, f.request, &data, limits).await?;
                            }
                            gone = client_gone(reader) => {
                                log_debug!("client left during request {}", f.request);
                                return gone;
                            }
                        }
                    }
                };
                while let Some((kind, data)) = queued.recv().await {
                    frame::write_frame(writer, kind, f.request, &data, limits).await?;
                }
                drop(stdin);
                send_reply(writer, f.request, reply, limits).await?;
            }
            FrameType::Hello => return Err(ConnError::Protocol("HELLO sent twice")),
            FrameType::Stdin | FrameType::StdinEnd | FrameType::Cancel => {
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

async fn client_gone<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), ConnError> {
    let mut byte = [0u8; 1];
    match reader.read(&mut byte).await {
        Ok(0) => Ok(()),
        Ok(_) => Err(ConnError::Protocol("frame sent during a running request")),
        Err(e) => Err(ConnError::Frame(FrameError::from(e))),
    }
}

async fn collect_stdin<R: AsyncRead + Unpin>(
    reader: &mut R,
    request: u32,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>, ConnError> {
    let mut data = Zeroizing::new(Vec::new());
    loop {
        let f = frame::read_frame(reader, limits)
            .await?
            .ok_or(ConnError::Protocol("connection closed during stdin"))?;
        if f.request != request {
            return Err(ConnError::Protocol(
                "frame for another request during stdin",
            ));
        }
        match f.kind {
            FrameType::Stdin => {
                if data.len() + f.body.len() > MAX_STDIN {
                    return Err(ConnError::Protocol("stdin exceeds the limit"));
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
            let chunk = usize::try_from(limits.data).unwrap_or(usize::MAX);
            for (kind, data) in [(FrameType::Stdout, &stdout), (FrameType::Stderr, &stderr)] {
                for part in data.chunks(chunk) {
                    frame::write_frame(writer, kind, request, part, limits).await?;
                }
            }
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
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        std::fs::write(&ssh, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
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
            let hello = br#"{"proto":1,"client":"test","version":"0"}"#;
            frame::write_frame(&mut client_w, FrameType::Hello, 0, hello, &limits)
                .await
                .unwrap();
            frame::read_frame(&mut client_r, &limits)
                .await
                .unwrap()
                .unwrap();
            let launch = br#"{"op":"launch","target":{"control_path":"/tmp/cp","host":"h","become_user":null,"become_key":null},"command":"python3","become":null,"expected_user":null,"timeout":10,"audit":false}"#;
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

    #[test]
    fn only_the_same_uid_is_authorized() {
        assert!(authorized(1000, 1000));
        assert!(!authorized(0, 1000));
        assert!(!authorized(1001, 1000));
    }
}
