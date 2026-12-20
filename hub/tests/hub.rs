#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ansible_warm_hub::frame::{self, FrameType, Limits};
use ansible_warm_hub::messages::CLIENT_PROTO;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

const HUB: &str = env!("CARGO_BIN_EXE_ansible-warm-hub");

struct Run {
    _base: tempfile::TempDir,
    dir: PathBuf,
    parent: Child,
}

impl Run {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        let parent = Command::new("sleep").arg("60").spawn().unwrap();
        Self {
            _base: base,
            dir,
            parent,
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.join(format!("hub-{}.sock", self.parent.id()))
    }

    fn start_hub(&self, extra: &[&str]) -> Child {
        Command::new(HUB)
            .arg("--parent-pid")
            .arg(self.parent.id().to_string())
            .arg("--socket-dir")
            .arg(&self.dir)
            .args(extra)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.parent.kill();
        let _ = self.parent.wait();
    }
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit(child: &mut Child, within: Duration) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(start.elapsed() < within, "hub did not exit in time");
        std::thread::sleep(Duration::from_millis(20));
    }
}

async fn hello(stream: &mut UnixStream, proto: u32) -> frame::Frame {
    let body = format!(r#"{{"proto":{proto},"client":"test","version":"0"}}"#);
    frame::write_frame(
        stream,
        FrameType::Hello,
        0,
        body.as_bytes(),
        &Limits::default(),
    )
    .await
    .unwrap();
    frame::read_frame(stream, &Limits::default())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn handshake_ping_and_requests() {
    let run = Run::new();
    let mut hub = run.start_hub(&[]);
    wait_for(&run.socket());
    let mut s = UnixStream::connect(run.socket()).await.unwrap();
    let reply = hello(&mut s, CLIENT_PROTO).await;
    assert_eq!(reply.kind, FrameType::Hello);
    let v: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(v["proto"], CLIENT_PROTO);

    let limits = Limits::default();
    frame::write_frame(&mut s, FrameType::Ping, 0, &[], &limits)
        .await
        .unwrap();
    assert_eq!(
        frame::read_frame(&mut s, &limits)
            .await
            .unwrap()
            .unwrap()
            .kind,
        FrameType::Pong
    );

    frame::write_frame(
        &mut s,
        FrameType::Request,
        3,
        br#"{"op":"stage0","python":"/usr/bin/python3"}"#,
        &limits,
    )
    .await
    .unwrap();
    let res = frame::read_frame(&mut s, &limits).await.unwrap().unwrap();
    assert_eq!((res.kind, res.request), (FrameType::Result, 3));
    let v: serde_json::Value = serde_json::from_slice(&res.body).unwrap();
    assert!(
        v["stage0"]
            .as_str()
            .unwrap()
            .starts_with("/usr/bin/python3 -c '")
    );
    assert_eq!(v["agent_sha256"].as_str().unwrap().len(), 64);

    let exec = br#"{"op":"exec","target":{"via":{"ssh":{"control_path":"/tmp/cp","host":"h"}},"become_user":null},"cmd":"true","python":null}"#;
    frame::write_frame(&mut s, FrameType::Request, 4, exec, &limits)
        .await
        .unwrap();
    frame::write_frame(&mut s, FrameType::Stdin, 4, b"data", &limits)
        .await
        .unwrap();
    frame::write_frame(&mut s, FrameType::StdinEnd, 4, &[], &limits)
        .await
        .unwrap();
    let err = frame::read_frame(&mut s, &limits).await.unwrap().unwrap();
    assert_eq!((err.kind, err.request), (FrameType::Error, 4));
    let v: serde_json::Value = serde_json::from_slice(&err.body).unwrap();
    assert_eq!(v["code"], "need_launch");

    frame::write_frame(&mut s, FrameType::Request, 5, br#"{"op":"exec"}"#, &limits)
        .await
        .unwrap();
    let err = frame::read_frame(&mut s, &limits).await.unwrap().unwrap();
    assert_eq!((err.kind, err.request), (FrameType::Error, 5));
    let v: serde_json::Value = serde_json::from_slice(&err.body).unwrap();
    assert_eq!(v["code"], "invalid_request");

    hub.kill().unwrap();
    hub.wait().unwrap();
}

#[tokio::test]
async fn oversized_frame_closes_the_connection_and_the_hub_survives() {
    let run = Run::new();
    let mut hub = run.start_hub(&[]);
    wait_for(&run.socket());
    let limits = Limits::default();

    let mut s = UnixStream::connect(run.socket()).await.unwrap();
    hello(&mut s, CLIENT_PROTO).await;
    let mut header = (u32::MAX).to_be_bytes().to_vec();
    header.push(3);
    header.extend_from_slice(&1u32.to_be_bytes());
    s.write_all(&header).await.unwrap();
    let err = frame::read_frame(&mut s, &limits).await.unwrap().unwrap();
    assert_eq!((err.kind, err.request), (FrameType::Error, 0));
    assert!(frame::read_frame(&mut s, &limits).await.unwrap().is_none());

    let mut again = UnixStream::connect(run.socket()).await.unwrap();
    assert_eq!(hello(&mut again, CLIENT_PROTO).await.kind, FrameType::Hello);

    hub.kill().unwrap();
    hub.wait().unwrap();
}

#[tokio::test]
async fn wrong_protocol_and_wrong_first_frame_are_refused() {
    let run = Run::new();
    let mut hub = run.start_hub(&[]);
    wait_for(&run.socket());
    let limits = Limits::default();

    let mut s = UnixStream::connect(run.socket()).await.unwrap();
    let reply = hello(&mut s, 99).await;
    assert_eq!(reply.kind, FrameType::Error);
    let v: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(v["code"], "unsupported");
    assert!(frame::read_frame(&mut s, &limits).await.unwrap().is_none());

    let mut s = UnixStream::connect(run.socket()).await.unwrap();
    frame::write_frame(&mut s, FrameType::Ping, 0, &[], &limits)
        .await
        .unwrap();
    let reply = frame::read_frame(&mut s, &limits).await.unwrap().unwrap();
    assert_eq!(reply.kind, FrameType::Error);

    let mut s = UnixStream::connect(run.socket()).await.unwrap();
    frame::write_frame(
        &mut s,
        FrameType::Hello,
        0,
        br#"{"proto":1,"client":"t","version":"0","extra":1}"#,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(
        frame::read_frame(&mut s, &limits)
            .await
            .unwrap()
            .unwrap()
            .kind,
        FrameType::Error
    );

    hub.kill().unwrap();
    hub.wait().unwrap();
}

#[test]
fn second_hub_for_the_same_run_exits_and_first_keeps_serving() {
    let run = Run::new();
    let mut first = run.start_hub(&[]);
    wait_for(&run.socket());
    let mut second = run.start_hub(&[]);
    assert!(wait_exit(&mut second, Duration::from_secs(5)).success());
    assert!(first.try_wait().unwrap().is_none());
    assert!(run.socket().exists());
    first.kill().unwrap();
    first.wait().unwrap();
}

#[test]
fn hub_exits_and_removes_its_socket_when_the_parent_exits() {
    let mut run = Run::new();
    let mut hub = run.start_hub(&[]);
    wait_for(&run.socket());
    run.parent.kill().unwrap();
    run.parent.wait().unwrap();
    assert!(wait_exit(&mut hub, Duration::from_secs(3)).success());
    assert!(!run.socket().exists());
}

#[test]
fn hub_exits_after_the_idle_timeout() {
    let run = Run::new();
    let mut hub = run.start_hub(&["--idle-timeout", "1"]);
    wait_for(&run.socket());
    assert!(wait_exit(&mut hub, Duration::from_secs(4)).success());
    assert!(!run.socket().exists());
}

#[test]
fn hub_refuses_a_directory_other_users_can_enter() {
    let run = Run::new();
    fs::create_dir(&run.dir).unwrap();
    fs::set_permissions(&run.dir, fs::Permissions::from_mode(0o755)).unwrap();
    let mut hub = run.start_hub(&[]);
    let status = wait_exit(&mut hub, Duration::from_secs(3));
    assert_eq!(status.code(), Some(1));
    assert!(!run.socket().exists());
}

#[cfg(target_os = "linux")]
#[test]
fn hub_keeps_its_memory_out_of_core_dumps_and_proc() {
    use std::os::unix::fs::MetadataExt;
    let run = Run::new();
    fs::create_dir(&run.dir).unwrap();
    fs::set_permissions(&run.dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut hub = Command::new("sh")
        .arg("-c")
        .arg("ulimit -S -c 4096 && exec \"$0\" \"$@\"")
        .arg(HUB)
        .arg("--parent-pid")
        .arg(run.parent.id().to_string())
        .arg("--socket-dir")
        .arg(&run.dir)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&run.socket());
    let proc = PathBuf::from(format!("/proc/{}", hub.id()));
    let limits = fs::read_to_string(proc.join("limits")).unwrap();
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    assert_eq!(core.split_whitespace().nth(4), Some("0"), "{core}");
    if !rustix::process::getuid().is_root() {
        assert_eq!(fs::metadata(proc.join("mem")).unwrap().uid(), 0);
    }
    hub.kill().unwrap();
    hub.wait().unwrap();
}
