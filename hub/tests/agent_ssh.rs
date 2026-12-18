#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::ffi::OsString;

use ansible_warm_hub::agent::{Agent, AgentOptions, stage0};

fn ssh_argv(remote: &str) -> Vec<OsString> {
    let prefix = std::env::var("ANSIBLE_WARM_SSH").expect("ANSIBLE_WARM_SSH is not set");
    let mut argv: Vec<OsString> = prefix.split_whitespace().map(OsString::from).collect();
    argv.push(remote.into());
    argv
}

async fn connect(become_root: bool) -> Agent {
    let boot = stage0("python3", ansible_warm_hub::agent::AGENT_SOURCE).unwrap();
    let (remote, user) = if become_root {
        (format!("sudo -n {boot}"), Some("root".to_string()))
    } else {
        (boot, None)
    };
    let opts = AgentOptions {
        expected_user: user,
        ..AgentOptions::default()
    };
    Agent::spawn(&ssh_argv(&remote), &opts).await.unwrap()
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH pointing at a lab target"]
async fn agent_over_ssh() {
    let mut agent = connect(false).await;
    assert!(!agent.hello.dumpable);
    let out = agent.exec("id -un", None, b"").await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        agent.hello.user
    );
    let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 253) as u8).collect();
    agent.put("/tmp/ansible-warm-test", &data).await.unwrap();
    assert_eq!(agent.fetch("/tmp/ansible-warm-test").await.unwrap(), data);
    agent
        .exec("rm -f /tmp/ansible-warm-test", None, b"")
        .await
        .unwrap();
    agent.ping().await.unwrap();
    assert!(agent.close().await.unwrap().success());
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH pointing at a lab target with passwordless sudo"]
async fn root_agent_over_ssh() {
    let mut agent = connect(true).await;
    assert_eq!(agent.hello.uid, 0);
    let out = agent.exec("id -u", None, b"").await.unwrap();
    assert_eq!(out.stdout, b"0\n");
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH and ANSIBLE_WARM_PAYLOAD (a captured ping payload)"]
async fn ansible_payload_over_ssh() {
    let payload = std::fs::read(std::env::var("ANSIBLE_WARM_PAYLOAD").unwrap()).unwrap();
    let mut agent = connect(false).await;
    let python = agent.hello.executable.clone();
    let mut modes = Vec::new();
    for _ in 0..3 {
        let out = agent.exec(&python, Some(&python), &payload).await.unwrap();
        assert_eq!(
            out.result.rc,
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["ping"], "pong");
        modes.push(out.result.mode.unwrap());
    }
    assert_eq!(modes, ["warm", "warm", "warm"]);
}
