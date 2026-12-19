#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::ffi::OsString;

use ansible_warm_hub::agent::{AGENT_SOURCE, Agent, AgentError, AgentOptions, Become, stage0};

fn ssh_argv(remote: &str) -> Vec<OsString> {
    let prefix = std::env::var("ANSIBLE_WARM_SSH").expect("ANSIBLE_WARM_SSH is not set");
    let mut argv: Vec<OsString> = prefix.split_whitespace().map(OsString::from).collect();
    argv.push(remote.into());
    argv
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r#"'"'"'"#))
}

fn sudo(password: Option<&str>) -> (String, Become) {
    let key = "warmtest";
    let success = format!("BECOME-SUCCESS-{key}");
    let prompt = format!("[sudo via ansible, key={key}] password:");
    let boot = stage0("python3", AGENT_SOURCE).unwrap();
    let inner = sh_quote(&format!("echo {success} ; {boot}"));
    let launch = match password {
        Some(_) => format!("sudo -H -S -p \"{prompt}\" -u root /bin/sh -c {inner}"),
        None => format!("sudo -H -S -n -u root /bin/sh -c {inner}"),
    };
    let spec = Become {
        success,
        prompt: password.map(|_| prompt),
        fail: vec!["Sorry, try again.".into()],
        missing: vec![
            "Sorry, a password is required to run sudo".into(),
            "sudo: a password is required".into(),
        ],
        password: password.map(|p| serde_json::from_value(serde_json::json!(p)).unwrap()),
    };
    (launch, spec)
}

async fn connect_plain() -> Agent {
    let boot = stage0("python3", AGENT_SOURCE).unwrap();
    Agent::spawn(&ssh_argv(&boot), &AgentOptions::default(), None)
        .await
        .unwrap()
}

async fn connect_root(password: Option<&str>) -> Result<Agent, AgentError> {
    let (launch, spec) = sudo(password);
    let opts = AgentOptions {
        expected_user: Some("root".into()),
        ..AgentOptions::default()
    };
    Agent::spawn(&ssh_argv(&launch), &opts, Some(&spec)).await
}

fn become_password() -> Option<String> {
    std::env::var("ANSIBLE_WARM_BECOME_PASSWORD").ok()
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH pointing at a lab target"]
async fn agent_over_ssh() {
    let mut agent = connect_plain().await;
    assert!(!agent.hello.dumpable);
    let out = agent
        .exec("id -un", None, None, None, None, b"")
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        agent.hello.user
    );
    let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 253) as u8).collect();
    agent
        .put("/tmp/ansible-warm-test", &data, None)
        .await
        .unwrap();
    let sum = agent
        .exec(
            "sha256sum /tmp/ansible-warm-test",
            None,
            None,
            None,
            None,
            b"",
        )
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&sum.stdout)
            .starts_with(&ansible_warm_hub::agent::sha256_hex(&data)),
        "{sum:?}"
    );
    agent
        .exec("rm -f /tmp/ansible-warm-test", None, None, None, None, b"")
        .await
        .unwrap();
    agent.ping().await.unwrap();
    assert!(agent.close().await.unwrap().success());
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH; uses ANSIBLE_WARM_BECOME_PASSWORD when set"]
async fn root_agent_over_ssh() {
    let mut agent = connect_root(become_password().as_deref()).await.unwrap();
    assert_eq!(agent.hello.uid, 0);
    let out = agent
        .exec("id -u", None, None, None, None, b"")
        .await
        .unwrap();
    assert_eq!(out.stdout, b"0\n");
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH and ANSIBLE_WARM_BECOME_PASSWORD"]
async fn wrong_become_password_over_ssh() {
    become_password().expect("ANSIBLE_WARM_BECOME_PASSWORD is not set");
    let e = connect_root(Some("definitely-wrong")).await.unwrap_err();
    assert!(matches!(e, AgentError::BecomeIncorrect), "{e}");
    let e = connect_root(None).await.unwrap_err();
    assert!(matches!(e, AgentError::BecomeMissing), "{e}");
}

#[tokio::test]
#[ignore = "needs ANSIBLE_WARM_SSH and ANSIBLE_WARM_PAYLOAD (a captured ping payload)"]
async fn ansible_payload_over_ssh() {
    let payload = std::fs::read(std::env::var("ANSIBLE_WARM_PAYLOAD").unwrap()).unwrap();
    let mut agent = connect_plain().await;
    let python = agent.hello.executable.clone();
    let mut modes = Vec::new();
    for _ in 0..3 {
        let out = agent
            .exec(&python, Some(&python), None, None, None, &payload)
            .await
            .unwrap();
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
