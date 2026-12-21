use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;

use ansible_warm_hub::agent;
use ansible_warm_hub::messages::ErrorCode;
use ansible_warm_hub::router::{ClientRequest, Hub, Reply, Target, Via};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

fn launch(n: usize, command: &str) -> ClientRequest {
    ClientRequest::Launch {
        target: Target {
            via: Via::Ssh {
                control_path: "/tmp/cp".into(),
                host: format!("host{n}"),
                ssh_args: Vec::new(),
            },
            become_user: None,
            become_key: None,
            audit: false,
        },
        command: command.into(),
        become_: None,
        expected_user: None,
        timeout: None,
        ssh: None,
        python: None,
        argv: None,
        default_gid: None,
    }
}

#[tokio::test]
async fn running_out_of_file_descriptors_is_not_remembered_for_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join("ssh");
    std::fs::write(
        &ssh,
        "#!/bin/sh\nfor a; do [ \"$a\" = -O ] && exit 0; done\nfor a; do last=$a; done\nexec sh -c \"$last\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let hub = Hub::with_ssh(OsString::from(&ssh)).with_max_agents(0);
    let command = agent::stage0("python3", agent::AGENT_SOURCE).unwrap();
    let saved = getrlimit(Resource::Nofile);
    let low = Rlimit {
        current: Some(48),
        maximum: saved.maximum,
    };
    setrlimit(Resource::Nofile, low).unwrap();
    let mut failed = None;
    for n in 0..40 {
        if let Reply::Failed { code, .. } = hub.handle(launch(n, &command), b"").await {
            assert_eq!(code, ErrorCode::BootstrapFailed);
            failed = Some(n);
            break;
        }
    }
    setrlimit(Resource::Nofile, saved).unwrap();
    let n = failed.expect("the low limit never stopped a launch");
    let reply = hub.handle(launch(n, &command), b"").await;
    assert!(matches!(reply, Reply::Done { .. }), "{reply:?}");
}
