use std::collections::HashMap;
use std::sync::PoisonError;

use serde_json::{Value, json};
use tokio::process::Command;

use super::ssh_args::{SshArg, parse_ssh_args};
use super::validate::{MAX_PATH, check_host, check_ssh, check_ssh_args, printable};
use super::{CHECK_TIMEOUT, Hub, Reply, invalid};
use crate::messages::ErrorCode;

fn config_value(output: &str, key: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "none" && v.len() <= MAX_PATH && printable(v))
        .map(str::to_owned)
}

type ConfigState = Vec<Option<(i64, i64, u64, u64)>>;
pub(super) type ResolveCache = HashMap<Vec<String>, (ConfigState, Result<Value, String>)>;
fn config_state(args: &[String]) -> ConfigState {
    let mut parsed = Vec::new();
    let _ = parse_ssh_args(args, &mut parsed);
    let mut files: Vec<std::path::PathBuf> = parsed
        .into_iter()
        .filter_map(|arg| match arg {
            SshArg::Option('F', path) => Some(path.into()),
            _ => None,
        })
        .collect();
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

impl Hub {
    pub(super) async fn resolve(
        &self,
        ssh: Option<String>,
        args: Vec<String>,
        host: String,
    ) -> Reply {
        let checked = check_ssh_args(&args)
            .and(check_host(&host))
            .and(ssh.as_deref().map_or(Ok(()), check_ssh));
        if let Err(message) = checked {
            return invalid(message);
        }
        let program = self.ssh(ssh.as_deref());
        let state = config_state(&args);
        let mut argv = vec![program.to_string_lossy().into_owned(), "-G".to_string()];
        argv.extend(args);
        argv.extend(["--".into(), host]);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_files_given_with_f_are_watched_in_every_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let watched = |args: &[String]| {
            let before = config_state(args);
            for name in ["a", "b", "c", "d"] {
                std::fs::write(file(name), name).unwrap();
            }
            let after = config_state(args);
            for name in ["a", "b", "c", "d"] {
                std::fs::remove_file(file(name)).unwrap();
            }
            before
                .iter()
                .zip(&after)
                .take(2)
                .map(|(b, a)| b != a)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            watched(&["-F".into(), file("a"), format!("-qF{}", file("b"))]),
            [true, true]
        );
        assert_eq!(
            watched(&[
                format!("-F{}", file("c")),
                "-Z".into(),
                "-F".into(),
                file("d")
            ]),
            [true, false]
        );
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
}
