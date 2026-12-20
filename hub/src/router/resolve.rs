use std::collections::HashMap;
use std::sync::PoisonError;

use serde_json::{Value, json};
use tokio::process::Command;

use super::ssh_args::SSH_ARG_OPTIONS;
use super::validate::{MAX_PATH, MAX_SSH_ARGS, check_host, check_ssh, printable};
use super::{CHECK_TIMEOUT, Hub, Reply};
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

impl Hub {
    pub(super) async fn resolve(
        &self,
        ssh: Option<String>,
        args: Vec<String>,
        host: String,
    ) -> Reply {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
