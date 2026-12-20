use std::collections::BTreeMap;

use serde::Deserialize;

use super::validate::{check_env, check_script, check_tty};
use super::{Reply, invalid};
use crate::agent::{self, Become, ExecSpec, Tty};

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub control_path: String,
    pub host: String,
    pub become_user: Option<String>,
    pub become_key: Option<String>,
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub ssh_args: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientRequest {
    Stage0 {
        python: String,
    },
    Launch {
        target: Target,
        command: String,
        #[serde(rename = "become")]
        become_: Option<Become>,
        expected_user: Option<String>,
        timeout: Option<u64>,
        #[serde(default)]
        ssh: Option<String>,
        #[serde(default)]
        python: Option<String>,
    },
    Exec(ExecRequest),
    Resolve {
        args: Vec<String>,
        host: String,
        #[serde(default)]
        ssh: Option<String>,
    },
    Reset {
        control_path: String,
        host: String,
    },
    Put {
        target: Target,
        path: String,
        mode: Option<u32>,
    },
}

impl ClientRequest {
    pub fn converses(&self) -> bool {
        matches!(
            self,
            Self::Launch {
                become_: Some(_),
                ..
            }
        )
    }

    pub fn takes_stdin(&self) -> bool {
        matches!(self, Self::Exec(_) | Self::Put { .. })
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub target: Target,
    pub cmd: String,
    pub python: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    pub executable: Option<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub term: Option<String>,
}

impl ExecRequest {
    pub(super) fn check(&self, stdin: &[u8]) -> Result<(), Reply> {
        let python = self.python.is_some();
        check_env(self.env.as_ref(), python).map_err(invalid)?;
        check_tty(
            self.tty,
            self.term.as_deref(),
            python && self.script.is_none(),
        )
        .map_err(invalid)?;
        if self
            .executable
            .as_deref()
            .is_some_and(|e| !agent::valid_interpreter(e) || !e.starts_with('/'))
        {
            return Err(invalid("invalid executable"));
        }
        check_script(self.script.as_deref(), python, stdin).map_err(invalid)
    }

    pub(super) fn spec(&self) -> ExecSpec<'_> {
        ExecSpec {
            cmd: &self.cmd,
            python: self.python.as_deref(),
            script: self.script.as_deref(),
            executable: self.executable.as_deref(),
            env: self.env.as_ref(),
            tty: self.tty.then_some(Tty {
                term: self.term.as_deref(),
            }),
        }
    }
}

pub(super) struct Launch<'a> {
    pub command: &'a str,
    pub failure_key: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_strictly() {
        let r: ClientRequest = serde_json::from_str(
            r#"{"op":"exec","target":{"control_path":"/c","host":"h","become_user":null},"cmd":"true","python":null}"#,
        )
        .unwrap();
        assert!(r.takes_stdin());
        assert!(
            serde_json::from_str::<ClientRequest>(r#"{"op":"stage0","python":"python3","x":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<ClientRequest>(r#"{"op":"shell","cmd":"id"}"#).is_err());
        let launch: ClientRequest = serde_json::from_str(
            r#"{"op":"launch","target":{"control_path":"/c","host":"h","become_user":"root","audit":false},
                "command":"sudo x","become":{"success":"S"},
                "expected_user":"root","timeout":10}"#,
        )
        .unwrap();
        assert!(launch.converses());
        assert!(
            serde_json::from_str::<ClientRequest>(
                r#"{"op":"launch","target":{"control_path":"/c","host":"h"},"command":"sudo x",
                    "become":{"success":"S","password":"pw"},"expected_user":"root","timeout":10}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn requests_with_unknown_fields_are_refused() {
        let target =
            r#"{"control_path":"/tmp/cp","host":"web1","become_user":null,"become_key":null}"#;
        let exec = format!(
            r#"{{"op":"exec","target":{target},"cmd":"true","python":null,"executable":null"#
        );
        let parsed = crate::json::parse::<ClientRequest>(format!("{exec}}}").as_bytes()).unwrap();
        assert!(
            matches!(parsed, ClientRequest::Exec(ref e) if e.cmd == "true" && !e.tty),
            "{parsed:?}"
        );
        for body in [
            format!(r#"{exec},"bogus":1}}"#),
            r#"{"op":"reset","control_path":"/tmp/cp","host":"web1","bogus":1}"#.to_string(),
        ] {
            assert!(
                crate::json::parse::<ClientRequest>(body.as_bytes()).is_err(),
                "{body}"
            );
        }
    }
}
