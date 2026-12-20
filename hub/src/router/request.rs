use std::collections::BTreeMap;

use serde::Deserialize;

use super::validate::{check_env, check_script, check_tty};
use super::{Reply, invalid};
use crate::agent::{self, Become, ExecSpec, Tty};

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub via: Via,
    pub become_user: Option<String>,
    pub become_key: Option<String>,
    #[serde(default)]
    pub audit: bool,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Via {
    Ssh {
        control_path: String,
        host: String,
        #[serde(default)]
        ssh_args: Vec<String>,
    },
    Container(Container),
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Docker,
    Podman,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub engine: Engine,
    pub executable: String,
    pub name: String,
    #[serde(default)]
    pub engine_args: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub privileged: bool,
    pub shell: String,
}

impl Target {
    pub fn name(&self) -> &str {
        match &self.via {
            Via::Ssh { host, .. } => host,
            Via::Container(c) => &c.name,
        }
    }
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
            r#"{"op":"exec","target":{"via":{"ssh":{"control_path":"/c","host":"h"}},"become_user":null},"cmd":"true","python":null}"#,
        )
        .unwrap();
        assert!(r.takes_stdin());
        assert!(
            serde_json::from_str::<ClientRequest>(r#"{"op":"stage0","python":"python3","x":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<ClientRequest>(r#"{"op":"shell","cmd":"id"}"#).is_err());
        let launch: ClientRequest = serde_json::from_str(
            r#"{"op":"launch","target":{"via":{"ssh":{"control_path":"/c","host":"h"}},"become_user":"root","audit":false},
                "command":"sudo x","become":{"success":"S"},
                "expected_user":"root","timeout":10}"#,
        )
        .unwrap();
        assert!(launch.converses());
        let docker: ClientRequest = serde_json::from_str(
            r#"{"op":"launch","target":{"via":{"container":{"engine":"docker","executable":"docker","name":"web",
                "user":"app","env":{"A":"1"},"shell":"/bin/sh"}},"become_user":null,"become_key":null},
                "command":"x","become":null,"expected_user":null,"timeout":10}"#,
        )
        .unwrap();
        assert!(!docker.converses());
        assert!(
            serde_json::from_str::<ClientRequest>(
                r#"{"op":"put","target":{"via":{"container":{"engine":"lxc","executable":"x","name":"w","shell":"/bin/sh"}},
                    "become_user":null,"become_key":null},"path":"/x","mode":null}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ClientRequest>(
                r#"{"op":"launch","target":{"via":{"ssh":{"control_path":"/c","host":"h"}}},"command":"sudo x",
                    "become":{"success":"S","password":"pw"},"expected_user":"root","timeout":10}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn requests_with_unknown_fields_are_refused() {
        let target = r#"{"via":{"ssh":{"control_path":"/tmp/cp","host":"web1"}},"become_user":null,"become_key":null}"#;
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
