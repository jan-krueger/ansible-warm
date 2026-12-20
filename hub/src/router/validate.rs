use std::collections::BTreeMap;

use super::request::{Container, Target, Via};

pub const MAX_STDIN: usize = 64 * 1024 * 1024;
pub(super) const MAX_PATH: usize = 4096;
pub(super) const MAX_SSH_ARGS: usize = 128;
pub(super) const MAX_CONTROL_PATH: usize = 107;
const MAX_ENV: usize = 1024;
const MAX_ENV_BYTES: usize = 1024 * 1024;
const MAX_TERM: usize = 256;
const MAX_WORD: usize = 64 * 1024;
pub(super) fn printable(s: &str) -> bool {
    s.chars().all(|c| !c.is_control())
}

pub(super) fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.starts_with('-')
        || host.len() > 255
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid host".into());
    }
    Ok(())
}

fn usable_executable(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && !path.contains('\0')
        && (path.starts_with('/') || !path.contains('/'))
}

pub(super) fn check_ssh(ssh: &str) -> Result<(), String> {
    if usable_executable(ssh) {
        Ok(())
    } else {
        Err("ssh executable must be an absolute path or a bare command name".into())
    }
}

fn check_executable(path: &str) -> Result<(), String> {
    if usable_executable(path) {
        Ok(())
    } else {
        Err("the container engine must be an absolute path or a bare command name".into())
    }
}

pub(super) fn check_user(user: &str) -> Result<(), String> {
    if user.is_empty() || !printable(user) || user.len() > 64 {
        return Err("invalid user".into());
    }
    Ok(())
}

pub(super) fn check_ssh_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_SSH_ARGS || args.iter().any(|a| a.len() > MAX_PATH || a.contains('\0')) {
        return Err("too many or too long ssh arguments".into());
    }
    Ok(())
}

pub(super) fn check_argv(argv: &[String]) -> Result<(), String> {
    if argv.is_empty()
        || argv.len() > MAX_SSH_ARGS
        || argv.iter().any(|a| a.len() > MAX_WORD || a.contains('\0'))
    {
        return Err(format!(
            "argv needs 1 to {MAX_SSH_ARGS} words of at most {MAX_WORD} bytes without NUL"
        ));
    }
    Ok(())
}

pub fn check_target(target: &Target) -> Result<(), String> {
    match &target.via {
        Via::Ssh {
            control_path,
            host,
            ssh_args,
        } => {
            if !control_path.starts_with('/')
                || control_path.len() > MAX_CONTROL_PATH
                || !printable(control_path)
            {
                return Err(format!(
                    "control_path must be an absolute path of at most {MAX_CONTROL_PATH} bytes"
                ));
            }
            check_host(host)?;
            check_ssh_args(ssh_args)?;
        }
        Via::Container(c) => check_container(c)?,
    }
    if let Some(user) = &target.become_user {
        check_user(user)?;
    }
    match &target.become_key {
        Some(key) if target.become_user.is_none() => {
            return Err(format!("become_key {key} without become_user"));
        }
        Some(key)
            if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            return Err("become_key must be 64 lowercase hex digits".into());
        }
        None if target.become_user.is_some() => {
            return Err("become_user needs a become_key".into());
        }
        _ => {}
    }
    Ok(())
}

fn check_container(c: &Container) -> Result<(), String> {
    check_executable(&c.executable)?;
    check_host(&c.name).map_err(|_| "invalid container name".to_string())?;
    check_ssh_args(&c.engine_args)
        .map_err(|_| "too many or too long engine arguments".to_string())?;
    if let Some(user) = &c.user {
        check_user(user)?;
    }
    let bytes: usize = c.env.iter().map(|(k, v)| k.len() + v.len()).sum();
    if c.env.len() > MAX_ENV
        || bytes > MAX_ENV_BYTES
        || c.env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
    {
        return Err("invalid container env".into());
    }
    if let Some(dir) = &c.workdir {
        if dir.is_empty() || dir.len() > MAX_PATH || dir.contains('\0') {
            return Err("invalid workdir".into());
        }
    }
    if let Some(shell) = &c.shell {
        if shell.is_empty() || shell.len() > MAX_PATH || shell.contains('\0') {
            return Err("invalid shell".into());
        }
    }
    Ok(())
}

pub(super) fn check_env(
    env: Option<&BTreeMap<String, String>>,
    python: bool,
) -> Result<(), String> {
    let Some(env) = env else {
        return Ok(());
    };
    let invalid = |m: &str| Err(m.to_string());
    if !python {
        return invalid("env needs python");
    }
    if env.len() > MAX_ENV
        || env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_ENV_BYTES
    {
        return invalid("env too large");
    }
    let name = |k: &str| {
        k.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
            && !k.is_empty()
    };
    if env.iter().any(|(k, v)| !name(k) || v.contains('\0')) {
        return invalid("invalid env");
    }
    Ok(())
}

pub(super) fn check_tty(tty: bool, term: Option<&str>, python: bool) -> Result<(), String> {
    let invalid = |m: &str| Err(m.to_string());
    if tty && python {
        return invalid("a module with stdin never gets a tty");
    }
    if let Some(term) = term {
        if !tty {
            return invalid("term needs tty");
        }
        if term.is_empty()
            || term.len() > MAX_TERM
            || !term.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return invalid("invalid term");
        }
    }
    Ok(())
}

pub(super) fn check_script(script: Option<&str>, python: bool, stdin: &[u8]) -> Result<(), String> {
    let Some(script) = script else {
        return Ok(());
    };
    check_remote_path(script)?;
    if !python || !stdin.is_empty() {
        return Err("a script needs python and no stdin".into());
    }
    Ok(())
}

pub(super) fn check_remote_path(path: &str) -> Result<(), String> {
    if path.starts_with('/') && path.len() <= MAX_PATH && !path.contains('\0') {
        Ok(())
    } else {
        Err("path must be absolute".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::ExecRequest;
    use crate::router::tests::{container, root, ssh_parts, target};
    use crate::router::{Container, Engine, Via};

    #[test]
    fn a_script_needs_python_an_absolute_path_and_no_stdin() {
        assert!(check_script(None, false, b"x").is_ok());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), true, b"").is_ok());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), false, b"").is_err());
        assert!(check_script(Some("/t/AnsiballZ_ping.py"), true, b"x").is_err());
        assert!(check_script(Some("t/AnsiballZ_ping.py"), true, b"").is_err());
        assert!(check_script(Some("/t/a\0b"), true, b"").is_err());
        let tty_exec = |script: Option<&str>| ExecRequest {
            target: target(),
            cmd: "true".into(),
            session: Default::default(),
            stdin_null: false,
            python: Some("/usr/bin/python3".into()),
            script: script.map(String::from),
            executable: None,
            env: None,
            tty: true,
            term: Some("xterm".into()),
        };
        assert!(tty_exec(Some("/t/AnsiballZ_ping.py")).check(b"").is_ok());
        assert!(tty_exec(None).check(b"").is_err());
    }

    #[test]
    fn targets_are_validated() {
        assert!(check_target(&target()).is_ok());
        let bad = |f: fn(&mut Target)| {
            let mut t = target();
            f(&mut t);
            check_target(&t).is_err()
        };
        assert!(bad(|t| *ssh_parts(t).0 = "relative".into()));
        assert!(bad(|t| *ssh_parts(t).0 = format!("/{}", "x".repeat(200))));
        assert!(bad(|t| *ssh_parts(t).1 = "-oProxyCommand=x".into()));
        assert!(bad(|t| *ssh_parts(t).1 = "a b".into()));
        assert!(bad(|t| *ssh_parts(t).1 = String::new()));
        assert!(bad(|t| t.become_user = Some("ro\not".into())));
        assert!(check_target(&root('a')).is_ok());
        let in_container = |f: fn(&mut Container)| {
            let mut c = container(Engine::Docker);
            f(&mut c);
            check_target(&Target {
                via: Via::Container(c),
                ..target()
            })
            .is_ok()
        };
        assert!(in_container(|_| {}));
        assert!(!in_container(|c| c.executable = "bin/docker".into()));
        assert!(!in_container(|c| c.name = "-d".into()));
        assert!(!in_container(|c| c.name = "a b".into()));
        assert!(!in_container(|c| c.user = Some(String::new())));
        assert!(!in_container(|c| {
            c.env.insert("A=B".into(), "x".into());
        }));
        assert!(!in_container(|c| {
            c.env.insert("A".into(), "\0".into());
        }));
        assert!(!in_container(|c| c.workdir = Some(String::new())));
        assert!(!in_container(|c| c.shell = Some(String::new())));
        assert!(in_container(|c| c.shell = None));
        assert!(!in_container(|c| c.engine_args = vec!["x".into(); 200]));
        assert!(bad(|t| t.become_user = Some("root".into())));
        assert!(bad(|t| t.become_key = Some("a".repeat(64))));
        let mut t = root('a');
        t.become_key = Some("A".repeat(64));
        assert!(check_target(&t).is_err());
        t.become_key = Some("a".repeat(63));
        assert!(check_target(&t).is_err());
    }
}
