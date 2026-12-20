use std::collections::BTreeMap;

use super::Reply;
use super::request::Target;
use crate::messages::ErrorCode;

pub const MAX_STDIN: usize = 64 * 1024 * 1024;
pub(super) const MAX_PATH: usize = 4096;
pub(super) const MAX_SSH_ARGS: usize = 128;
pub(super) const MAX_CONTROL_PATH: usize = 107;
const MAX_ENV: usize = 1024;
const MAX_ENV_BYTES: usize = 1024 * 1024;
const MAX_TERM: usize = 256;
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

pub(super) fn check_ssh(ssh: &str) -> Result<(), String> {
    let usable = !ssh.is_empty()
        && ssh.len() <= MAX_PATH
        && !ssh.contains('\0')
        && (ssh.starts_with('/') || !ssh.contains('/'));
    if usable {
        Ok(())
    } else {
        Err("ssh executable must be an absolute path or a bare command name".into())
    }
}

pub(super) fn check_user(user: &str) -> Result<(), String> {
    if user.is_empty() || !printable(user) || user.len() > 64 {
        return Err("invalid user".into());
    }
    Ok(())
}

pub fn check_target(target: &Target) -> Result<(), String> {
    let cp = &target.control_path;
    if !cp.starts_with('/') || cp.len() > MAX_CONTROL_PATH || !printable(cp) {
        return Err("control_path must be an absolute path of at most 107 bytes".into());
    }
    check_host(&target.host)?;
    if target.ssh_args.len() > MAX_SSH_ARGS
        || target
            .ssh_args
            .iter()
            .any(|a| a.len() > MAX_PATH || a.contains('\0'))
    {
        return Err("too many or too long ssh arguments".into());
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

pub(super) fn check_env(env: Option<&BTreeMap<String, String>>, python: bool) -> Result<(), Reply> {
    let Some(env) = env else {
        return Ok(());
    };
    let invalid = |m: &str| Err(Reply::failed(ErrorCode::InvalidRequest, m));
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

pub(super) fn check_tty(tty: bool, term: Option<&str>, python: bool) -> Result<(), Reply> {
    let invalid = |m: &str| Err(Reply::failed(ErrorCode::InvalidRequest, m));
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

pub(super) fn check_script(script: Option<&str>, python: bool, stdin: &[u8]) -> Result<(), Reply> {
    let Some(script) = script else {
        return Ok(());
    };
    check_remote_path(script)?;
    if !python || !stdin.is_empty() {
        return Err(Reply::failed(
            ErrorCode::InvalidRequest,
            "a script needs python and no stdin",
        ));
    }
    Ok(())
}

pub(super) fn check_remote_path(path: &str) -> Result<(), Reply> {
    if path.starts_with('/') && path.len() <= MAX_PATH && !path.contains('\0') {
        Ok(())
    } else {
        Err(Reply::failed(
            ErrorCode::InvalidRequest,
            "path must be absolute",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::ExecRequest;
    use crate::router::tests::{root, target};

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
        assert!(bad(|t| t.control_path = "relative".into()));
        assert!(bad(|t| t.control_path = format!("/{}", "x".repeat(200))));
        assert!(bad(|t| t.host = "-oProxyCommand=x".into()));
        assert!(bad(|t| t.host = "a b".into()));
        assert!(bad(|t| t.host = String::new()));
        assert!(bad(|t| t.become_user = Some("ro\not".into())));
        assert!(check_target(&root('a')).is_ok());
        assert!(bad(|t| t.become_user = Some("root".into())));
        assert!(bad(|t| t.become_key = Some("a".repeat(64))));
        let mut t = root('a');
        t.become_key = Some("A".repeat(64));
        assert!(check_target(&t).is_err());
        t.become_key = Some("a".repeat(63));
        assert!(check_target(&t).is_err());
    }
}
