use crate::log::one_line;

pub(super) const SSH_ARG_OPTIONS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
pub(super) const SSH_FLAGS: &str = "1246AaCfGgKkMNnqsTtVvXxYy";
pub(super) const SESSION_FLAGS_DROPPED: &str = "fGMNnsTtV";
pub(super) const SESSION_OPTIONS_DROPPED: &str = "JOQSW";
pub(super) const SESSION_CONFIG_DROPPED: &[&str] = &[
    "controlmaster",
    "controlpath",
    "controlpersist",
    "forkafterauthentication",
    "proxycommand",
    "proxyjump",
    "remotecommand",
    "requesttty",
    "sessiontype",
    "stdinnull",
];
pub(super) enum SshArg {
    Flag(char),
    Option(char, String),
}

pub(super) fn parse_ssh_args(args: &[String], parsed: &mut Vec<SshArg>) -> Result<(), String> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') || arg == "-" || arg == "--" || arg.contains('\0') {
            return Err(format!("unexpected ssh argument {}", one_line(arg)));
        }
        for (i, c) in arg.char_indices().skip(1) {
            if !SSH_ARG_OPTIONS.contains(c) {
                if !SSH_FLAGS.contains(c) {
                    return Err(format!("unexpected ssh argument {}", one_line(arg)));
                }
                parsed.push(SshArg::Flag(c));
                continue;
            }
            let rest = &arg[i + c.len_utf8()..];
            let value = if rest.is_empty() {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("ssh option -{c} needs a value"))?
            } else {
                rest.to_string()
            };
            if value.contains('\0') {
                return Err(format!("ssh option -{c} has a NUL byte"));
            }
            parsed.push(SshArg::Option(c, value));
            break;
        }
    }
    Ok(())
}

pub(super) fn session_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut parsed = Vec::new();
    parse_ssh_args(args, &mut parsed)?;
    let mut kept = Vec::new();
    for arg in parsed {
        match arg {
            SshArg::Flag(c) => {
                if !SESSION_FLAGS_DROPPED.contains(c) {
                    kept.push(format!("-{c}"));
                }
            }
            SshArg::Option(c, value) => {
                let dropped = SESSION_OPTIONS_DROPPED.contains(c)
                    || (c == 'o'
                        && SESSION_CONFIG_DROPPED.contains(&config_keyword(&value)?.as_str()));
                if !dropped {
                    kept.push(format!("-{c}"));
                    kept.push(value);
                }
            }
        }
    }
    Ok(kept)
}

const SSH_WHITESPACE: &[char] = &[' ', '\t', '\r', '\n'];
fn config_keyword(value: &str) -> Result<String, String> {
    let rest = value.trim_start_matches(SSH_WHITESPACE);
    let end = rest
        .find(|c: char| SSH_WHITESPACE.contains(&c) || c == '=' || c == '"')
        .unwrap_or(rest.len());
    match (rest.get(..end), rest.get(end..)) {
        (Some(keyword), Some(after)) if !keyword.is_empty() && !after.starts_with('"') => {
            Ok(keyword.to_ascii_lowercase())
        }
        _ => Err(format!(
            "ssh option -o {} is not read the same way by ssh and the hub",
            one_line(value)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_args_keep_what_shapes_the_session_and_drop_what_the_hub_decides() {
        let args: Vec<String> = [
            "-C",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60s",
            "-o",
            "Port=22",
            "-o",
            "User=\"ops\"",
            "-o",
            "SetEnv=LC_X=1",
            "-J",
            "bastion",
            "-o",
            "ProxyJump bastion",
            "-tt",
            "-qA",
            "-oSendEnv=LC_Y",
            "-F",
            "/cfg",
            "-Sx",
            "-o",
            " RequestTTY=force",
            "-o",
            "RemoteCommand=id",
            "-Nn",
            "-W",
            "h:22",
            "-vT",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            session_args(&args).unwrap(),
            [
                "-C",
                "-o",
                "Port=22",
                "-o",
                "User=\"ops\"",
                "-o",
                "SetEnv=LC_X=1",
                "-q",
                "-A",
                "-o",
                "SendEnv=LC_Y",
                "-F",
                "/cfg",
                "-v",
            ]
        );
        assert!(session_args(&["host".into()]).is_err());
        assert!(session_args(&["-o".into()]).is_err());
        assert!(session_args(&["--".into()]).is_err());
        assert!(session_args(&["--S-".into()]).is_err());
        for odd in [
            "\"ProxyCommand\" sh",
            "Proxy\"Command\" sh",
            "=ProxyCommand=sh",
            " = ProxyCommand sh",
            "\"\"ProxyCommand sh",
            "",
            "ControlPath\0x",
        ] {
            assert!(session_args(&["-o".into(), odd.into()]).is_err(), "{odd:?}");
        }
        assert_eq!(
            session_args(&[
                "-o".into(),
                "\tProxyCommand=sh".into(),
                "-o".into(),
                "User=\"a b\"".into()
            ])
            .unwrap(),
            ["-o", "User=\"a b\""]
        );
        assert!(session_args(&["-vZ".into()]).is_err());
    }
}
