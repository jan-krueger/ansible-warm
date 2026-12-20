use serde::Deserialize;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{AgentError, OutputSink};
use crate::json;
use crate::secret::Secret;

pub(super) const BECOME_OUTPUT: usize = 64 * 1024;

#[derive(Debug)]
pub struct BecomeTalk {
    pub success: String,
    pub output: OutputSink,
    pub answers: mpsc::Receiver<Zeroizing<Vec<u8>>>,
}

#[derive(Debug)]
pub(super) enum Answer {
    Wait,
    Password(Secret),
    Success,
    Incorrect,
    Missing,
    Abandon,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AnswerKind {
    Wait,
    Password,
    Success,
    Incorrect,
    Missing,
    Abandon,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAnswer {
    #[serde(rename = "become")]
    kind: AnswerKind,
    #[serde(default)]
    password: Option<Secret>,
}

pub(super) fn parse_answer(body: &[u8]) -> Result<Answer, AgentError> {
    let answer: WireAnswer = json::parse(body)
        .map_err(|e| AgentError::Protocol(format!("invalid become answer: {e}")))?;
    match (answer.kind, answer.password) {
        (AnswerKind::Password, Some(p)) if p.expose().contains(&b'\n') => Err(
            AgentError::Bootstrap("become password contains a newline".into()),
        ),
        (AnswerKind::Password, Some(p)) => Ok(Answer::Password(p)),
        (AnswerKind::Password, None) => Err(AgentError::Protocol(
            "a password answer needs the password".into(),
        )),
        (_, Some(_)) => Err(AgentError::Protocol(
            "only a password answer carries a password".into(),
        )),
        (AnswerKind::Wait, None) => Ok(Answer::Wait),
        (AnswerKind::Success, None) => Ok(Answer::Success),
        (AnswerKind::Incorrect, None) => Ok(Answer::Incorrect),
        (AnswerKind::Missing, None) => Ok(Answer::Missing),
        (AnswerKind::Abandon, None) => Ok(Answer::Abandon),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Marker {
    Complete,
    Pending,
    Absent,
}

#[derive(Debug, Default)]
pub(super) struct BecomeOutput {
    pub(super) out: Vec<u8>,
    pub(super) err: Vec<u8>,
}

impl BecomeOutput {
    pub(super) fn push_out(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.out, chunk)
    }

    pub(super) fn push_err(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.err, chunk)
    }

    pub(super) fn marker(&self, success: &str) -> Marker {
        let marker = success.as_bytes();
        if marker.is_empty() {
            return Marker::Absent;
        }
        let (body, ended) = match self.out.strip_suffix(b"\n") {
            Some(body) => (body, true),
            None => (self.out.as_slice(), false),
        };
        let start = body.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
        let line = body.get(start..).unwrap_or_default().trim_ascii();
        match (line == marker, ended) {
            (true, true) => Marker::Complete,
            (true, false) => Marker::Pending,
            (false, _) => Marker::Absent,
        }
    }
}

fn push_limited(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), AgentError> {
    if buf.len() + chunk.len() > BECOME_OUTPUT {
        return Err(AgentError::Handshake(
            "too much output during become".into(),
        ));
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(out: &[u8]) -> BecomeOutput {
        let mut o = BecomeOutput::default();
        o.push_out(out).unwrap();
        o
    }

    #[test]
    fn the_marker_must_be_alone_on_the_last_line() {
        let m = "BECOME-SUCCESS-k1";
        assert_eq!(
            output(b"motd\nBECOME-SUCCESS-k1\n").marker(m),
            Marker::Complete
        );
        assert_eq!(output(b"BECOME-SUCCESS-k1\r\n").marker(m), Marker::Complete);
        assert_eq!(output(b"BECOME-SUCCESS-k1").marker(m), Marker::Pending);
        assert_eq!(output(b"xBECOME-SUCCESS-k1\n").marker(m), Marker::Absent);
        assert_eq!(
            output(b"BECOME-SUCCESS-k1\nextra").marker(m),
            Marker::Absent
        );
        assert_eq!(
            output(b"BECOME-SUCCESS-k1\nextra\n").marker(m),
            Marker::Absent
        );
        assert_eq!(output(b"").marker(m), Marker::Absent);
        assert_eq!(output(b"\n").marker(""), Marker::Absent);
    }

    #[test]
    fn become_output_is_limited() {
        let mut o = BecomeOutput::default();
        o.push_err(&vec![b'x'; BECOME_OUTPUT]).unwrap();
        assert!(matches!(o.push_err(b"x"), Err(AgentError::Handshake(_))));
    }

    #[test]
    fn answers_are_parsed_strictly() {
        let ok: &[(&str, &str)] = &[
            (r#"{"become":"wait"}"#, "Wait"),
            (r#"{"become":"success"}"#, "Success"),
            (r#"{"become":"incorrect"}"#, "Incorrect"),
            (r#"{"become":"missing"}"#, "Missing"),
            (r#"{"become":"abandon"}"#, "Abandon"),
            (r#"{"become":"password","password":"pw"}"#, "Password"),
        ];
        for (body, kind) in ok {
            let got = format!("{:?}", parse_answer(body.as_bytes()).unwrap());
            assert!(got.starts_with(kind), "{got} for {body}");
        }
        for body in [
            r#"{"become":"password"}"#,
            r#"{"become":"wait","password":"pw"}"#,
            r#"{"become":"maybe"}"#,
            r#"{"become":"wait","extra":1}"#,
            "[]",
        ] {
            assert!(
                matches!(parse_answer(body.as_bytes()), Err(AgentError::Protocol(_))),
                "{body}"
            );
        }
        let e = parse_answer(br#"{"become":"password","password":"pw\nprint(1)"}"#).unwrap_err();
        assert!(e.to_string().contains("newline"), "{e}");
    }

    #[test]
    fn a_password_answer_never_shows_the_password() {
        let answer = parse_answer(br#"{"become":"password","password":"hunter2"}"#).unwrap();
        assert!(!format!("{answer:?}").contains("hunter2"));
    }
}
