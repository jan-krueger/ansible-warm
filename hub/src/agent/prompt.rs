use super::{AgentError, Become};

pub(super) const BECOME_OUTPUT: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Wait,
    Answer,
    Done,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PromptScan {
    #[default]
    LineStart,
    Matching(usize),
    Elsewhere,
}

impl PromptScan {
    fn feed(&mut self, bytes: &[u8], prompt: &[u8]) -> bool {
        for &c in bytes {
            if c == b'\n' {
                *self = Self::LineStart;
                continue;
            }
            let k = match *self {
                Self::LineStart if c.is_ascii_whitespace() => continue,
                Self::LineStart => 0,
                Self::Matching(k) => k,
                Self::Elsewhere => continue,
            };
            *self = if prompt.get(k) == Some(&c) {
                Self::Matching(k + 1)
            } else {
                Self::Elsewhere
            };
            if *self == Self::Matching(prompt.len()) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default)]
pub(super) struct BecomeState {
    pub(super) out: Vec<u8>,
    pub(super) err: Vec<u8>,
    line_start: usize,
    lines_seen: usize,
    out_checked: usize,
    err_checked: usize,
    prompt_out: (usize, PromptScan),
    prompt_err: (usize, PromptScan),
    answered: bool,
}

impl BecomeState {
    pub(super) fn push_out(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.out, chunk)
    }

    pub(super) fn push_err(&mut self, chunk: &[u8]) -> Result<(), AgentError> {
        push_limited(&mut self.err, chunk)
    }

    pub(super) fn check_failures(&mut self, b: &Become, out_end: usize) -> Result<(), AgentError> {
        let (out_from, err_from) = (self.out_checked, self.err_checked);
        self.out_checked = out_end;
        self.err_checked = self.err.len();
        let out = self.out.get(..out_end).unwrap_or_default();
        let seen = |needles: &[String]| {
            needles.iter().filter(|n| !n.is_empty()).any(|n| {
                let n = n.as_bytes();
                contains_from(&self.err, err_from, n) || contains_from(out, out_from, n)
            })
        };
        if seen(&b.fail) {
            return Err(AgentError::BecomeIncorrect);
        }
        if seen(&b.missing) {
            return Err(AgentError::BecomeMissing);
        }
        Ok(())
    }

    pub(super) fn step(&mut self, b: &Become) -> Result<Step, AgentError> {
        let marker = b.success.as_bytes();
        while let Some(i) = self
            .out
            .get(self.lines_seen..)
            .and_then(|new| new.iter().position(|c| *c == b'\n'))
        {
            let end = self.lines_seen + i + 1;
            let line = self.out.get(self.line_start..end).unwrap_or_default();
            if !marker.is_empty() && line.trim_ascii() == marker {
                self.check_failures(b, self.line_start)?;
                return if self.out.len() == end {
                    Ok(Step::Done)
                } else {
                    Err(AgentError::Handshake(
                        "unexpected output after the become marker".into(),
                    ))
                };
            }
            self.line_start = end;
            self.lines_seen = end;
        }
        self.lines_seen = self.out.len();
        self.check_failures(b, self.out.len())?;
        let Some(prompt) = b.prompt.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
            return Ok(Step::Wait);
        };
        let mut prompted = false;
        for (buf, (pos, scan)) in [
            (&self.err, &mut self.prompt_err),
            (&self.out, &mut self.prompt_out),
        ] {
            prompted |= scan.feed(buf.get(*pos..).unwrap_or_default(), prompt.as_bytes());
            *pos = buf.len();
        }
        if !prompted {
            return Ok(Step::Wait);
        }
        if self.answered {
            return Err(AgentError::BecomeIncorrect);
        }
        self.answered = true;
        self.prompt_err.1 = PromptScan::LineStart;
        self.prompt_out.1 = PromptScan::LineStart;
        Ok(Step::Answer)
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

fn contains_from(haystack: &[u8], from: usize, needle: &[u8]) -> bool {
    let start = from.saturating_sub(needle.len().saturating_sub(1));
    !needle.is_empty()
        && haystack
            .get(start..)
            .is_some_and(|h| h.windows(needle.len()).any(|w| w == needle))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::agent::tests::become_spec;

    fn feed(st: &mut BecomeState, b: &Become, out: &[u8], err: &[u8]) -> Result<Step, AgentError> {
        let mut step = Ok(Step::Wait);
        for c in out {
            st.push_out(std::slice::from_ref(c))?;
            step = st.step(b);
            if !matches!(step, Ok(Step::Wait)) {
                return step;
            }
        }
        for c in err {
            st.push_err(std::slice::from_ref(c))?;
            step = st.step(b);
            if !matches!(step, Ok(Step::Wait)) {
                return step;
            }
        }
        step
    }

    #[test]
    fn become_output_is_matched_byte_by_byte_like_whole_lines() {
        let b = become_spec(Some("pw"));
        let cases: &[(&[u8], &[u8], &str)] = &[
            (b"", b"  [sudo via ansible, key=k1] password:", "Ok(Answer)"),
            (
                b"",
                b"motd [sudo via ansible, key=k1] password:",
                "Ok(Wait)",
            ),
            (b"noise\nBECOME-SUCCESS-k1\n", b"", "Ok(Done)"),
            (b"xBECOME-SUCCESS-k1\n", b"", "Ok(Wait)"),
            (b"", b"sudo: a password is required\n", "Err(BecomeMissing)"),
            (b"Sorry, try again.", b"", "Err(BecomeIncorrect)"),
        ];
        for (out, err, expected) in cases {
            let got = format!("{:?}", feed(&mut BecomeState::default(), &b, out, err));
            assert!(got.starts_with(expected), "{got} for {out:?} {err:?}");
        }
        let mut st = BecomeState::default();
        st.push_out(b"BECOME-SUCCESS-k1\nextra").unwrap();
        assert!(matches!(st.step(&b), Err(AgentError::Handshake(_))));
        let mut st = BecomeState::default();
        st.push_out(b"Sorry, try again.\nBECOME-SUCCESS-k1\n")
            .unwrap();
        assert!(matches!(st.step(&b), Err(AgentError::BecomeIncorrect)));
        let mut st = BecomeState::default();
        assert_eq!(
            feed(&mut st, &b, b"", b"[sudo via ansible, key=k1] password:").unwrap(),
            Step::Answer
        );
        assert!(matches!(
            feed(&mut st, &b, b"", b"\n[sudo via ansible, key=k1] password:"),
            Err(AgentError::BecomeIncorrect)
        ));
    }

    #[test]
    fn dripped_become_output_takes_linear_time() {
        let b = become_spec(None);
        let mut st = BecomeState::default();
        let started = std::time::Instant::now();
        for i in 0..BECOME_OUTPUT / 2 {
            let c = if i % 4000 == 3999 { b'\n' } else { b'x' };
            st.push_out(&[c]).unwrap();
            st.push_err(&[c]).unwrap();
            assert_eq!(st.step(&b).unwrap(), Step::Wait);
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn marker_must_be_a_whole_line() {
        let b = become_spec(None);
        let mut st = BecomeState::default();
        st.push_out(b"xBECOME-SUCCESS-k1\n").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Wait);
        let mut st = BecomeState::default();
        st.push_out(b"motd\nBECOME-SUCCESS-k1").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Wait);
        st.push_out(b"\r\n").unwrap();
        assert_eq!(st.step(&b).unwrap(), Step::Done);
    }
}
