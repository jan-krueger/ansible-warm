use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;

pub const MAX_DEPTH: usize = 16;

#[derive(Debug)]
pub enum JsonError {
    TooDeep,
    Invalid(serde_json::Error),
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooDeep => write!(f, "JSON nesting deeper than {MAX_DEPTH}"),
            Self::Invalid(e) => {
                let kind = match e.classify() {
                    serde_json::error::Category::Io => "read error",
                    serde_json::error::Category::Syntax => "syntax error",
                    serde_json::error::Category::Data => "unexpected type or field",
                    serde_json::error::Category::Eof => "truncated input",
                };
                write!(
                    f,
                    "invalid JSON: {kind} at line {} column {}",
                    e.line(),
                    e.column()
                )
            }
        }
    }
}

impl std::error::Error for JsonError {}

pub fn check_depth(bytes: &[u8], max: usize) -> Result<(), JsonError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return Err(JsonError::TooDeep);
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

pub fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, JsonError> {
    check_depth(bytes, MAX_DEPTH)?;
    serde_json::from_slice(bytes).map_err(JsonError::Invalid)
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, JsonError> {
    serde_json::to_vec(value).map_err(JsonError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[test]
    fn errors_never_quote_the_offending_value() {
        #[derive(Deserialize, Debug)]
        #[allow(dead_code)]
        struct Request {
            password: String,
        }
        for body in [
            &br#"{"password": 987654321}"#[..],
            br#"{"password": 98765.4321}"#,
            br#"{"password": ["secret-in-list"]}"#,
            br#"{"password": "unterminated-secret"#,
        ] {
            let text = parse::<Request>(body).unwrap_err().to_string();
            for secret in ["987654321", "98765", "secret"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }

    fn nested(n: usize) -> String {
        "[".repeat(n) + &"]".repeat(n)
    }

    #[test]
    fn depth_limit() {
        assert!(check_depth(nested(16).as_bytes(), 16).is_ok());
        assert!(matches!(
            check_depth(nested(17).as_bytes(), 16),
            Err(JsonError::TooDeep)
        ));
    }

    #[test]
    fn brackets_inside_strings_do_not_count() {
        let s = format!("{{\"a\":\"{}\\\"{}\"}}", "[".repeat(100), "{".repeat(100));
        assert!(check_depth(s.as_bytes(), 2).is_ok());
    }

    #[test]
    fn parse_rejects_deep_json_before_serde() {
        let deep = format!("{{\"a\":{}}}", nested(20));
        assert!(matches!(
            parse::<serde_json::Value>(deep.as_bytes()),
            Err(JsonError::TooDeep)
        ));
    }

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    struct Strict {
        #[allow(dead_code)]
        a: u32,
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(parse::<Strict>(b"{\"a\":1}").is_ok());
        assert!(matches!(
            parse::<Strict>(b"{\"a\":1,\"b\":2}"),
            Err(JsonError::Invalid(_))
        ));
    }
}
