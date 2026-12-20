use std::sync::OnceLock;

use super::AgentError;
use crate::util::sha256_hex;

pub const AGENT_SOURCE: &[u8] = include_bytes!("../../../agent/ansible_warm_agent.py");
pub(super) const EXIT_INTEGRITY: i32 = 97;

pub fn agent_sha256() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| sha256_hex(AGENT_SOURCE))
}

pub fn valid_interpreter(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && !path.starts_with('-')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
}

pub fn stage0(interpreter: &str, source: &[u8]) -> Result<String, AgentError> {
    if !valid_interpreter(interpreter) {
        return Err(AgentError::Bootstrap(format!(
            "invalid interpreter path {interpreter:?}"
        )));
    }
    let n = source.len();
    let hash = sha256_hex(source);
    let code = format!(
        "import sys,hashlib;d=sys.stdin.buffer.read({n});\
         (len(d)=={n} and hashlib.sha256(d).hexdigest()==\"{hash}\") or sys.exit({EXIT_INTEGRITY});\
         exec(compile(d,\"ansible-warm-agent\",\"exec\"),{{\"__name__\":\"ansible_warm_agent\"}})"
    );
    Ok(format!("{interpreter} -c '{code}'"))
}
