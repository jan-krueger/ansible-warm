use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AgentHello {
    pub proto: u32,
    pub agent_version: String,
    pub python: String,
    pub executable: String,
    pub platform: String,
    pub uid: u32,
    pub user: String,
    pub pid: u32,
    pub dumpable: bool,
    pub capabilities: Vec<String>,
}

#[derive(Serialize, Debug)]
pub(super) struct HubToAgentHello<'a> {
    pub proto: u32,
    pub agent_sha256: &'a str,
    pub limits: WireLimits,
    pub audit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gid: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Session {
    #[default]
    Ssh,
    Exec,
    Shell(String),
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub mtime: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_group: bool,
}

#[derive(Serialize, Debug)]
pub(super) struct WireLimits {
    pub json: u32,
    pub data: u32,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentResult {
    pub rc: Option<i32>,
    pub mode: Option<String>,
    pub reason: Option<String>,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub timing: Option<BTreeMap<String, f64>>,
}

pub(super) const TIMING_ENTRIES: usize = 8;
pub(super) const MAX_REASON: usize = 512;

pub(super) fn plain_text(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}
pub(super) const TIMING_NAME: usize = 24;

pub(super) fn clean_result(mut result: AgentResult) -> AgentResult {
    result.mode = result.mode.take().filter(|m| plain_text(m, TIMING_NAME));
    result.reason = result.reason.take().filter(|r| plain_text(r, MAX_REASON));
    result.timing = result
        .timing
        .take()
        .map(clean_timing)
        .filter(|t| !t.is_empty());
    result
}

pub(super) fn clean_timing(timing: BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    timing
        .into_iter()
        .filter(|(name, ms)| {
            !name.is_empty()
                && name.len() <= TIMING_NAME
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                && ms.is_finite()
                && (0.0..=86_400_000.0).contains(ms)
        })
        .take(TIMING_ENTRIES)
        .collect()
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoteError {
    pub code: String,
    pub message: String,
}

pub(super) fn placeholder_hello() -> AgentHello {
    AgentHello {
        proto: 0,
        agent_version: String::new(),
        python: String::new(),
        executable: String::new(),
        platform: String::new(),
        uid: 0,
        user: String::new(),
        pid: 0,
        dumpable: true,
        capabilities: Vec::new(),
    }
}
