use serde::{Deserialize, Serialize};

use crate::frame::Limits;

pub const CLIENT_PROTO: u32 = 2;
pub const HUB_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub proto: u32,
    pub client: String,
    pub version: String,
}

#[derive(Serialize, Debug)]
pub struct HubHello {
    pub proto: u32,
    pub hub_version: &'static str,
    pub limits: WireLimits,
    pub become_salt: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct WireLimits {
    pub json: u32,
    pub data: u32,
    pub stdin: usize,
}

impl HubHello {
    pub fn new(limits: &Limits, become_salt: Option<String>) -> Self {
        Self {
            become_salt,
            proto: CLIENT_PROTO,
            hub_version: HUB_VERSION,
            limits: WireLimits {
                json: limits.json,
                data: limits.data,
                stdin: crate::router::MAX_STDIN,
            },
        }
    }
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unsupported,
    InvalidRequest,
    NeedLaunch,
    NoMaster,
    BootstrapFailed,
    LaunchFailedEarlier,
    BecomeIncorrect,
    BecomeMissing,
    BecomeUnclear,
    AgentLost,
    AgentRetired,
    Busy,
    Failed,
    ResolveFailed,
    Protocol,
}

#[derive(Serialize, Debug)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
}
