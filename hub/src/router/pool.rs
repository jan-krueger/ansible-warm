use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;

use super::request::Target;
use super::{Hub, Slot};
use crate::agent::Agent;
use crate::log_info;

pub(super) fn superseded_by(old: &Target, new: &Target) -> bool {
    old.become_user.is_some()
        && old.become_user == new.become_user
        && old.become_key != new.become_key
        && old.control_path == new.control_path
        && old.host == new.host
        && old.audit == new.audit
        && old.ssh_args == new.ssh_args
}

pub const AGENT_IDLE: Duration = Duration::from_secs(600);
pub const AGENT_LIFETIME: Duration = Duration::from_secs(3600);
const FDS_PER_AGENT: u64 = 8;
const RESERVED_FDS: u64 = 64;
const MAX_AGENTS: u64 = 4096;
pub(super) fn agent_cap() -> usize {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let budget = limit.current.map_or(MAX_AGENTS, |n| {
        n.saturating_sub(RESERVED_FDS) / FDS_PER_AGENT
    });
    usize::try_from(budget.clamp(1, MAX_AGENTS)).unwrap_or(1)
}

pub(super) fn live(
    guard: &mut OwnedMutexGuard<Option<Agent>>,
    lifetime: Duration,
) -> Option<&mut Agent> {
    if guard
        .as_ref()
        .is_some_and(|a| a.is_broken() || (!lifetime.is_zero() && a.age() >= lifetime))
    {
        **guard = None;
    }
    guard.as_mut()
}

impl Hub {
    fn snapshot_slots(&self, except: Option<&Target>) -> Vec<(Target, Slot)> {
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        agents
            .iter()
            .filter(|(t, _)| Some(*t) != except)
            .map(|(t, s)| (t.clone(), Arc::clone(s)))
            .collect()
    }

    pub fn close_expired_agents(&self) {
        for (target, slot) in self.snapshot_slots(None) {
            let Ok(mut guard) = slot.try_lock_owned() else {
                continue;
            };
            let expired = guard.as_ref().is_some_and(|a| {
                a.is_broken()
                    || (!self.agent_idle.is_zero() && a.last_used().elapsed() >= self.agent_idle)
                    || (!self.agent_lifetime.is_zero() && a.age() >= self.agent_lifetime)
            });
            if expired {
                log_info!(
                    "closing the agent for {}: broken, idle or at its maximum lifetime",
                    target.host
                );
                *guard = None;
            }
        }
    }

    pub(super) fn make_room(&self, keep: &Target) {
        if self.max_agents == 0 {
            return;
        }
        let mut count: usize = 0;
        let mut idle = Vec::new();
        for (target, slot) in self.snapshot_slots(Some(keep)) {
            match slot.try_lock_owned() {
                Ok(guard) => {
                    if let Some(agent) = guard.as_ref() {
                        count += 1;
                        idle.push((agent.last_used(), target, guard));
                    }
                }
                Err(_) => count += 1,
            }
        }
        idle.sort_by_key(|(used, _, _)| *used);
        let excess = (count + 1).saturating_sub(self.max_agents);
        for (_, target, mut guard) in idle.into_iter().take(excess) {
            log_info!(
                "closing the idle agent for {} to stay within {} agents",
                target.host,
                self.max_agents
            );
            *guard = None;
        }
    }

    pub(super) fn close_superseded(&self, target: &Target) {
        for (other, slot) in self.snapshot_slots(Some(target)) {
            if !superseded_by(&other, target) {
                continue;
            }
            let Ok(mut guard) = slot.try_lock_owned() else {
                continue;
            };
            if guard.take().is_some() {
                log_info!(
                    "closing the agent for {} as {}: the become settings changed",
                    other.host,
                    other.become_user.as_deref().unwrap_or("?")
                );
            }
        }
    }
}
