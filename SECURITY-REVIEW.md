# Brief for security reviewers

ansible-warm is a faster SSH connection for Ansible. Instead of a new SSH
session, `sudo` and Python interpreter per task, it keeps a small agent
running on each managed host for the length of a run, including one agent
running as root after a single `sudo`. That makes it a privileged piece of
infrastructure: treat every claim below as something to verify, not as
something already proven.

## Components

| Component | Code | Runs where, as whom |
|---|---|---|
| Connection plugin | `plugins/connection/warm.py` | Inside each Ansible worker on the controller, as the operator |
| Hub | `hub/src/` (Rust) | Controller, one per `ansible-playbook` run, as the operator. Listens on a Unix socket. |
| User agent | `agent/ansible_warm_agent.py` | Managed host, as the SSH login user, started by the hub over the existing ControlMaster |
| Root agent | same file | Managed host, as the become user, started through `sudo` over its own SSH session |

The plugin talks to the hub over a Unix socket (`server.rs`, `rundir.rs`).
The hub talks to each agent over the stdin/stdout of an `ssh` client
process (`agent.rs`, `frame.rs`). The agent source is sent over that
channel and checked by SHA-256 before it runs (`stage0` in `agent.rs`).
For become, the hub watches `sudo` output for a prompt and a success
marker and writes the password once (`BecomeState` in `agent.rs`).
Agents are keyed by host, control path, ssh arguments, become user and an
HMAC of the become settings (`router.rs`).

## Attackers and what they want

Review one boundary at a time. For each, try to reach the goal; a finding
is a way to reach it.

1. **Root on one managed host (most important).** You control everything
   the agent sends back: frames, JSON, stdout and stderr, `sudo` output,
   timing, and you can replace the agent with your own program. Goals:
   code execution on the controller; reading the become password, files or
   `no_log` data meant for another host; sending commands to another host;
   making the hub write outside the paths Ansible asked for; crashing or
   hanging the run for every host.
2. **Another local user on the controller.** Goals: talking to the hub
   socket, reading the become password from the hub, getting an agent to
   run your command, planting files or symlinks the hub or plugin will use.
3. **An unprivileged user on a managed host, or a process running as the
   login user there.** Goals: talking to the root agent, reading payloads or
   arguments, getting root through the agent.
4. **Someone who controls inventory variables or ssh arguments, but not
   the playbook code.** Goals: getting the hub to open a new SSH
   connection (it must only reuse the existing ControlMaster), changing
   how `ssh` is invoked, or running code anywhere that vanilla Ansible would
   not run with the same input.

Out of scope: malicious code already running as the operator on the
controller (it owns the SSH agent and vault anyway), and network attacks
that OpenSSH itself must stop.

## Where to look hardest

The real bugs found so far were nearly all **parser differentials**: the
hub reading some input differently from the program that also reads it.
Check every place where the hub or plugin interprets syntax that another
program interprets too, against the real program rather than its
documentation:

- ssh command-line arguments and `-o` config syntax (`session_args`,
  `config_keyword`, `check_target` in `router.rs`)
- `sudo` and PAM prompts and the success marker (`BecomeState`)
- AnsiballZ payloads and zip structure (`dedup.rs`, the agent's
  `rebuild` and `extract_zip`)
- Ansible's become wrappers, options and task behaviour
  (`plugins/connection/warm.py`)

Also: the request routing and agent reuse in `router.rs` (can one host's
or one become user's agent ever serve another?), the secret handling in
`secret.rs` and the become path, and the socket setup in `rundir.rs` and
`server.rs`.

## What counts as a finding

Show it: a failing test, or a reproduction in the lab. A finding without a
reproduction is a question, not a bug; mark it as such.

```sh
lab/lab.sh up                        # controller, jump host, targets with and without a sudo password
tests/check.sh static hub agent plugin   # static checks and unit tests
tests/differential/matrix.sh lab     # same playbooks through vanilla ssh and warm, results compared
fuzz/run.sh 60                       # cargo-fuzz targets (nightly)
```

Any behaviour different from `ansible.builtin.ssh` is a bug unless
`docs/known-differences.md` lists it. Attack only the lab containers.

## Residual risks already accepted

These are documented and are not new findings, unless you show they are
worse than described:

- With `kernel.yama.ptrace_scope=0`, a process running as the login user
  can inject into the SSH session and drive the root agent for the rest of
  the run. Vanilla has a comparable exposure: the same attacker can read
  the become password as it is piped into `sudo`.
- `put_file` follows symlinks and is not atomic, like sftp-server.
- A compromised host can forge its own module results, as with vanilla.
