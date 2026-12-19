# ansible-warm

A faster `ssh` connection for Ansible. Instead of a new ssh session, `sudo`
and Python start-up for every task, it keeps one Python agent per host and
user running for the whole play.

- Login, keys, jump hosts and `ssh_args` stay `ansible.builtin.ssh`.
- Anything it cannot run exactly like `ansible.builtin.ssh` falls back to it.
- Public Ansible interfaces only. ansible-core 2.12 to `devel`.

> Version 0.1. Try it on test systems first.

## Install

```sh
pip install ansible-warm                          # same environment as Ansible
pipx inject ansible-core ansible-warm             # pipx
uv tool install ansible-core --with ansible-warm  # uv
```

With pipx or uv, use `ansible` instead of `ansible-core` if that is what you
installed. Wheels: Linux x86_64 and aarch64 (glibc and musl), macOS Intel
and Apple silicon. Other platforms build from source with Rust 1.85+.

## Use

```ini
# ansible.cfg
[defaults]
transport = jan_krueger.warm.ssh

[ssh_connection]
pipelining = True
```

Or `ansible-playbook -c jan_krueger.warm.ssh`, or
`ansible_connection: jan_krueger.warm.ssh` in the inventory.

- Check: `-vvv` shows `ansible-warm: agent for HOST as USER (python X) in Nms`.
- Off: `ANSIBLE_WARM_ENABLED=false` makes it plain `ansible.builtin.ssh`.

## Demo

![The same 30-task playbook over ansible.builtin.ssh and over jan_krueger.warm.ssh, side by side](docs/demo.gif)

Real time, recorded in the project's lab: 30 tasks, one host behind a jump
host with 22 ms latency, passwordless `sudo`.

## How much faster

| Lab run | `ansible.builtin.ssh` | `jan_krueger.warm.ssh` |
|---|---|---|
| 30-task base setup, 1 host | 25.6 s | 9.6 s |
| Same, 2 hosts, one with a `sudo` password and 0.7 s simulated PAM delay | 67 s | 10.5 s |
| One `ping` with `become`, after the first task | 368 ms | 138 ms |

Gains are largest with many small tasks, slow `sudo` and high latency, and
small when a task's own work dominates, such as installing packages.

## How it works

```mermaid
sequenceDiagram
    box Controller
        participant P as task<br/>(warm plugin)
        participant S as ansible.builtin.ssh
        participant H as ansible-warm-hub
    end
    box Managed host
        participant U as agent<br/>(login user)
        participant R as agent<br/>(root)
    end

    Note over P,R: First task on a host
    P->>S: log in as usual (keys, jump hosts, prompts)
    S-->>P: ssh ControlMaster is up
    P->>H: start the hub, once per run
    H->>U: new session over the master,<br/>agent source on stdin, SHA-256 checked

    Note over P,R: First become task
    P->>H: run this module as root
    H->>R: one sudo starts the root agent

    Note over P,R: Every task after that
    P->>H: module and arguments, over a unix socket
    H->>R: one frame, module code only if not cached
    R->>R: fork, module_utils already imported
    R-->>H: result
    H-->>P: result

    opt warm cannot run it exactly like ssh
        P->>S: run it the way ansible.builtin.ssh does
    end
```

Nothing is installed on the host. Hub and agents exit with `ansible-playbook`.

## Compatibility

| | |
|---|---|
| ansible-core | 2.12 to `devel`; CI tests 2.12, 2.16, 2.19, 2.20, `devel` |
| Controller | Linux, macOS |
| Managed hosts | Linux with Python 3; tested 3.7 to 3.13 |
| Falls back to `ansible.builtin.ssh` | Windows hosts, become methods other than `sudo`, anything not recognised exactly |
| Pipelining | Recommended. Without it modules still run warm, but Ansible's extra commands per task remain |

A differential test suite runs the same tasks both ways and compares the
results. Remaining differences: [docs/known-differences.md](docs/known-differences.md).

## Security

- Hub: unix socket only, in a `0700` directory, own user only.
- Agents: only the pipes of their ssh sessions; no sockets, no ports.
- Credentials: login never passes through warm. A `become` password goes
  once to the `sudo` that starts the root agent; never logged or stored.
- Auditing: `sudo` logs one command per host and user, not per task.
  `warm_audit` logs every operation to the host's syslog.
- Lifetime: agents exit with their ssh session, the hub with
  `ansible-playbook` or after 10 idle minutes.
- Residual risk: with `kernel.yama.ptrace_scope=0`, a process of the login
  user could hijack the session and use the root agent during a run (plain
  Ansible: it could read the `become` password). Use `ptrace_scope` ≥ 1.
- No external security review yet.

## Options

All `ansible.builtin.ssh` options, plus:

| Option | Environment | Default | |
|---|---|---|---|
| `warm_enabled` | `ANSIBLE_WARM_ENABLED` | `true` | Use the agent |
| `warm_hub` | `ANSIBLE_WARM_HUB` | `ansible-warm-hub` | Hub executable; next to Ansible's Python, then `PATH` |
| `warm_socket_dir` | `ANSIBLE_WARM_SOCKET_DIR` | `$XDG_RUNTIME_DIR/ansible-warm` or `~/.ansible/warm` | Hub socket directory |
| `warm_agent_python` | `ANSIBLE_WARM_AGENT_PYTHON` | `auto` | Agent interpreter; `auto` = the task's |
| `warm_put_max` | `ANSIBLE_WARM_PUT_MAX` | 16 MiB | Larger files go through `ansible.builtin.ssh` |
| `warm_audit` | `ANSIBLE_WARM_AUDIT` | `false` | Log each operation to syslog |

In `ansible.cfg`: section `[warm_connection]`, key without `warm_`
(`audit = true`). Details: `ansible-doc -t connection jan_krueger.warm.ssh`.

## Development

| | |
|---|---|
| `hub/` | Rust hub |
| `agent/` | Python agent |
| `python/` | Collection with the connection plugin |
| `lab/` | Docker Compose lab: controller, jump host, targets with and without a `sudo` password |
| `tests/check.sh` | Unit tests and linters |
| `tests/differential/run.sh` | Compares results with `ansible.builtin.ssh` in the lab |

```sh
lab/lab.sh up
lab/lab.sh bench target-a vanilla warm
lab/lab.sh down
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
