# ansible-warm

Faster `ssh`, `docker` and `podman` connections for Ansible: one Python
agent per host or container and user stays up for the whole play, instead
of a new session, `sudo` and Python start-up for every task.

- Wraps `ansible.builtin.ssh`, `community.docker.docker` or
  `containers.podman.podman`; login, keys, jump hosts and engine options
  stay theirs.
- Falls back to the wrapped plugin whenever it cannot match it exactly.
- Public Ansible interfaces only; ansible-core 2.12 to `devel`.

> Early release. Try it on test systems first.

## Install

```sh
pip install ansible-warm                          # same environment as Ansible
pipx inject ansible-core ansible-warm             # pipx
uv tool install ansible-core --with ansible-warm  # uv
```

pipx or uv: name `ansible` instead of `ansible-core` if you installed that.
Wheels: Linux x86_64 and aarch64 (glibc, musl), macOS Intel and Apple
silicon; elsewhere it builds with Rust 1.85+.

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

Containers, with the same variables as the collection's plugin:

```yaml
# inventory.yml
all:
  hosts:
    web:
      ansible_connection: jan_krueger.warm.docker   # community.docker 3.13 or later
    db:
      ansible_connection: jan_krueger.warm.podman   # containers.podman 1.18.1 or later
```

Older collections: the collection's plugin runs unchanged.

- Check: `-vvv` shows `ansible-warm: agent for HOST as USER (python X) in Nms`
  for each agent start.
- Fallbacks: `-vvv` shows `ansible-warm: exec via plain ssh (REASON) total=Nms`
  for each command or file transfer handed to the wrapped plugin.
- Off: `ANSIBLE_WARM_ENABLED=false` runs only the wrapped plugin.

## Demo

![The same 30-task playbook over ansible.builtin.ssh and over jan_krueger.warm.ssh, side by side](docs/demo.gif)

Real time, in the project's lab: 30 tasks, one host behind a jump host,
22 ms latency, passwordless `sudo`.

## How much faster

| Lab run | `ansible.builtin.ssh` | `jan_krueger.warm.ssh` |
|---|---|---|
| 30-task base setup, 1 host | 25.6 s | 9.6 s |
| Same, 2 hosts, one with a `sudo` password and 0.7 s simulated PAM delay | 67 s | 10.5 s |
| One `ping` with `become`, after the first task | 368 ms | 138 ms |

Popular roles, fresh Debian 12 VM, 22 ms latency, median of three runs,
first run / repeat run:

| Role | `ansible.builtin.ssh` | Mitogen 0.3.55 | `jan_krueger.warm.ssh` |
|---|---|---|---|
| devsec.hardening.os_hardening | 105 s / 89 s | 32 s / 26 s | 42 s / 35 s |
| devsec.hardening.ssh_hardening | 16 s / 12 s | 10 s / 7.1 s | 11 s / 7.5 s |
| geerlingguy.security | 18 s / 10 s | 9.8 s / 5.1 s | 12 s / 5.7 s |
| geerlingguy.php | 46 s / 15 s | 33 s / 6.3 s | 36 s / 7.8 s |
| geerlingguy.postgresql | 33 s / 8.6 s | 30 s / 6.0 s | 30 s / 6.1 s |
| geerlingguy.nginx | 11 s / 5.7 s | 8.8 s / 4.4 s | 9.1 s / 4.1 s |

Biggest gains: many small tasks, slow `sudo`, high latency. Smallest: tasks
whose own work dominates, such as installing packages.

Containers on a local engine, per task after the first, pipelining on / off:

| Task | `community.docker.docker` | Mitogen 0.3.55 | `jan_krueger.warm.docker` |
|---|---|---|---|
| `ping` | 240 / 627 ms | 10 / 11 ms | 21 / 45 ms |
| `ping` with `become` | 245 / 627 ms | 10 / 11 ms | 22 / 65 ms |
| `command` | 266 / 577 ms | 18 / 19 ms | 41 / 63 ms |
| `copy` | 881 / 1137 ms | 26 / 27 ms | 87 / 109 ms |

| Task | `containers.podman.podman` | Mitogen 0.3.55 | `jan_krueger.warm.podman` |
|---|---|---|---|
| `ping` | 303 / 1105 ms | 11 / 11 ms | 34 / 94 ms |
| `ping` with `become` | 295 / 1166 ms | 12 / 11 ms | 47 / 107 ms |
| `command` | 326 / 1074 ms | 20 / 19 ms | 64 / 94 ms |
| `copy` | 1395 / 2276 ms | 27 / 26 ms | 149 / 183 ms |

## ansible-warm or Mitogen?

| | ansible-warm | [Mitogen](https://mitogen.networkgenomics.com/ansible_detailed.html) |
|---|---|---|
| Speed | well ahead of vanilla | faster in most of the runs above |
| Plugs in as | a connection plugin; works with every strategy, including `free` | its own strategy plugins; since ansible-core 2.19 Ansible warns that third-party strategies are deprecated |
| Modules | Ansible's unchanged payload, a fresh process per task | interpreters reused across tasks; documents its differences from vanilla |
| Connections | ssh, docker, podman | also kubectl, lxd and others |
| Become | sudo, su | also doas |

Pick Mitogen for the most speed or more connection types, ansible-warm to
stay on Ansible's own strategies and module execution.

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
    H->>R: one sudo or su starts the root agent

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

docker and podman: the hub starts agents with `docker exec -i` or
`podman exec -i` instead of over an ssh master. Nothing is installed on the
host; hub and agents exit with `ansible-playbook`.

## Compatibility

| | |
|---|---|
| ansible-core | 2.12 to `devel`; CI tests 2.12, 2.16, 2.19, 2.20, `devel` |
| Controller | Linux, macOS |
| Connections | `ssh`; `docker` with `community.docker` 3.13 or later; `podman` with `containers.podman` 1.18.1 or later |
| Managed hosts | Linux with Python 3; tested 3.7 to 3.13; containers: Debian, Alpine |
| Become methods | `sudo` and `su`; others fall back to the wrapped plugin |
| Falls back to the wrapped plugin | Windows hosts, anything not recognised exactly |
| Pipelining | Recommended. Without it modules still run warm, but Ansible's extra commands per task remain |

A differential test suite compares every result with the wrapped plugin.
Remaining differences: [docs/known-differences.md](docs/known-differences.md).

## Security

- Hub: unix socket in a `0700` directory, own user only.
- Agents: only the pipes of their ssh session or `exec`; no sockets, no
  ports.
- Login: never passes through warm.
- `become` password: sent once to the `sudo` or `su` that starts the agent,
  after the become plugin recognised the prompt, as `ansible.builtin.ssh`
  and `community.docker.docker` do; never logged or stored. The podman plugin
  never sends one, like `containers.podman.podman`.
- Auditing: `sudo` and `su` log one command per host and user, not per task;
  `warm_audit` logs every operation to the host's syslog.
- Lifetime: agents exit with their session or `exec`; the hub with
  `ansible-playbook` or after 10 idle minutes.
- Residual risk: with `kernel.yama.ptrace_scope=0`, a process of the login
  user could hijack the root agent during a run (plain Ansible: read the
  `become` password). Use `ptrace_scope` ≥ 1.
- No external security review yet.

## Options

Each plugin takes all options of the plugin it wraps, plus:

| Option | Environment | Default | |
|---|---|---|---|
| `warm_enabled` | `ANSIBLE_WARM_ENABLED` | `true` | Use the agent |
| `warm_hub` | `ANSIBLE_WARM_HUB` | `ansible-warm-hub` | Hub executable; next to Ansible's Python, then `PATH` |
| `warm_socket_dir` | `ANSIBLE_WARM_SOCKET_DIR` | `$XDG_RUNTIME_DIR/ansible-warm` or `~/.ansible/warm` | Hub socket directory |
| `warm_agent_python` | `ANSIBLE_WARM_AGENT_PYTHON` | `auto` | Agent interpreter; `auto` = the task's |
| `warm_put_max` | `ANSIBLE_WARM_PUT_MAX` | 16 MiB | Larger files go through the wrapped plugin |
| `warm_audit` | `ANSIBLE_WARM_AUDIT` | `false` | Log each operation to syslog |

`ansible.cfg`: section `[warm_connection]`, key without `warm_`
(`audit = true`). Details: `ansible-doc -t connection jan_krueger.warm.ssh`
(or `.docker`, `.podman`).

## Development

| | |
|---|---|
| `hub/` | Rust hub |
| `agent/` | Python agent |
| `python/` | Collection with the connection plugins |
| `lab/` | Docker Compose lab: controller, jump host, targets with and without a `sudo` password, `su`; privileged docker and podman engines with Debian, Alpine and Python containers |
| `tests/check.sh` | Unit tests and linters |
| `tests/differential/run.sh` | Compares results with the wrapped plugins in the lab |

```sh
lab/lab.sh up
lab/lab.sh bench target-a vanilla warm
lab/lab.sh down
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
