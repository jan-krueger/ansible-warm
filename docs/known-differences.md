# Known differences from the wrapped connection plugins

ansible-warm aims to give every task the same result it would get from the
plugin it wraps: `ansible.builtin.ssh`, `community.docker.docker` or
`containers.podman.podman`. The differential suite (`tests/differential`)
runs a set of probe tasks both ways on ansible-core 2.12, 2.16, 2.19, 2.20
and devel, with and without pipelining, against ssh hosts and Debian, Alpine
and Python containers under docker and podman, and compares the results.
Everything it finds is either fixed or listed here.

When warm cannot run something exactly like the wrapped plugin, it hands the
command to that plugin instead. At `-vvv` each such handover is logged as
`ansible-warm: ... via plain ssh (reason)` (or `plain docker`, `plain
podman`), and each module that ran at vanilla speed as `ansible-warm: module
ran in the shell at vanilla speed: reason`.

## Visible in task results

- **`SUDO_COMMAND` and `_`** in a module's environment under become describe
  how the agent was started (`sudo ... python3 -c ...`), not the task's
  command.
- **The parent of a module process** is the agent, not `/bin/sh`. When the
  shell would exec the module, as busybox does in a container, vanilla's
  parent is outside the container.
- **The connection name.** `ansible_connection`, and on newer ansible-core
  the delegated connection in a result's `_ansible_delegated_vars`, say
  `jan_krueger.warm.ssh`, not `ssh` (likewise for docker and podman). Action
  plugins still see the wrapped plugin's transport.
- **Set and dict ordering of strings** repeats across tasks on the same host:
  all modules started by one agent share its hash seed. Each order is one
  that vanilla could also produce.
- **Python 3.13 tracebacks** from a module that deleted its own AnsiballZ
  file show source lines under warm, because the agent still has the code.

## Behaviour

- **`reconnection_retries` greater than 0.** When a command's ssh session
  ends with status 255, `ansible.builtin.ssh` runs the command again, up to
  `reconnection_retries` times. A command that warm ran through its agent is
  not run again: the connection failure is reported at once. With the default
  of 0 both behave the same.
- **Become, and a module killed by a signal.** sudo re-raises the signal
  that killed its child. Whether the shell under sudo passes that on depends
  on the shell and the exact command, and the agent cannot ask sudo without
  running it. Warm reports what a forking shell reports: status 128+N and a
  note naming the interpreter. The return code and stderr can differ from
  vanilla.
- **The `\r\n` after a sudo password prompt** on tty tasks is added for every
  task on an agent whose start answered a password prompt. With sudo's
  default `timestamp_type=tty` vanilla prompts in every task, so both agree.
  With `timestamp_type=global`, or credentials cached before the agent
  started, they can differ.
- **One sudo or su per host, user and become settings.** The agent for the
  become user is started with one sudo or su call and runs all later become
  tasks with the same settings, so sudo or su logs one command instead of one
  per task. Set `warm_audit` to have the agent log
  each operation to the target's syslog.
- **A become failure the become plugin does not recognise**, such as busybox
  su's `incorrect password`, ends the agent's start without a verdict. Warm
  then runs the task through `ansible.builtin.ssh`, which gives vanilla's
  result, so the become program sees one more attempt.
- **Module processes are not dumpable** and leave no core dumps, because they
  share memory with the agent, which holds earlier tasks' payloads.

## Containers

- **Become with a password under docker.** `community.docker.docker` drops
  everything it read before the become marker, which can include the start
  of the command's own output when it arrives in the same read. Warm returns
  the command's whole output.
- **A wrong or missing become password under docker**, which
  `community.docker.docker` does not recognise either, ends the agent's
  start without a verdict. Warm runs the task through the collection's
  plugin, which gives its result, so `sudo` sees one more attempt.
- **`ansible_shell_executable` other than `/bin/sh` under docker.** The agent
  starts under `/bin/sh`; `community.docker.docker` wraps every command in
  `ansible_shell_executable -c`. Modules the agent runs itself see what
  `/bin/sh` sets in the environment (for bash: `SHLVL`, `_`), not what that
  shell sets.
- **Settings the agent cannot honour** turn warm off for the task:
  podman's `privilege_escalation_method` `sudo` or `su`, a podman
  `container_timeout`, and a docker `extra_env` value that is not a string
  (the collection then reports its own error).
- **Older collections.** Below `community.docker` 3.13 and
  `containers.podman` 1.18.1 the plugins only run the collection's plugin.

## Speed

- **Pipelining.** Without it, Ansible copies each module to the host and
  runs extra commands for its temporary directory. Warm runs those over the
  agent and the module in a warm interpreter, but the extra round trips
  remain, so pipelining is still faster.
- **Interpreter startup variables** (`PYTHON*`, `LANG`, `LC_*`, `HOME`,
  `TZ`, `OPENSSL_*`, `TZDIR`) in a task's `environment` need a fresh
  interpreter, so such modules run at vanilla speed.
- **Fetch** always goes through the wrapped plugin.
- **Podman puts** go through `containers.podman.podman` when it can mount
  the container (rootful podman on the controller) and when `remote_user`
  names a group. With `remote_user` set, `podman cp` and `chown` leave the
  file in the container's default group, so puts also go through the
  collection's plugin when that user cannot give files that group (for
  example `app` in a container whose default user is root) or when the
  container has no `id` program to find it.
- **One interpreter per agent.** An agent runs modules with the interpreter
  it was started with. Tasks for the same user that name another interpreter
  run correctly, at vanilla speed.
