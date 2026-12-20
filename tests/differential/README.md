# Differential tests

Runs one probe playbook against the lab targets with the plain `ssh`
connection and with `warm`, records every task result, and compares the two
runs field by field. Any difference fails the run unless it is listed as
known in `compare.py`.

- `probes.yml`: the tasks. Environment, identity, stdio, signals, tracebacks,
  commands, scripts, uploads, templates, file states, fetch, async, become
  with and without a password, and su (to root and to another user, with
  flags, with become_exe, with a wrong and without a password).
- `library/probe_env.py`, `library/probe_behave.py`: modules that report
  what a module sees and does things vanilla Ansible handles in a specific
  way.
- `callback_plugins/record.py`: writes each result as one JSON line.
- `compare.py`: normalizes volatile values (times, temp names, ports) and
  prints the differences.
- `run.sh`: runs inside a controller that can reach the lab, with and
  without pipelining. It lists every exec, put and fetch warm sent over
  plain ssh, and every module it ran at vanilla speed, as "task: reason".
  It fails when one of them, or an ansible-warm warning, is not matched by
  `expected-fallbacks` (one regex per line), or when a host never got an
  agent, so a silent loss of speed fails even when the results match.
- `matrix.sh`: runs `run.sh` for several ansible-core versions, each in its
  own container with a cached virtualenv (`tests/with-ansible.sh`), against
  the targets with the Pythons that version supports: the 3.11 targets plus
  `target-py37` (2.12 to 2.16), `target-py38` (2.17 to 2.20) and
  `target-py313` (2.17 and later). Any failed playbook fails the run.

```sh
lab/lab.sh up && lab/lab.sh build-hub
tests/differential/matrix.sh                 # 2.12 2.16 lab 2.20 devel
tests/differential/matrix.sh 2.16            # one version
```

Results go to `lab/.state/diff/`: per run a `.jsonl` of results, the
`-vvv` log, the fetched files, and a `.diff` per version and pipelining
mode.

## Known differences

| Field | Why |
|---|---|
| `SUDO_COMMAND` in a module's environment | describes the agent's launch, not the task's |
| `_` in a module's environment | set by the shell that started the agent |
| the module's parent process | modules are forked by the agent, not started by `/bin/sh` |

Not compared: at `-vvvv` the ssh connection runs ssh with `-vvv`, and up to
ansible-core 2.18 that debug output ends up in each task's stderr. Warm starts
no ssh per task, so the suite runs at `-vvv`.
