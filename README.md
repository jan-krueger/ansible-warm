# ansible-warm

> Working name. Early development, not usable yet.

A faster SSH connection for Ansible: a connection plugin that keeps a small
agent running on each managed host for the length of a run, instead of
starting a new SSH session, `sudo` and Python interpreter for every task.
Built on public Ansible plugin interfaces only, so it keeps working across
ansible-core releases.

Where it cannot match `ansible.builtin.ssh` exactly, it falls back to it.
The differences that remain are listed in
[docs/known-differences.md](docs/known-differences.md).

## Lab

`lab/` is a Docker Compose test setup: a controller with 22 ms of network
delay, a jump host, and two targets behind it, one with passwordless `sudo`
and one with a `sudo` password and a slow PAM step. Keys and `known_hosts`
are generated on start and stay in `lab/.state/`.

```sh
lab/lab.sh up
lab/lab.sh bench target-a vanilla mitogen
lab/lab.sh down
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
