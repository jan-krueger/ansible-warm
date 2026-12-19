#!/usr/bin/python
# SPDX-License-Identifier: GPL-3.0-or-later
import os
import resource
import signal
import stat
import sys

from ansible.module_utils.basic import AnsibleModule


def kind(fd):
    try:
        mode = os.fstat(fd).st_mode
    except OSError as e:
        return "error %s" % e.errno
    for name in ("FIFO", "CHR", "REG", "SOCK", "DIR"):
        if getattr(stat, "S_IS" + name)(mode):
            return name
    return "other"


def stream(s):
    return {
        "encoding": getattr(s, "encoding", None),
        "errors": getattr(s, "errors", None),
        "line_buffering": getattr(s, "line_buffering", None),
        "write_through": getattr(s, "write_through", None),
        "buffer": type(getattr(s, "buffer", None)).__name__,
    }


def extra_fds():
    fds = {}
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        return None
    for name in names:
        fd = int(name)
        if fd > 2:
            try:
                fds[name] = os.readlink("/proc/self/fd/" + name)
            except OSError:
                pass
    return fds


def comm(pid):
    try:
        with open("/proc/%d/comm" % pid) as f:
            return f.read().strip()
    except OSError:
        return None


def main():
    module = AnsibleModule(argument_spec={}, supports_check_mode=True)
    pid = os.getpid()
    limits = {}
    for name in sorted(n for n in dir(resource) if n.startswith("RLIMIT_")):
        try:
            limits[name] = list(resource.getrlimit(getattr(resource, name)))
        except (ValueError, OSError):
            pass
    signals = {}
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGPIPE", "SIGCHLD", "SIGQUIT", "SIGUSR1", "SIGXFSZ"):
        handler = signal.getsignal(getattr(signal, name))
        signals[name] = handler if isinstance(handler, int) else getattr(handler, "__name__", repr(handler))
    module.exit_json(
        changed=False,
        env=dict(os.environ),
        cwd=os.getcwd(),
        umask=oct(os.umask(os.umask(0))),
        ids=[os.getuid(), os.geteuid(), os.getgid(), os.getegid()],
        groups=sorted(os.getgroups()),
        argv_count=len(sys.argv),
        executable=sys.executable,
        flags=[getattr(sys.flags, n) for n in ("ignore_environment", "isolated", "no_user_site", "optimize", "dont_write_bytecode", "utf8_mode") if hasattr(sys.flags, n)],
        stdin=kind(0),
        stdout=kind(1),
        stderr=kind(2),
        streams={"stdin": stream(sys.stdin), "stdout": stream(sys.stdout), "stderr": stream(sys.stderr)},
        dunder=[sys.stdin is sys.__stdin__, sys.stdout is sys.__stdout__, sys.stderr is sys.__stderr__],
        extra_fds=extra_fds(),
        limits=limits,
        signals=signals,
        session_leader=os.getsid(0) == pid,
        group_leader=os.getpgid(0) == pid,
        same_group_as_parent=os.getpgid(0) == os.getpgid(os.getppid()),
        tty=os.isatty(0) or os.isatty(1),
        parent=comm(os.getppid()),
        main_file=getattr(sys.modules.get("__main__"), "__file__", None),
    )


if __name__ == "__main__":
    main()
