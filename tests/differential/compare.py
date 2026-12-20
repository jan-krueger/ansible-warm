#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import json
import re
import sys

VOLATILE_KEYS = {"start", "end", "delta", "atime", "mtime", "ctime", "inode", "ansible_job_id", "results_file"}
VOLATILE_AT = re.compile(r"^(results\[[0-9]+\]\.)?(stat\.|diff\.(before|after)\.)?$")
VOLATILE_STAT = re.compile(r"^(results\[[0-9]+\]\.)?stat\.$")
END_TASK = "final listing"
VOLATILE_ENV = {"SSH_CLIENT", "SSH_CONNECTION", "XDG_SESSION_ID"}
TEMP_NAME = re.compile(r"(\.|tmp)[A-Za-z0-9_]{8}")
SUBSTITUTIONS = [
    (re.compile(r"ansible-tmp-(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9.]+-[0-9]+-[0-9]+)"), "ansible-tmp-<id>"),
    (re.compile(r"/[^\s'\"]*?\.zip/"), "<zip>/"),
    (re.compile(r"/tmp/ansible_[A-Za-z0-9_.]+_payload_[A-Za-z0-9_]+"), "<payload-dir>"),
    (re.compile(r"\bj[0-9]+\.[0-9]+\b"), "<job>"),
    (re.compile(r"/dev/pts/[0-9]+"), "/dev/pts/<n>"),
    (re.compile(r"socket:\[[0-9]+\]"), "socket:[<inode>]"),
    (re.compile(r"\[sudo via ansible, key=[a-z]+\]"), "[sudo via ansible, key=<key>]"),
]
KNOWN = [
    (r"", r"^env ", r"^env\.SUDO_COMMAND$", "the agent's sudo command line, not the task's"),
    (r"", r"^env ", r"^env\._$", "set by the shell that started the agent"),
    (r"", r"^env ", r"^parent$", "modules are forked by the agent, not started by /bin/sh"),
    (r"^warm-(docker|podman)-alpine$", r"^env ", r"^same_group_as_parent$",
     "a module busybox execs has its parent outside the container"),
    (r"", r"", r"^_ansible_delegated_vars\.ansible_connection$", "the connection plugin's name"),
    (r"^warm-podman-", r"^(module killed under bash|module with a missing shell executable)$",
     r"^(rc|module_stderr|module_stdout|msg)$",
     "both runs go through containers.podman; podman-remote races with the module on stdin"),
    (r"^warm-(docker|podman)-alpine$", r"^behaviour as root$", r"^results\[1\]\.module_stderr$",
     "become, and a module killed by a signal: busybox under sudo execs the module"),
]


def normalize(value, path, run_roots):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in VOLATILE_KEYS and VOLATILE_AT.match(path + "." if path else ""):
                continue
            if key == "version" and VOLATILE_STAT.match(path + "."):
                continue
            if path == "env" and key in VOLATILE_ENV:
                item = "<session>"
            if key == "_original_basename" and isinstance(item, str) and TEMP_NAME.fullmatch(item):
                item = "<temp-name>"
            out[key] = normalize(item, "%s.%s" % (path, key) if path else key, run_roots)
        return out
    if isinstance(value, list):
        return [normalize(item, "%s[%d]" % (path, i), run_roots) for i, item in enumerate(value)]
    if isinstance(value, str):
        for root in run_roots:
            value = value.replace(root, "<run>")
        for pattern, replacement in SUBSTITUTIONS:
            value = pattern.sub(replacement, value)
    return value


def load(path, run_root):
    entries = {}
    seen = {}
    with open(path) as f:
        for line in f:
            entry = json.loads(line)
            key = (entry["host"], entry["task"])
            seen[key] = seen.get(key, 0) + 1
            result = normalize(entry["result"], "", [run_root])
            entries[key + (seen[key],)] = {"status": entry["status"], "result": result}
    return entries


def walk(a, b, path):
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            sub = "%s.%s" % (path, key) if path else key
            if key not in a or key not in b:
                yield sub, a.get(key, "<missing>"), b.get(key, "<missing>")
            else:
                yield from walk(a[key], b[key], sub)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from walk(x, y, "%s[%d]" % (path, i))
    elif a != b:
        yield path, a, b


def known(host, task, path):
    for host_re, task_re, path_re, reason in KNOWN:
        if re.search(host_re, host) and re.search(task_re, task) and re.search(path_re, path):
            return reason
    return None


def short(value):
    text = json.dumps(value, sort_keys=True) if not isinstance(value, str) else value
    return text if len(text) <= 400 else text[:400] + "...(%d chars)" % len(text)


def main():
    vanilla_path, warm_path, vanilla_root, warm_root, hosts = sys.argv[1:6]
    vanilla = load(vanilla_path, vanilla_root)
    warm = load(warm_path, warm_root)
    differences = 0
    for name, run in (("vanilla", vanilla), ("warm", warm)):
        for host in hosts.split(","):
            if (host, END_TASK, 1) not in run:
                print("INCOMPLETE %s: %s never reached %r" % (name, host, END_TASK))
                differences += 1
    accepted = 0
    for key in sorted(set(vanilla) | set(warm)):
        host, task, n = key
        if key not in vanilla or key not in warm:
            print("ONLY IN %s: %s / %s #%d" % ("vanilla" if key in vanilla else "warm", host, task, n))
            differences += 1
            continue
        a = dict(vanilla[key]["result"], __status=vanilla[key]["status"])
        b = dict(warm[key]["result"], __status=warm[key]["status"])
        for path, x, y in walk(a, b, ""):
            reason = known(host, task, path)
            if reason:
                accepted += 1
                continue
            differences += 1
            print("DIFF %s / %s #%d: %s\n  vanilla: %s\n  warm:    %s" % (host, task, n, path, short(x), short(y)))
    print("compared %d results: %d differences, %d known differences accepted" % (len(vanilla), differences, accepted))
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
