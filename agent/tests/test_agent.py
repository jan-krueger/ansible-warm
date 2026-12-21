# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("agent_under_test", os.path.join(HERE, "..", "ansible_warm_agent.py"))
agent_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent_mod)

WRAPPER = '''#!/usr/bin/python3
import sys


def _ansiballz_main(zip_data, ansible_module):
    import base64
    import os
    import runpy
    import shutil
    import tempfile
    d = tempfile.mkdtemp()
    try:
        p = os.path.join(d, "payload.zip")
        with open(p, "wb") as f:
            f.write(base64.b64decode(zip_data))
        sys.path.insert(0, p)
        runpy.run_module("ansible.modules.probe", run_name="__main__", alter_sys=True)
    finally:
        shutil.rmtree(d)


if __name__ == "__main__":
    _ansiballz_main(
ansible_module='ansible.builtin.probe',
zip_data='%s',
)
'''

MODULE = '''import json
import sys
from ansible.module_utils.basic import VALUE
print(json.dumps({"value": VALUE, "argv": sys.argv[1:]}))
sys.exit(%d)
'''


def build_payload(value, rc=0, extra=""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ansible/__init__.py", "")
        z.writestr("ansible/module_utils/__init__.py", "")
        z.writestr("ansible/module_utils/basic.py", "VALUE = %r\n" % value)
        z.writestr("ansible/modules/__init__.py", "")
        z.writestr("ansible/modules/probe.py", MODULE % rc + extra)
    return (WRAPPER % base64.b64encode(buf.getvalue()).decode()).encode()


def build_custom(module, files=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ansible/__init__.py", "")
        z.writestr("ansible/module_utils/__init__.py", "")
        z.writestr("ansible/module_utils/basic.py", "VALUE = 'v1'\n")
        z.writestr("ansible/modules/__init__.py", "")
        z.writestr("ansible/modules/probe.py", module)
        for name, data in (files or {}).items():
            z.writestr(name, data)
    return (WRAPPER % base64.b64encode(buf.getvalue()).decode()).encode()


INSPECT = """import json, pkgutil, sys
from ansible.module_utils import helper
print(json.dumps({
    "loader": type(__loader__).__name__,
    "file": __file__.split(".zip/", 1)[1],
    "helper": helper.WHO,
    "data": pkgutil.get_data("ansible.module_utils", "data.txt").decode(),
}))
"""

SHUTDOWN = """import atexit, sys, threading, time
def late():
    time.sleep(0.2)
    print("from-thread")
    sys.stdout.flush()
atexit.register(lambda: print("from-atexit"))
threading.Thread(target=late).start()
print("from-module")
"""

FAILING = """import sys
def boom():
    raise RuntimeError("marker-error")
boom()
"""


def run_like_vanilla(payload):
    return subprocess.run([sys.executable], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=agent_mod.launch_environ())


def vanilla(payload):
    proc = run_like_vanilla(payload)
    return proc.returncode, proc.stdout


class WrapperFormatTests(unittest.TestCase):
    def test_the_zip_and_module_name_are_found_in_every_ansiballz_layout(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("ansible/__init__.py", "")
        data = base64.b64encode(buf.getvalue())
        layouts = {
            "2.12": b'    ZIPDATA = """' + data + b'"""\n'
                    b"        temp_path = tempfile.mkdtemp(prefix='ansible_ping_payload_')\n",
            "2.13-2.18": b"    ZIPDATA = '" + data + b"'\n"
                         b"        temp_path = tempfile.mkdtemp(prefix='ansible_' + 'ping' + '_payload_')\n",
            "2.19+": b"    _ansiballz_main(\nzip_data='" + data + b"',\nansible_module='ping',\n)\n",
        }
        for version, payload in layouts.items():
            self.assertEqual(agent_mod.extract_zip(payload), buf.getvalue(), version)
            self.assertEqual(agent_mod.module_name(payload), "ping", version)


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.workdir = tempfile.mkdtemp()
        self.agent = agent_mod.Agent(None, self.workdir)
        for name in [n for n in sys.modules if n == "ansible" or n.startswith("ansible.")]:
            del sys.modules[name]

    def tearDown(self):
        shutil.rmtree(self.workdir, ignore_errors=True)
        for name in [n for n in sys.modules if n == "ansible" or n.startswith("ansible.")]:
            del sys.modules[name]

    def run_payload(self, payload, executable="/bin/sh"):
        raw = agent_mod.extract_zip(payload)
        self.assertIsNotNone(raw)
        self.timing = {}
        return self.agent.run_payload(payload, raw, self.timing, executable, sys.executable)

    def exec_op(self, header, payload):
        sent = io.BytesIO()
        self.agent.ch = agent_mod.Channel(io.BytesIO(), sent)
        self.agent.op_exec(1, header, payload)
        reader = agent_mod.Channel(io.BytesIO(sent.getvalue()), io.BytesIO())
        streams = {agent_mod.STDOUT: b"", agent_mod.STDERR: b""}
        while True:
            kind, _, body = reader.recv()
            if kind == agent_mod.RESULT:
                return json.loads(body.decode()), streams[agent_mod.STDOUT], streams[agent_mod.STDERR]
            streams[kind] += body

    @unittest.skipUnless(os.path.exists("/proc/self/environ"), "needs /proc")
    def test_shell_commands_get_the_environment_the_agent_started_with(self):
        probe = (
            "import importlib.util, os, sys\n"
            "spec = importlib.util.spec_from_file_location('probe', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "env = m.launch_environ()\n"
            "for run in (lambda: m.run_shell('/bin/sh', 'echo ${LC_CTYPE-unset}', b'', env),\n"
            "            lambda: m.run_tty('/bin/sh', 'echo ${LC_CTYPE-unset}', None, env)):\n"
            "    print(os.environ.get('LC_CTYPE', 'unset'), run()[1].decode().strip())\n"
        )
        env = {"PATH": os.environ["PATH"], "LC_ALL": "", "LANG": "C"}
        out = subprocess.run([sys.executable, "-c", probe, os.path.join(HERE, "..", "ansible_warm_agent.py")],
                             env=env, stdout=subprocess.PIPE, check=True).stdout.decode().split("\n")
        for line in filter(None, out):
            seen_by_agent, seen_by_shell = line.split()
            self.assertEqual(seen_by_shell, "unset", line)
        self.assertEqual(len(list(filter(None, out))), 2)

    @unittest.skipUnless(os.path.exists("/proc/self/status"), "needs /proc")
    def test_commands_start_with_default_signal_dispositions_like_sshd_gives(self):
        script = "grep -E '^Sig(Ign|Blk)' /proc/self/status"
        with open("/proc/self/status") as f:
            ours = dict((line.split()[0], int(line.split()[1], 16)) for line in f if line.startswith(("SigIgn:", "SigBlk:")))
        python_ignores = sum(1 << (getattr(signal, n) - 1) for n in ("SIGPIPE", "SIGXFZ", "SIGXFSZ") if hasattr(signal, n))
        expected = {"SigIgn:": ours["SigIgn:"] & ~python_ignores, "SigBlk:": ours["SigBlk:"]}
        for run in (lambda: agent_mod.run_shell("/bin/sh", script, b""),
                    lambda: agent_mod.run_tty("/bin/sh", script, None)):
            rc, out, _ = run()
            seen = dict((line.split()[0], int(line.split()[1], 16)) for line in out.decode().splitlines())
            self.assertEqual((rc, seen), (0, expected))

    def test_modules_start_with_the_signal_mask_the_agent_had(self):
        self.run_payload(build_payload("v1"))
        payload = build_custom("print([l.split()[1] for l in open('/proc/self/status') if l.startswith('SigBlk:')][0])\n")
        with open("/proc/self/status") as f:
            ours = [line.split()[1] for line in f if line.startswith("SigBlk:")][0]
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual((rc, out.decode().strip(), mode), (0, ours, "warm"), err)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), set())

    def test_a_shell_killed_by_a_signal_ends_the_session_like_ssh_reports_it(self):
        for run in (lambda: agent_mod.run_shell("/bin/sh", "kill -9 $$", b""),
                    lambda: agent_mod.run_tty("/bin/sh", "kill -9 $$", None)):
            self.assertEqual(run()[0], 255)
        self.assertEqual(agent_mod.run_shell("/bin/sh", "sh -c 'kill -9 $$'; echo $?", b"")[:2], (0, b"137\n"))

    def test_a_killed_shell_is_reported_the_way_the_transport_reports_it(self):
        self.assertEqual(agent_mod.run_shell("/bin/sh", "kill -9 $$", b"", None, "exec"), (137, b"", b""))
        self.assertEqual(agent_mod.run_tty("/bin/sh", "kill -9 $$", None, None, "exec")[0], 137)
        wrapped = subprocess.run(["/bin/sh", "-c", "/bin/sh -c 'kill -9 $$'"], stderr=subprocess.PIPE)
        rc, out, err = agent_mod.run_shell("/bin/sh", "kill -9 $$", b"", None, {"shell": "/bin/sh"})
        expected = 128 - wrapped.returncode if wrapped.returncode < 0 else wrapped.returncode
        self.assertEqual((rc, out, err), (expected, b"", wrapped.stderr))

    def test_a_shell_without_stdin_reads_dev_null(self):
        self.assertEqual(agent_mod.run_shell("/bin/sh", "readlink /proc/self/fd/0", None)[1], b"/dev/null\n")
        self.assertTrue(agent_mod.run_shell("/bin/sh", "readlink /proc/self/fd/0", b"")[1].startswith(b"pipe:"))

    def test_a_shell_leads_its_session_when_the_engine_started_it(self):
        lead = "[ $$ = $(cut -d' ' -f6 /proc/$$/stat) ] && echo leader || echo member"
        self.assertEqual(agent_mod.run_shell("/bin/sh", lead, b"", None, "exec")[1], b"leader\n")
        self.assertEqual(agent_mod.run_shell("/bin/sh", lead, b"", None, "ssh")[1], b"member\n")
        outer = subprocess.run(["/bin/sh", "-c", "/bin/sh -c %s" % shlex.quote(lead)], stdout=subprocess.PIPE,
                               start_new_session=True)
        self.assertEqual(agent_mod.run_shell("/bin/sh", lead, b"", None, {"shell": "/bin/sh"})[1], outer.stdout)

    def test_only_known_sessions_are_accepted(self):
        for session in ("ssh", "exec", {"shell": "/bin/sh"}):
            self.assertTrue(agent_mod.valid_session(session), session)
        for session in ("tty", None, ["exec"], {"shell": "sh"}, {"shell": "/bin/sh", "x": 1}, {"shell": 1}):
            self.assertFalse(agent_mod.valid_session(session), session)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
    def test_what_the_shell_changes_in_the_environment_is_learned(self):
        env = {"PATH": os.environ["PATH"], "SHLVL": "3", "KEEP": "1"}
        changes = agent_mod.shell_env_changes("/bin/bash", sys.executable, env)
        self.assertEqual(changes.get("SHLVL"), "4")
        self.assertNotIn("KEEP", changes)
        self.assertNotIn("PATH", changes)
        self.assertEqual(agent_mod.shell_env_changes("/bin/missing-shell", sys.executable, env), {})

    def test_a_shell_that_cannot_start_is_reported_as_not_run(self):
        with self.assertRaises(agent_mod.OpError):
            agent_mod.run_shell("/bin/missing-shell", "true", b"")
        for executable in ("/bin/missing-shell", "/etc/passwd", "/tmp"):
            with self.assertRaises(agent_mod.OpError):
                self.exec_op({"cmd": "true", "executable": executable}, b"")

    def test_tty_commands_see_ssh_tty_like_an_ssh_session_with_a_tty(self):
        script = 'echo "${SSH_TTY-unset}"; tty'
        base = {"PATH": os.environ["PATH"]}
        rc, out, _ = agent_mod.run_tty("/bin/sh", script, None, dict(base, SSH_CONNECTION="a 1 b 22"))
        seen, tty = out.decode().split()
        self.assertEqual((rc, seen), (0, tty))
        self.assertTrue(tty.startswith("/dev/"), tty)
        rc, out, _ = agent_mod.run_tty("/bin/sh", script, None, base)
        self.assertEqual(out.decode().split()[0], "unset")
        rc, out, _ = agent_mod.run_tty("/bin/sh", script, None, dict(base, SSH_CONNECTION="a", SSH_TTY="mine"))
        self.assertEqual(out.decode().split()[0], "mine")
        rc, out, _ = agent_mod.run_shell("/bin/sh", script, b"", dict(base, SSH_CONNECTION="a 1 b 22"))
        self.assertEqual(out.decode().split()[0], "unset")

    def test_module_stdio_and_main_match_vanilla(self):
        module = (
            "import json, os, sys\n"
            "sys.__stdout__.write('via-dunder\\n')\n"
            "print('via-print')\n"
            "os.write(1, b'via-fd\\n')\n"
            "sys.stderr.write('err-line\\n')\n"
            "os.write(2, b'err-fd\\n')\n"
            "print(json.dumps([os.environ['PROBE_MAIN'], sys.stdout.encoding, sys.stdout.errors, sys.stdin.errors,\n"
            "                  sys.stdout.line_buffering, sys.stderr.line_buffering, sys.stdout is sys.__stdout__,\n"
            "                  type(sys.stdout.buffer).__name__, __import__('stat').S_IFMT(os.fstat(0).st_mode),\n"
            "                  sys.stdin.read()]))\n"
        )
        payload = build_custom(module).replace(
            b"        sys.path.insert(0, p)\n",
            b"        import __main__\n"
            b"        os.environ['PROBE_MAIN'] = repr((sys.argv, getattr(__main__, '__file__', None),\n"
            b"            sys._getframe(1).f_code.co_filename, __main__.__spec__, __main__.__cached__))\n"
            b"        sys.path.insert(0, p)\n",
        )
        result, out, err = self.exec_op({"cmd": sys.executable, "python": sys.executable}, payload)
        self.assertEqual(result["mode"], "warm")
        proc = run_like_vanilla(payload)
        self.assertEqual((result["rc"], out, err), (proc.returncode, proc.stdout, proc.stderr))

    def test_a_module_that_gets_sigterm_dies_like_vanilla(self):
        agent_mod.stop_on_signals()
        self.addCleanup(agent_mod.restore_signals)
        payload = build_custom("import os, signal\nprint('before')\nos.kill(os.getpid(), signal.SIGTERM)\n")
        for shell in [sh for sh in ("/bin/sh", "/bin/bash") if os.path.exists(sh)]:
            for cmd in (sys.executable + " && sleep 0", sys.executable, "LANG=C " + sys.executable):
                result, out, _ = self.exec_op({"cmd": cmd, "python": sys.executable, "executable": shell}, payload)
                self.assertEqual(result["mode"], "warm")
                proc = subprocess.run([shell, "-c", cmd], input=payload, stdout=subprocess.PIPE)
                expected = 255 if proc.returncode < 0 else proc.returncode
                self.assertEqual((result["rc"], out), (expected, proc.stdout), (shell, cmd))

    def test_a_killed_module_under_become_keeps_the_shell_status(self):
        payload = build_custom("import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n")
        result, _, _ = self.exec_op({"cmd": sys.executable, "python": sys.executable, "executable": "/bin/sh",
                                     "become": True}, payload)
        self.assertEqual((result["mode"], result["rc"]), ("warm", 143))

    def test_a_module_the_shell_would_exec_starts_like_the_shell_left_it(self):
        payload = build_custom(
            "import os, signal\n"
            "print(os.getsid(0) == os.getpid(), signal.getsignal(signal.SIGQUIT) == signal.SIG_IGN)\n")
        for cmd in (sys.executable, sys.executable + " && sleep 0"):
            for shell in [s for s in ("/bin/sh", "/bin/bash") if os.path.exists(s)]:
                vanilla_run = subprocess.run([shell, "-c", cmd], input=payload, stdout=subprocess.PIPE,
                                             start_new_session=True, preexec_fn=agent_mod.default_exec_signals)
                result, out, _ = self.exec_op({"cmd": cmd, "python": sys.executable, "executable": shell,
                                               "session": "exec"}, payload)
                self.assertEqual((result["mode"], out), ("warm", vanilla_run.stdout), (cmd, shell))

    def test_the_exec_probe_sees_what_the_exec_would_see(self):
        self.assertEqual(agent_mod.exec_shape("/bin/sh", "A=1 /usr/bin/python3 && sleep 0", "/usr/bin/python3"),
                         ("/bin/sh", "A=1 ", " && sleep 0"))
        self.assertIsNone(agent_mod.exec_shape("/bin/sh", "/usr/bin/python3 -u", "/usr/bin/python3"))
        self.assertEqual(agent_mod.probe_exec("/bin/sh", "", " && sleep 0"), agent_mod.NO_EXEC)
        self.assertEqual(agent_mod.probe_exec("/bin/missing-shell"), agent_mod.NO_EXEC)
        execs, ignored = agent_mod.probe_exec("/bin/sh", "trap '' USR1; exec ")
        self.assertEqual((execs, signal.SIGUSR1 in ignored), (True, True))

    def test_module_tracebacks_match_vanilla(self):
        payload = build_custom(FAILING)
        result, out, err = self.exec_op({"cmd": sys.executable, "python": sys.executable}, payload)
        self.assertEqual(result["mode"], "warm")
        proc = run_like_vanilla(payload)
        zips = re.compile(rb"/\S+?\.zip/")

        def frames(text):
            return [zips.sub(b"<zip>/", line) for line in text.splitlines()]

        self.assertEqual((result["rc"], out, frames(err)), (proc.returncode, proc.stdout, frames(proc.stderr)))

    def test_audit_lines_never_contain_the_command_text(self):
        logged = []
        self.agent.audit = True
        self.agent.log = logged.append
        result, out, _ = self.exec_op({"cmd": "echo hunter2-secret"}, b"")
        self.assertEqual((result["rc"], out), (0, b"hunter2-secret\n"))
        self.assertEqual(logged, ["exec mode=shell rc=0 cmd_bytes=19"])

    def test_task_environment_reaches_the_module_like_the_shell_prefix(self):
        self.run_payload(build_payload("v1"))
        module = "import os\nfor k in ('http_proxy', 'ODD', 'PATH', 'LANG', 'PYTHONDONTWRITEBYTECODE'):\n    print(k, os.environ.get(k))\n"
        payload = build_custom(module)
        odd = "it's $HOME `x` \"q\" \\ \n end"
        cases = (
            ({"http_proxy": "http://proxy:3128", "ODD": odd, "PATH": "/opt/x:" + os.environ["PATH"]}, "warm"),
            ({"http_proxy": "http://proxy:3128", "LANG": "C"}, "shell"),
            ({"PYTHONDONTWRITEBYTECODE": "1"}, "shell"),
            ({"OPENSSL_CONF": "/dev/null"}, "shell"),
            ({"TZDIR": "/nonexistent"}, "shell"),
        )
        for env, mode in cases:
            cmd = " ".join("%s=%s" % (k, shlex.quote(v)) for k, v in env.items()) + " " + sys.executable
            header = {"cmd": cmd, "python": sys.executable, "env": env}
            result, out, err = self.exec_op(header, payload)
            expected = subprocess.run(["/bin/sh", "-c", cmd], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((result["rc"], out, err), (expected.returncode, expected.stdout, expected.stderr), env)
            self.assertEqual(result["mode"], mode, env)
            self.assertEqual(result.get("reason"), None if mode == "warm" else "%s needs a fresh interpreter" % sorted(
                k for k in env if k != "http_proxy")[0], env)
            self.assertIn(b"http_proxy " + (b"http://proxy:3128" if "http_proxy" in env else b"None"), out)
            self.assertNotIn("ODD", os.environ)

    def test_every_module_run_gets_its_own_random_state(self):
        self.run_payload(build_payload("v1"))
        payload = build_custom("import random\nprint(random.random(), random.getrandbits(64))\n")
        outputs = set()
        for _ in range(3):
            rc, out, err, mode = self.run_payload(payload)
            self.assertEqual((rc, mode), (0, "warm"), err)
            outputs.add(out)
        self.assertEqual(len(outputs), 3)

    def test_shell_runs_of_modules_say_why(self):
        self.run_payload(build_payload("v1"))
        payload = build_custom("print('hi')\n")
        other = os.path.join(self.workdir, "python9")
        os.symlink("/bin/sh", other)
        cases = (
            ({"python": other}, "interpreter %s, the agent runs %s" % (other, sys.executable)),
            ({"python": sys.executable}, None),
            ({"python": None}, None),
        )
        for header, reason in cases:
            result, out, err = self.exec_op(dict(header, cmd="cat >/dev/null; echo hi"), payload)
            self.assertEqual(result.get("reason"), reason, header)
        result, out, err = self.exec_op({"cmd": "cat >/dev/null", "python": sys.executable}, b"#!/bin/sh\necho\n")
        self.assertEqual((result["mode"], result.get("reason")), ("shell", "not an AnsiballZ payload"))

    def dedup_request(self, payload, known=False):
        start = payload.index(b"zip_data='") + len(b"zip_data='")
        end = payload.index(b"'", start)
        raw = base64.b64decode(payload[start:end])
        spec = {"sha256": sha(payload), "prefix": start, "suffix": len(payload) - end}
        if known:
            spec["parts"] = [["r", sha(raw)]]
            data = payload[:start] + payload[end:]
        else:
            spec["parts"] = [["n", sha(raw), len(raw)]]
            spec["keep"] = sha(raw)
            data = payload[:start] + raw + payload[end:]
        return {"cmd": "/bin/sh -c 'cat >/dev/null'", "python": sys.executable, "dedup": spec}, data

    def test_a_deduplicated_module_runs_warm_first_in_full_then_by_reference(self):
        payload = build_payload("v1")
        expected = self.exec_op({"cmd": "/bin/sh -c 'cat >/dev/null'", "python": sys.executable}, payload)
        for known in (False, True):
            result, out, err = self.exec_op(*self.dedup_request(payload, known))
            self.assertEqual((result["mode"], result["rc"], out, err), ("warm", expected[0]["rc"]) + expected[1:],
                             known)
            self.assertIn("rebuild", result["timing"])

    def test_a_dedup_mismatch_is_refused_and_forgets_every_blob(self):
        payload = build_payload("v1")
        self.exec_op(*self.dedup_request(payload))
        self.assertTrue(len(self.agent.blobs))
        header, data = self.dedup_request(payload, known=True)
        header["dedup"]["sha256"] = "0" * 64
        with self.assertRaises(agent_mod.DedupMismatch) as caught:
            self.exec_op(header, data)
        self.assertEqual(caught.exception.code, "dedup_mismatch")
        self.assertEqual((len(self.agent.blobs), self.agent.blobs.size), (0, 0))
        with self.assertRaises(agent_mod.DedupMismatch):
            self.exec_op(*self.dedup_request(payload, known=True))

    def test_failed_warm_setup_runs_the_module_in_the_shell(self):
        self.run_payload(build_payload("v1"))
        good = build_custom("print('hi')\n")
        broken = build_payload("v1") + b"def (:\n"

        def full_disk(raw, digest=None):
            raise OSError(28, "No space left on device")

        for payload, patch, reason in ((good, full_disk, "warm setup failed: OSError"),
                                       (broken, None, "warm setup failed: SyntaxError")):
            if patch:
                self.agent.cache.prepare = patch
            try:
                header = {"cmd": sys.executable, "python": sys.executable}
                result, out, err = self.exec_op(header, payload)
            finally:
                self.agent.cache.__dict__.pop("prepare", None)
            expected = subprocess.run(["/bin/sh", "-c", sys.executable], input=payload, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
            self.assertEqual((result["rc"], out, err), (expected.returncode, expected.stdout, expected.stderr))
            self.assertEqual(result["mode"], "shell")
            self.assertTrue(result["reason"].startswith(reason), result["reason"])

    def test_a_changed_work_directory_retires_the_agent_before_anything_runs(self):
        header = {"cmd": sys.executable, "python": sys.executable}
        payload = build_custom("print('hi')\n")
        result, out, err = self.exec_op(header, payload)
        self.assertEqual((result["mode"], out), ("warm", b"hi\n"))
        result, out, err = self.exec_op(header, payload)
        self.assertEqual(result["mode"], "warm")
        cached = [p for p in self.agent.cache.written if not p.endswith("cache.zip")][0]
        shutil.copy(cached, cached + ".new")
        os.rename(cached + ".new", cached)
        with self.assertRaises(agent_mod.Stale):
            self.exec_op(header, payload)
        self.agent.cache.written.clear()
        shutil.rmtree(self.workdir)
        with self.assertRaises(agent_mod.Stale):
            self.exec_op(header, payload)

    def test_invalid_environment_is_refused(self):
        for env in ({"1A": "x"}, {"A-B": "x"}, {"A": "x\0y"}, {"A": 1}, ["A=x"]):
            with self.assertRaises(agent_mod.OpError):
                self.exec_op({"cmd": "true", "python": sys.executable, "env": env}, build_payload("v1"))

    def test_warm_run_matches_vanilla(self):
        payload = build_payload("v1")
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(mode, "warm", err)
        self.assertEqual((rc, out), vanilla(payload))
        self.assertEqual(json.loads(out.decode()), {"value": "v1", "argv": []})
        self.assertEqual(sorted(self.timing), ["child_prepare", "run", "setup"])
        self.assertTrue(all(v >= 0 for v in self.timing.values()))

    def test_changed_module_utils_run_cold_and_correct(self):
        self.run_payload(build_payload("v1"))
        payload = build_payload("v2")
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(mode, "cold", err)
        self.assertEqual(json.loads(out.decode())["value"], "v2")
        self.assertEqual((rc, out), vanilla(payload))

    def test_exit_code_is_preserved(self):
        payload = build_payload("v1", rc=3)
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(rc, 3)
        self.assertEqual(rc, vanilla(payload)[0])

    def test_zip_files_are_reused_and_bounded(self):
        self.agent.cache.keep = 2
        for i in range(4):
            payload = build_payload("v1", extra="# %d\n" % i)
            for _ in range(2):
                rc, out, err, mode = self.run_payload(payload)
                self.assertEqual((rc, mode), (0, "warm"), err)
        zips = [n for n in os.listdir(self.workdir) if n.endswith(".zip") and n != "cache.zip"]
        self.assertEqual(len(zips), 2)
        self.assertEqual(len(self.agent.cache.verdicts), 4)

    def test_cached_files_are_private_even_with_a_loose_umask(self):
        old = os.umask(0)
        try:
            self.run_payload(build_payload("v1"))
        finally:
            os.umask(old)
        names = os.listdir(self.workdir)
        self.assertIn("cache.zip", names)
        for name in names:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.workdir, name)).st_mode), 0o600, name)

    def test_changed_compressed_entry_is_detected(self):
        one = agent_mod.extract_zip(build_payload("v1"))
        two = agent_mod.extract_zip(build_payload("v2"))
        a = agent_mod.entry_digests(one)
        b = agent_mod.entry_digests(two)
        self.assertEqual(a["ansible/modules/probe.py"], b["ansible/modules/probe.py"])
        self.assertNotEqual(a["ansible/module_utils/basic.py"], b["ansible/module_utils/basic.py"])
        self.assertEqual(set(agent_mod.entry_digests(one, {"ansible/__init__.py"})), {"ansible/__init__.py"})

    def test_cached_code_behaves_like_the_zip_importer(self):
        files = {"ansible/module_utils/helper.py": "WHO = 'helper'\n", "ansible/module_utils/data.txt": "payload data"}
        payload = build_custom(INSPECT, files)
        for _ in range(2):
            rc, out, err, mode = self.run_payload(payload)
            self.assertEqual((rc, mode), (0, "warm"), err)
        warm = json.loads(out.decode())
        cold = json.loads(vanilla(payload)[1].decode())
        expected = "CachedZipImporter" if sys.version_info >= (3, 8) else cold["loader"]
        self.assertEqual(warm.pop("loader"), expected)
        cold.pop("loader")
        self.assertEqual(warm, cold)

    def test_threads_and_exit_handlers_finish_like_the_interpreter(self):
        payload = build_custom(SHUTDOWN)
        self.run_payload(build_payload("v1"))
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(mode, "warm", err)
        self.assertEqual((rc, out), vanilla(payload))
        self.assertEqual(out.decode().split(), ["from-module", "from-thread", "from-atexit"])

    def test_interpreter_exit_paths_end_like_vanilla(self):
        self.run_payload(build_payload("v1"))
        modules = (
            "import os, signal\nprint('x', flush=True)\nos.kill(os.getpid(), signal.SIGINT)\nimport time; time.sleep(5)\n",
            "raise KeyboardInterrupt\n",
            "import os\nprint('x')\nos.close(1)\n",
            "import os, sys\nprint('x')\nos.close(1)\nsys.exit(3)\n",
            "import os, sys\nsys.stderr.write('e')\nos.close(2)\n",
            "import sys\nsys.stdout.close()\n",
            "import sys\nfor s in (sys.stdin, sys.stdout, sys.stderr):\n    print(repr(s), s.buffer, s.buffer.raw if hasattr(s.buffer, 'raw') else '')\n",
            "import sys\nclass W:\n    def write(self, s): pass\n    def flush(self): raise ValueError('nope')\nsys.stdout = W()\n",
        )
        for module in modules:
            payload = build_custom(module)
            rc, out, err, mode = self.run_payload(payload)
            self.assertEqual(mode, "warm", err)
            expected = subprocess.run(["/bin/sh", "-c", "%s && sleep 0" % sys.executable], input=payload,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=agent_mod.launch_environ())
            frames = re.compile(rb"  File .*\n(    .*\n)?( *[~^]+\n)?|(?<= at )0x[0-9a-f]+")
            self.assertEqual((rc, out, frames.sub(b"", err)),
                             (expected.returncode, expected.stdout, frames.sub(b"", expected.stderr)), module)

    def test_killed_modules_report_like_the_shell(self):
        self.run_payload(build_payload("v1"))
        shells = [sh for sh in ("/bin/sh", "/bin/bash") if os.path.exists(sh)]
        for shell in shells:
            for sig in (9, 15, 1, 2):
                reset = "signal.signal(%d, signal.SIG_DFL)\n" % sig if sig in (1, 2) else ""
                payload = build_custom("import os, signal\n%sos.kill(os.getpid(), %d)\n" % (reset, sig))
                rc, out, err, mode = self.run_payload(payload, shell)
                self.assertEqual(mode, "warm", err)
                expected = subprocess.run([shell, "-c", "%s && sleep 0" % sys.executable], input=payload,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                pid = re.compile(rb"line 1: +\d+ ")
                self.assertEqual((rc, out, pid.sub(b"line 1: N ", err)),
                                 (expected.returncode, expected.stdout, pid.sub(b"line 1: N ", expected.stderr)),
                                 (shell, sig))
                self.assertEqual(rc, 128 + sig)

    def test_uncaught_exceptions_end_like_the_interpreter(self):
        payload = build_custom(FAILING)
        self.run_payload(build_payload("v1"))
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(mode, "warm")
        self.assertEqual(rc, vanilla(payload)[0])
        self.assertIn("RuntimeError: marker-error", err.decode())

    def test_tracebacks_point_at_the_module_source(self):
        payload = build_custom(FAILING)
        self.run_payload(build_payload("v1"))
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(mode, "warm")
        proc = run_like_vanilla(payload)
        self.assertEqual(rc, proc.returncode)
        text = err.decode()
        self.assertIn("RuntimeError: marker-error", text)
        self.assertIn('.zip/ansible/modules/probe.py", line 3, in boom', text)
        source_line = 'raise RuntimeError("marker-error")'
        self.assertEqual(source_line in text, source_line in proc.stderr.decode())

    def test_syntax_errors_fail_like_vanilla(self):
        payload = build_custom("def broken(:\n")
        rc, out, err, mode = self.run_payload(payload)
        self.assertEqual(rc, vanilla(payload)[0])
        self.assertIn("SyntaxError", err.decode())

    def test_module_state_does_not_leak_between_runs(self):
        payload = build_payload("v1")
        self.run_payload(payload)
        self.assertNotIn("ansible.modules.probe", sys.modules)


    def script_payload(self, extra=""):
        self.addCleanup(sys.path.__setitem__, 0, sys.path[0])
        sys.path[0] = ""
        payload = build_payload("v1").replace(b"import sys\n", (
            "import sys\n"
            "import __main__, json, os\n"
            "pid = os.getpid()\n"
            "sys.stderr.write(json.dumps([__main__.__file__, sys.argv, sys.path[0], type(__loader__).__name__,\n"
            "                             os.isatty(1), os.environ.get('TERM'), os.getsid(0) == pid,\n"
            "                             os.getpgid(0) == pid, os.getpgid(0) == os.getpgid(os.getppid()),\n"
            "                             sys.stdin.line_buffering]) + '\\n')\n"
            "sys.stderr.flush()\n" + extra).encode(), 1)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "AnsiballZ_probe.py")
        with open(path, "wb") as f:
            f.write(payload)
        return path

    def script_header(self, path, **extra):
        header = {"cmd": "%s %s" % (sys.executable, path), "python": sys.executable, "executable": "/bin/sh",
                  "script": path}
        header.update(extra)
        return header

    def test_a_module_file_runs_warm_and_sees_what_python_gives_a_script(self):
        self.run_payload(build_payload("v1"))
        path = self.script_payload()
        proc = subprocess.run(["/bin/sh", "-c", "%s %s" % (sys.executable, path)], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=agent_mod.launch_environ(), start_new_session=True,
                              preexec_fn=agent_mod.default_exec_signals)
        result, out, err = self.exec_op(self.script_header(path), b"")
        self.assertEqual(result["mode"], "warm", err)
        self.assertEqual((result["rc"], out, err), (proc.returncode, proc.stdout, proc.stderr))

    def test_a_module_file_with_a_tty_gives_the_output_ssh_tt_gives(self):
        self.run_payload(build_payload("v1"))
        path = self.script_payload()
        cmd = "%s %s && sleep 0" % (sys.executable, path)
        expected = agent_mod.run_tty("/bin/sh", cmd, "xterm", agent_mod.launch_environ())
        result, out, err = self.exec_op(self.script_header(path, tty=True, term="xterm"), b"")
        self.assertEqual(result["mode"], "warm", out)
        self.assertEqual((result["rc"], out, err), expected)
        self.assertIn(b"\r\n", out)

    def test_a_module_file_killed_under_a_tty_reports_like_the_shell_on_the_tty(self):
        self.run_payload(build_payload("v1"))
        for sig in (signal.SIGTERM, signal.SIGABRT):
            path = self.script_payload(extra="import os, signal\nos.kill(os.getpid(), %d)\n" % sig)
            cmd = "%s %s && sleep 0" % (sys.executable, path)
            expected = agent_mod.run_tty("/bin/sh", cmd, "xterm", agent_mod.launch_environ())
            result, out, err = self.exec_op(self.script_header(path, cmd=cmd, tty=True, term="xterm"), b"")
            self.assertEqual((result["mode"], result["rc"]), ("warm", 128 + sig), out)
            self.assertEqual((result["rc"], out, err), expected)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
    def test_a_module_file_bash_would_exec_ends_the_session_when_killed(self):
        self.run_payload(build_payload("v1"))
        path = self.script_payload(extra="import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n")
        header = self.script_header(path, executable="/bin/bash", tty=True, term="xterm")
        result, out, err = self.exec_op(header, b"")
        self.assertEqual((result["mode"], result["rc"]), ("warm", agent_mod.SSH_SESSION_KILLED), out)
        self.assertNotIn(b"Terminated", out + err)

    def test_a_module_file_that_cannot_be_read_runs_in_the_shell(self):
        self.run_payload(build_payload("v1"))
        path = os.path.join(tempfile.mkdtemp(), "AnsiballZ_missing.py")
        result, out, err = self.exec_op(self.script_header(path), b"")
        expected = agent_mod.run_shell("/bin/sh", "%s %s" % (sys.executable, path), b"")
        self.assertEqual((result["mode"], result["rc"], out, err), ("shell",) + expected)
        self.assertIn("cannot read", result["reason"])

    def test_a_script_that_is_not_ansiballz_runs_in_the_shell(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "AnsiballZ_plain.py")
        with open(path, "w") as f:
            f.write("print('plain')\n")
        result, out, err = self.exec_op(self.script_header(path), b"")
        self.assertEqual((result["mode"], result["rc"], out), ("shell", 0, b"plain\n"))

    def test_a_script_request_must_name_an_absolute_path_and_bring_no_stdin(self):
        for header, stdin in ((self.script_header("relative.py"), b""),
                              (self.script_header("/x/AnsiballZ_a.py"), b"data"),
                              (self.script_header("/x/AnsiballZ_a.py", python=None), b"")):
            with self.assertRaises(agent_mod.OpError):
                self.agent.ch = agent_mod.Channel(io.BytesIO(), io.BytesIO())
                self.agent.op_exec(1, header, stdin)

class InterpreterTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def link(self, *parts):
        path = os.path.join(self.dir, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(sys.executable, path)
        return path

    def test_symlinks_to_the_same_interpreter_match(self):
        self.assertTrue(agent_mod.same_interpreter(sys.executable, sys.executable))
        self.assertTrue(agent_mod.same_interpreter(self.link("bin", "python3"), sys.executable))

    def test_a_venv_is_not_its_base_interpreter(self):
        venv = os.path.join(self.dir, "venv")
        python = self.link("venv", "bin", "python")
        with open(os.path.join(venv, "pyvenv.cfg"), "w") as f:
            f.write("home = %s\n" % os.path.dirname(sys.executable))
        self.assertFalse(agent_mod.same_interpreter(python, sys.executable))
        self.assertTrue(agent_mod.same_interpreter(python, python))
        other = self.link("other", "bin", "python")
        with open(os.path.join(self.dir, "other", "pyvenv.cfg"), "w") as f:
            f.write("home = %s\n" % os.path.dirname(sys.executable))
        self.assertFalse(agent_mod.same_interpreter(python, other))

    def test_missing_interpreters_do_not_match(self):
        self.assertFalse(agent_mod.same_interpreter(os.path.join(self.dir, "nope"), sys.executable))


class ExtractTests(unittest.TestCase):
    def test_needs_exactly_one_zip(self):
        payload = build_payload("v1")
        self.assertIsNotNone(agent_mod.extract_zip(payload))
        line = payload.splitlines()[-2]
        self.assertIsNone(agent_mod.extract_zip(payload + b"\n" + line + b"\n"))
        self.assertIsNone(agent_mod.extract_zip(b"#!/usr/bin/python3\nprint(1)\n"))

    def test_rejects_invalid_base64_and_non_zip(self):
        self.assertIsNone(agent_mod.extract_zip(b"zip_data='AAAA',\n"))
        self.assertIsNone(agent_mod.extract_zip(b"zip_data='!!!!',\n"))


def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


class RebuildTests(unittest.TestCase):
    def setUp(self):
        self.workdir = tempfile.mkdtemp()
        self.agent = agent_mod.Agent(None, self.workdir)
        self.raw = bytes(range(256)) * 2
        self.payload = b"head line\n" + base64.b64encode(self.raw) + b"\ntail"
        self.spec = {
            "sha256": sha(self.payload),
            "prefix": 10,
            "parts": [["i", 12], ["n", sha(self.raw[12:]), len(self.raw) - 12]],
            "suffix": 5,
            "keep": sha(self.raw),
        }
        self.data = b"head line\n" + self.raw + b"\ntail"

    def tearDown(self):
        shutil.rmtree(self.workdir, ignore_errors=True)

    def test_rebuilds_and_then_accepts_references(self):
        self.assertEqual(self.agent.rebuild(self.spec, self.data)[:2], (self.payload, self.raw))
        spec = dict(self.spec, parts=[["r", sha(self.raw)]])
        spec.pop("keep")
        self.assertEqual(self.agent.rebuild(spec, b"head line\n\ntail")[:2], (self.payload, self.raw))

    def test_the_zip_digest_is_known_only_when_it_was_checked(self):
        self.assertEqual(self.agent.rebuild(self.spec, self.data)[2], sha(self.raw))
        self.assertIsNone(self.agent.rebuild(self.spec, self.data)[2])
        spec = dict(self.spec, parts=[["r", sha(self.raw)]])
        spec.pop("keep")
        self.assertEqual(self.agent.rebuild(spec, b"head line\n\ntail")[2], sha(self.raw))
        spec = dict(self.spec, parts=[["i", 12], ["r", sha(self.raw[12:])]])
        spec.pop("keep")
        self.assertIsNone(self.agent.rebuild(spec, b"head line\n" + self.raw[:12] + b"\ntail")[2])

    def test_tampered_data_is_refused(self):
        bad = bytearray(self.data)
        bad[20] ^= 1
        self.assertRaises(agent_mod.DedupMismatch, self.agent.rebuild, self.spec, bytes(bad))

    def test_unknown_reference_and_leftover_bytes_are_refused(self):
        spec = dict(self.spec, parts=[["r", "0" * 64]])
        self.assertRaises(agent_mod.DedupMismatch, self.agent.rebuild, spec, b"head line\n\ntail")
        self.assertRaises(agent_mod.DedupMismatch, self.agent.rebuild, self.spec, self.data + b"x")
        self.assertRaises(agent_mod.DedupMismatch, self.agent.rebuild, {"prefix": "x"}, b"")


class HostStateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.file = os.path.join(self.dir, "watched")
        self.group = os.path.join(self.dir, "group")
        for path in (self.file, self.group):
            with open(path, "w") as f:
                f.write("a\n")
        self.missing = os.path.join(self.dir, "later")
        self.shadow = os.path.join(self.dir, "shadow")
        with open(self.shadow, "w") as f:
            f.write("ops:$6$one:19000::::::\napp:!:19000::::::\nother:$6$x:19000::::::\n")
        self.saved = (agent_mod.HostState.IDENTITY, agent_mod.HostState.SHADOW, agent_mod.group_list,
                      agent_mod.account, os.environ.get("SUDO_USER"))
        agent_mod.HostState.IDENTITY = (self.group,)
        agent_mod.HostState.SHADOW = self.shadow
        os.environ["SUDO_USER"] = "ops"
        self.groups = [1000]
        agent_mod.group_list = lambda: list(self.groups)
        self.entry = ["app", 1000, 1000, "/home/app1", "/bin/sh"]
        agent_mod.account = lambda: tuple(self.entry)

    def tearDown(self):
        (agent_mod.HostState.IDENTITY, agent_mod.HostState.SHADOW, agent_mod.group_list, agent_mod.account,
         sudo_user) = self.saved
        if sudo_user is None:
            os.environ.pop("SUDO_USER", None)
        else:
            os.environ["SUDO_USER"] = sudo_user
        shutil.rmtree(self.dir, ignore_errors=True)

    def replace(self, path, data):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(data)
        os.rename(tmp, path)

    def test_unchanged_host_is_not_stale(self):
        state = agent_mod.HostState([self.file, self.missing])
        self.assertIsNone(state.changed())
        self.assertIsNone(state.changed())

    def test_replaced_or_created_files_are_reported(self):
        state = agent_mod.HostState([self.file, self.missing])
        self.replace(self.file, "a\n")
        self.assertEqual(state.changed(), self.file)
        state = agent_mod.HostState([self.file, self.missing])
        os.mkdir(self.missing)
        self.assertEqual(state.changed(), self.missing)

    def test_group_file_changes_only_count_when_our_groups_change(self):
        state = agent_mod.HostState([self.file])
        self.replace(self.group, "other user added\n")
        self.assertIsNone(state.changed())
        self.groups.append(2000)
        self.assertIsNone(state.changed())
        self.replace(self.group, "we were added\n")
        self.assertEqual(state.changed(), "group membership")

    def test_a_changed_passwd_entry_of_our_user_counts(self):
        state = agent_mod.HostState([self.file])
        self.replace(self.group, "someone else changed\n")
        self.assertIsNone(state.changed())
        self.entry[3] = "/home/app2"
        self.assertIsNone(state.changed())
        self.replace(self.group, "our home moved\n")
        self.assertEqual(state.changed(), "passwd entry")

    def test_a_changed_password_or_lock_of_the_sudo_user_or_our_user_counts(self):
        state = agent_mod.HostState([self.file])
        self.replace(self.shadow, "ops:$6$one:19000::::::\napp:!:19000::::::\nother:$6$new:19001::::::\n")
        self.assertIsNone(state.changed())
        self.replace(self.shadow, "ops:$6$two:19001::::::\napp:!:19000::::::\nother:$6$new:19001::::::\n")
        self.assertEqual(state.changed(), "shadow entry")
        state = agent_mod.HostState([self.file])
        self.replace(self.shadow, "ops:$6$two:19001::::::\napp:!!:19000::::::\nother:$6$new:19001::::::\n")
        self.assertEqual(state.changed(), "shadow entry")

    def test_an_unreadable_shadow_file_is_not_a_change(self):
        os.chmod(self.shadow, 0)
        state = agent_mod.HostState([self.file])
        self.replace(self.group, "touched\n")
        self.assertIsNone(state.changed())

    def test_directories_of_loaded_modules_can_be_watched(self):
        state = agent_mod.HostState([self.file])
        pkg = os.path.join(self.dir, "pkg")
        os.mkdir(pkg)
        state.watch((pkg, self.file))
        self.assertEqual(state.paths, (self.file, pkg))
        self.assertIsNone(state.changed())
        self.replace(os.path.join(pkg, "mod.py"), "upgraded\n")
        self.assertEqual(state.changed(), pkg)
        self.assertIn(os.path.dirname(json.__file__), agent_mod.module_dirs())

    def test_default_state_watches_the_import_path(self):
        state = agent_mod.HostState()
        for path in sys.path:
            if path:
                self.assertIn(path, state.paths)
        self.assertIn("/etc/ld.so.cache", state.paths)
        self.assertIn("/usr/lib", state.paths)
        self.assertEqual(len(state.paths), len(set(state.paths)))

    def test_stale_agent_refuses_the_request_and_stops(self):
        frames = io.BytesIO()
        ch = agent_mod.Channel(io.BytesIO(), frames)
        ch.send(agent_mod.REQUEST, 1, json.dumps({"op": "exec", "cmd": "touch %s" % self.missing}).encode())
        ch.send(agent_mod.STDIN_END, 1, b"")
        ch.send(agent_mod.PING, 0, b"")
        sent = io.BytesIO()
        agent = agent_mod.Agent(agent_mod.Channel(io.BytesIO(frames.getvalue()), sent), self.dir)
        agent.host = agent_mod.HostState([self.file])
        self.replace(self.file, "b\n")
        agent.serve()
        reply = agent_mod.Channel(io.BytesIO(sent.getvalue()), io.BytesIO())
        kind, request, body = reply.recv()
        self.assertEqual((kind, request, json.loads(body.decode())["code"]), (agent_mod.ERROR, 1, "stale"))
        self.assertRaises(EOFError, reply.recv)
        self.assertFalse(os.path.exists(self.missing))

    def test_stale_agent_refuses_transfers_after_reading_the_upload(self):
        target = os.path.join(self.dir, "put-target")
        for header, data in (({"op": "put", "path": target}, b"x" * 100),):
            frames = io.BytesIO()
            ch = agent_mod.Channel(io.BytesIO(), frames)
            ch.send(agent_mod.REQUEST, 1, json.dumps(header).encode())
            if data is not None:
                ch.send(agent_mod.STDIN, 1, data)
                ch.send(agent_mod.STDIN_END, 1, b"")
            consumed = len(frames.getvalue())
            ch.send(agent_mod.PING, 0, b"")
            sent = io.BytesIO()
            incoming = io.BytesIO(frames.getvalue())
            agent = agent_mod.Agent(agent_mod.Channel(incoming, sent), self.dir)
            agent.host = agent_mod.HostState([self.file])
            self.replace(self.file, header["op"])
            agent.serve()
            reply = agent_mod.Channel(io.BytesIO(sent.getvalue()), io.BytesIO())
            kind, request, body = reply.recv()
            self.assertEqual((kind, json.loads(body.decode())["code"]), (agent_mod.ERROR, "stale"), header)
            self.assertEqual(incoming.tell(), consumed, header)
        self.assertFalse(os.path.exists(target))


class StopTests(unittest.TestCase):
    def test_a_stopped_agent_removes_its_work_dir_and_dies_by_the_signal(self):
        start = ("import importlib.util, sys\n"
                 "spec = importlib.util.spec_from_file_location('ansible_warm_agent', sys.argv[1])\n"
                 "spec.loader.exec_module(importlib.util.module_from_spec(spec))\n")
        source = os.path.join(HERE, "..", "ansible_warm_agent.py")
        for sig in (signal.SIGTERM, signal.SIGHUP):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            env = dict(os.environ, TMPDIR=tmp)
            proc = subprocess.Popen([sys.executable, "-c", start, source], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            ch = agent_mod.Channel(proc.stdout, proc.stdin)
            ch.send(agent_mod.HELLO, 0, json.dumps({"proto": agent_mod.PROTO}).encode())
            self.assertEqual(ch.recv()[0], agent_mod.HELLO)
            self.assertEqual(len(os.listdir(tmp)), 1)
            proc.send_signal(sig)
            proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, -sig)
            self.assertEqual(os.listdir(tmp), [])


    def test_a_second_signal_during_cleanup_still_ends_the_agent_by_the_signal(self):
        start = ("import importlib.util, sys\n"
                 "spec = importlib.util.spec_from_file_location('ansible_warm_agent', sys.argv[1])\n"
                 "spec.loader.exec_module(importlib.util.module_from_spec(spec))\n")
        source = os.path.join(HERE, "..", "ansible_warm_agent.py")
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        proc = subprocess.Popen([sys.executable, "-c", start, source], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ, TMPDIR=tmp))
        ch = agent_mod.Channel(proc.stdout, proc.stdin)
        ch.send(agent_mod.HELLO, 0, json.dumps({"proto": agent_mod.PROTO}).encode())
        self.assertEqual(ch.recv()[0], agent_mod.HELLO)
        workdir = os.path.join(tmp, os.listdir(tmp)[0])
        for i in range(200):
            sub = os.path.join(workdir, "d%d" % i)
            os.mkdir(sub)
            for j in range(100):
                open(os.path.join(sub, str(j)), "w").close()
        proc.send_signal(signal.SIGTERM)
        deadline = time.monotonic() + 10
        while proc.poll() is None and time.monotonic() < deadline:
            proc.send_signal(signal.SIGHUP)
            time.sleep(0.0005)
        _, err = proc.communicate(timeout=10)
        self.assertIn(proc.returncode, (-signal.SIGTERM, -signal.SIGHUP), err)
        self.assertNotIn(b"Traceback", err, err.decode())


class PutTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def put(self, header, data=b"data"):
        frames = io.BytesIO()
        ch = agent_mod.Channel(io.BytesIO(), frames)
        ch.send(agent_mod.REQUEST, 1, json.dumps(header).encode())
        ch.send(agent_mod.STDIN, 1, data)
        ch.send(agent_mod.STDIN_END, 1, b"")
        sent = io.BytesIO()
        agent = agent_mod.Agent(agent_mod.Channel(io.BytesIO(frames.getvalue()), sent), self.dir)
        agent.default_gid = getattr(self, "default_gid", None)
        agent.serve()
        kind, _, body = agent_mod.Channel(io.BytesIO(sent.getvalue()), io.BytesIO()).recv()
        return kind, json.loads(body.decode())

    def test_existing_destinations_are_written_through_like_sftp(self):
        target = os.path.join(self.dir, "target")
        link = os.path.join(self.dir, "link")
        with open(target, "w") as f:
            f.write("old content that is longer\n")
        os.chmod(target, 0o640)
        os.symlink(target, link)
        kind, result = self.put({"op": "put", "path": link, "mode": 0o755}, b"new\n")
        self.assertEqual(kind, agent_mod.RESULT, result)
        self.assertTrue(os.path.islink(link))
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"new\n")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)

    def test_files_get_the_sent_mode_minus_the_umask(self):
        umask = os.umask(0o022)
        try:
            for mode, expected in ((0o600, 0o600), (0o777, 0o755), (None, 0o644)):
                path = os.path.join(self.dir, "f%s" % mode)
                kind, body = self.put({"op": "put", "path": path, "mode": mode})
                self.assertEqual(kind, agent_mod.RESULT, body)
                self.assertEqual(os.stat(path).st_mode & 0o777, expected)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), b"data")
        finally:
            os.umask(umask)

    def test_an_archive_put_sets_the_exact_mode_the_primary_group_and_the_times(self):
        others = [g for g in os.getgroups() if g != os.getgid()]
        if others:
            os.chown(self.dir, -1, others[0])
            os.chmod(self.dir, 0o2700)
        umask = os.umask(0o077)
        try:
            path = os.path.join(self.dir, "f")
            kind, body = self.put({"op": "put", "path": path, "mode": 0o751, "archive": {"mtime": 1577934246}})
        finally:
            os.umask(umask)
        self.assertEqual(kind, agent_mod.RESULT, body)
        st = os.stat(path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o751)
        self.assertEqual((st.st_uid, st.st_gid), (os.getuid(), os.getgid()))
        self.assertEqual((st.st_mtime_ns, st.st_atime_ns), (1577934246 * 10**9,) * 2)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"data")

    def test_an_archive_put_gives_the_default_group_the_hub_sent(self):
        others = [g for g in os.getgroups() if g != os.getgid()]
        for default_gid, expected in ((None, None), (os.getgid(), os.getgid())) + tuple((g, g) for g in others[:1]):
            path = os.path.join(self.dir, "f%s" % default_gid)
            self.default_gid = default_gid
            kind, body = self.put({"op": "put", "path": path, "mode": 0o640,
                                   "archive": {"mtime": 1, "default_group": True}})
            if expected is None:
                self.assertEqual(kind, agent_mod.ERROR, body)
                self.assertFalse(os.path.exists(path))
            else:
                self.assertEqual(kind, agent_mod.RESULT, body)
                self.assertEqual(os.stat(path).st_gid, expected)

    def test_an_archive_put_replaces_a_regular_file_and_nothing_else(self):
        old = os.path.join(self.dir, "old")
        hard = os.path.join(self.dir, "hard")
        with open(old, "w") as f:
            f.write("old\n")
        os.chmod(old, 0o604)
        os.link(old, hard)
        kind, body = self.put({"op": "put", "path": old, "mode": 0o751, "archive": {"mtime": 1}}, b"new\n")
        self.assertEqual(kind, agent_mod.RESULT, body)
        with open(old, "rb") as f:
            self.assertEqual(f.read(), b"new\n")
        self.assertEqual(stat.S_IMODE(os.stat(old).st_mode), 0o751)
        with open(hard, "rb") as f:
            self.assertEqual(f.read(), b"old\n")
        self.assertEqual(stat.S_IMODE(os.stat(hard).st_mode), 0o604)
        target = os.path.join(self.dir, "target")
        with open(target, "w") as f:
            f.write("target\n")
        os.symlink(target, os.path.join(self.dir, "link"))
        os.symlink(os.path.join(self.dir, "nowhere"), os.path.join(self.dir, "dangling"))
        os.mkdir(os.path.join(self.dir, "dir"))
        for name in ("link", "dangling", "dir"):
            kind, body = self.put({"op": "put", "path": os.path.join(self.dir, name), "mode": 0o600,
                                   "archive": {"mtime": 1}})
            self.assertEqual(kind, agent_mod.ERROR, body)
        with open(target) as f:
            self.assertEqual(f.read(), "target\n")
        self.assertTrue(os.path.islink(os.path.join(self.dir, "link")))
        self.assertFalse(os.path.lexists(os.path.join(self.dir, "nowhere")))
        self.assertEqual(os.listdir(os.path.join(self.dir, "dir")), [])

    def test_invalid_archives_are_refused_and_nothing_is_written(self):
        path = os.path.join(self.dir, "bad")
        for header in ({"archive": {"mtime": 1}}, {"mode": 0o600, "archive": {"mtime": -1}},
                       {"mode": 0o600, "archive": {"mtime": True}}, {"mode": 0o600, "archive": {"mtime": 1.5}},
                       {"mode": 0o600, "archive": {"mtime": 1, "atime": 1}}, {"mode": 0o600, "archive": [1]},
                       {"mode": 0o600, "archive": {"mtime": 1, "default_group": 1}},
                       {"mode": 0o600, "archive": {}}):
            header.update(op="put", path=path)
            kind, body = self.put(header)
            self.assertEqual(kind, agent_mod.ERROR, header)
            self.assertFalse(os.path.exists(path))

    def test_a_failed_archive_put_removes_the_file(self):
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (10, hard))
        try:
            kind, body = self.put({"op": "put", "path": os.path.join(self.dir, "big"), "mode": 0o600,
                                   "archive": {"mtime": 1}}, b"x" * 100)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        self.assertEqual(kind, agent_mod.ERROR, body)
        self.assertEqual(os.listdir(self.dir), [])

    def test_a_failed_write_reads_the_rest_of_the_upload_and_the_agent_stays(self):
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        frames = io.BytesIO()
        ch = agent_mod.Channel(io.BytesIO(), frames)
        path = os.path.join(self.dir, "big")
        ch.send(agent_mod.REQUEST, 1, json.dumps({"op": "put", "path": path}).encode())
        for _ in range(4):
            ch.send(agent_mod.STDIN, 1, b"x" * 65536)
        ch.send(agent_mod.STDIN_END, 1, b"")
        ch.send(agent_mod.PING, 0, b"")
        sent = io.BytesIO()
        agent = agent_mod.Agent(agent_mod.Channel(io.BytesIO(frames.getvalue()), sent), self.dir)
        resource.setrlimit(resource.RLIMIT_FSIZE, (100000, hard))
        try:
            agent.serve()
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        reader = agent_mod.Channel(io.BytesIO(sent.getvalue()), io.BytesIO())
        self.assertEqual(reader.recv()[0], agent_mod.ERROR)
        self.assertEqual(reader.recv()[0], agent_mod.PONG)
        self.assertEqual(os.listdir(self.dir), ["big"])

    def test_a_request_header_that_is_not_a_json_object_is_a_protocol_error(self):
        for body in (b"{not json", b"[1]", b"\xff"):
            frames = io.BytesIO()
            agent_mod.Channel(io.BytesIO(), frames).send(agent_mod.REQUEST, 1, body)
            agent = agent_mod.Agent(agent_mod.Channel(io.BytesIO(frames.getvalue()), io.BytesIO()), self.dir)
            with self.assertRaises(agent_mod.ProtocolError):
                agent.serve()

    def test_invalid_modes_are_refused_and_nothing_is_written(self):
        for mode in (0o4755, -1, True, "0600"):
            path = os.path.join(self.dir, "bad")
            kind, body = self.put({"op": "put", "path": path, "mode": mode})
            self.assertEqual(kind, agent_mod.ERROR)
            self.assertFalse(os.path.exists(path))


class ChannelTests(unittest.TestCase):
    def roundtrip(self, frames):
        out = io.BytesIO()
        ch = agent_mod.Channel(io.BytesIO(), out)
        for kind, request, body in frames:
            ch.send(kind, request, body)
        return agent_mod.Channel(io.BytesIO(out.getvalue()), io.BytesIO())

    def test_roundtrip(self):
        ch = self.roundtrip([(agent_mod.REQUEST, 1, b"{}"), (agent_mod.PING, 0, b"")])
        self.assertEqual(ch.recv(), (agent_mod.REQUEST, 1, b"{}"))
        self.assertEqual(ch.recv(), (agent_mod.PING, 0, b""))
        self.assertRaises(EOFError, ch.recv)

    def test_limits_and_types(self):
        ch = agent_mod.Channel(io.BytesIO(b"\xff\xff\xff\xff\x03\x00\x00\x00\x01"), io.BytesIO())
        self.assertRaises(agent_mod.ProtocolError, ch.recv)
        ch = agent_mod.Channel(io.BytesIO(b"\x00\x00\x00\x05\x0c\x00\x00\x00\x00"), io.BytesIO())
        self.assertRaises(agent_mod.ProtocolError, ch.recv)
        ch = agent_mod.Channel(io.BytesIO(b"\x00\x00\x00\x05\x09\x00\x00\x00\x01"), io.BytesIO())
        self.assertRaises(agent_mod.ProtocolError, ch.recv)
        ch = agent_mod.Channel(io.BytesIO(b"\x00\x00\x00\x06\x0a\x00\x00\x00\x00x"), io.BytesIO())
        self.assertRaises(agent_mod.ProtocolError, ch.recv)
        ch = agent_mod.Channel(io.BytesIO(b"\x00\x00\x00\x07\x02\x00\x00\x00\x00{}"), io.BytesIO())
        self.assertRaises(agent_mod.ProtocolError, ch.recv)

    def test_truncated_frame(self):
        ch = agent_mod.Channel(io.BytesIO(b"\x00\x00\x00\x09\x03\x00\x00\x00\x01ab"), io.BytesIO())
        self.assertRaises(EOFError, ch.recv)


if __name__ == "__main__":
    unittest.main()
