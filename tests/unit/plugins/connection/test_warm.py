# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import inspect
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
COLLECTIONS = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "python"))
os.environ["ANSIBLE_COLLECTIONS_PATH"] = COLLECTIONS

from ansible.errors import AnsibleConnectionFailure
from ansible.playbook.play_context import PlayContext
from ansible.plugins import loader as plugin_loader
from ansible.plugins.loader import become_loader, connection_loader

if hasattr(plugin_loader, "init_plugin_loader"):
    plugin_loader.init_plugin_loader()
else:
    plugin_loader._configure_collection_loader()

shared = importlib.import_module("ansible_collections.jan_krueger.warm.plugins.plugin_utils.warm")
PLUGIN = os.path.join(COLLECTIONS, "ansible_collections", "jan_krueger", "warm", "plugins", "connection", "ssh.py")
SPEC = importlib.util.spec_from_file_location("warm_under_test", PLUGIN)
warm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(warm)


def frame(kind, request, body=b""):
    return struct.pack(">IBI", len(body) + 5, kind, request) + body


def read_frame(conn):
    head = b""
    while len(head) < 9:
        chunk = conn.recv(9 - len(head))
        if not chunk:
            return None
        head += chunk
    length, kind, request = struct.unpack(">IBI", head)
    body = b""
    while len(body) < length - 5:
        body += conn.recv(length - 5 - len(body))
    return kind, request, body


class FakeHub:
    def __init__(self, behaviour, limits=None, hello=None, path=None, takes_stdin=True):
        self.limits = limits or {"data": 65536}
        self.takes_stdin = takes_stdin
        self.hello = hello or frame(shared.HELLO, 0, json.dumps({"proto": shared.PROTO, "limits": self.limits}).encode())
        self.dir = tempfile.mkdtemp()
        self.path = path or os.path.join(self.dir, "hub.sock")
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(1)
        self.behaviour = behaviour
        self.frames = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.server.accept()
        with conn:
            read_frame(conn)
            try:
                conn.sendall(self.hello)
            except BrokenPipeError:
                return
            received = read_frame(conn)
            if received is None:
                return
            request = received[1]
            while self.takes_stdin:
                f = read_frame(conn)
                if f is not None:
                    self.frames.append((f[0], len(f[2])))
                if f is None or f[0] in (shared.STDIN_END, shared.REQUEST):
                    break
            try:
                self.behaviour(conn, request)
            except BrokenPipeError:
                pass

    def close(self):
        self.server.close()
        self.thread.join(5)
        shutil.rmtree(self.dir, ignore_errors=True)


def hang_up(conn, request):
    conn.sendall(frame(shared.STDOUT, request, b"partial"))


def answer_error(conn, request):
    conn.sendall(frame(shared.ERROR, request, json.dumps({"code": "need_launch", "message": "no agent"}).encode()))


def answer_other_request(conn, request):
    conn.sendall(frame(shared.RESULT, request + 7, b"{}"))


def answer(body):
    def send(conn, request):
        conn.sendall(frame(shared.RESULT, request, body))
    return send


def hello(body, kind=None):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    return frame(shared.HELLO if kind is None else kind, 0, body)


OPTION_CHECK = r"""
import json, sys
from ansible import constants as C
from ansible.plugins import loader
from ansible.plugins.loader import connection_loader
if hasattr(loader, "init_plugin_loader"):
    loader.init_plugin_loader()
else:
    loader._configure_collection_loader()
if sys.argv[1] == "playbook":
    list(connection_loader.all(class_only=True))
known_at_load = {}
load_config_defs = type(connection_loader)._load_config_defs
def spy(self, name, module, path):
    known_at_load.setdefault(name, bool(C.config.get_configuration_definitions("connection", name)))
    return load_config_defs(self, name, module, path)
type(connection_loader)._load_config_defs = spy
plugin = connection_loader.get(sys.argv[2], class_only=True)
type(connection_loader)._load_config_defs = load_config_defs
module = sys.modules[plugin.__module__]
ours = C.config.get_configuration_definitions("connection", plugin.__module__)
connection_loader._load_config_defs("warm_yaml_reference", module, module.__file__)
reference = C.config.get_configuration_definitions("connection", "warm_yaml_reference")
def plain(value):
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return str(value)
print(json.dumps([known_at_load.get(plugin.__module__), plain(dict(ours)), plain(dict(reference))], sort_keys=True))
"""


class OptionDefinitionTests(unittest.TestCase):
    def definitions(self, how, plugin="jan_krueger.warm.ssh"):
        env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=COLLECTIONS)
        out = subprocess.run([sys.executable, "-c", OPTION_CHECK, how, plugin], env=env, cwd="/", check=True,
                             stdout=subprocess.PIPE).stdout
        return json.loads(out.decode().strip().splitlines()[-1])

    def test_the_options_registered_at_import_are_the_ones_ansible_reads_from_the_docs(self):
        for how in ("playbook", "adhoc"):
            known_at_load, ours, reference = self.definitions(how)
            self.assertIs(known_at_load, True, how)
            self.assertIn("warm_enabled", ours)
            self.assertIn("control_path", ours)
            self.assertEqual(ours, reference, how)
            self.assertNotRegex(json.dumps(ours), r"\{\{|\{%")

    def test_the_container_plugins_register_the_warm_options_without_their_collections(self):
        for plugin in ("jan_krueger.warm.docker", "jan_krueger.warm.podman"):
            for how in ("playbook", "adhoc"):
                known_at_load, ours, reference = self.definitions(how, plugin)
                self.assertIs(known_at_load, True, (plugin, how))
                self.assertIn("warm_enabled", ours)
                self.assertEqual(ours, reference, (plugin, how))


class TransportTests(unittest.TestCase):
    def test_action_plugins_see_the_ssh_transport(self):
        self.assertEqual(warm.Connection.transport, "ssh")


class SessionErrorTests(unittest.TestCase):
    def test_status_255_is_a_connection_failure_like_ssh_reports_it(self):
        with self.assertRaisesRegex(AnsibleConnectionFailure, "^Failed to connect to the host via ssh: boom$"):
            warm._ssh_session_error(255, b"", b"boom\r\n", False)
        with self.assertRaisesRegex(AnsibleConnectionFailure, "censored"):
            warm._ssh_session_error(255, b"", b"secret", True)

    def test_status_255_after_sending_data_is_reported_like_ssh_does(self):
        for out in (b"", b"Traceback (most recent call last):\n"):
            with self.assertRaisesRegex(AnsibleConnectionFailure,
                                        '^Data could not be sent to remote host "web1". Make sure this host can be '
                                        'reached over ssh: boom\\s*$'):
                warm._ssh_session_error(255, out, b"boom\r\n", True, b"payload", "web1")

    def test_status_255_with_a_traceback_is_a_normal_result(self):
        warm._ssh_session_error(255, b"Traceback (most recent call last):\n", b"", False)
        warm._ssh_session_error(254, b"", b"boom", False)

    def test_status_255_is_judged_like_this_ansible_judges_it(self):
        from ansible.plugins.connection import ssh as vanilla

        def raises(check):
            try:
                check()
            except AnsibleConnectionFailure:
                return True
            return False

        trace = b"Traceback (most recent call last):\n"
        for out, err in ((b"", b"boom"), (trace, b""), (b"", trace), (b"PHP Parse error: x", b"")):
            with self.subTest(out=out, err=err):
                self.assertEqual(raises(lambda: warm._ssh_session_error(255, out, err, False)),
                                 raises(lambda: vanilla._handle_error(0, b"ssh", (255, out, err), False, "web1")))


class ErrorCodeTests(unittest.TestCase):
    def test_the_plugin_knows_every_error_code_the_hub_sends(self):
        root = os.path.join(os.path.dirname(__file__), "..", "..", "..", "..")
        with open(os.path.join(root, "hub", "src", "messages.rs")) as f:
            body = re.search(r"pub enum ErrorCode \{(.*?)\}", f.read(), re.S).group(1)
        names = re.findall(r"^\s*([A-Z][A-Za-z]*),", body, re.M)
        codes = {re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower() for name in names}
        self.assertEqual(codes, shared.HUB_ERRORS)

    def test_an_unknown_code_from_the_hub_counts_as_a_protocol_error(self):
        self.assertEqual(shared._hub_error({"code": "something_new", "message": "x"}).code, "protocol")
        self.assertEqual(shared._hub_error({"code": ["need_launch"]}).code, "protocol")
        self.assertEqual(shared._hub_error({"code": "need_launch"}).code, "need_launch")


class LogFormatTests(unittest.TestCase):
    def test_the_lines_the_test_scripts_look_for_match_what_the_plugin_logs(self):
        root = os.path.join(os.path.dirname(__file__), "..", "..", "..", "..")
        lines = {
            "agent": shared.LOG_AGENT % ("web1", "root", "3.11.2", "5ms"),
            "shell": shared.LOG_SHELL_SPEED % "LANG needs a fresh interpreter",
            "plain": shared.LOG_PLAIN % ("exec", "ssh", "busy", "3ms"),
        }
        expected = {
            "tests/differential/run.sh": [
                (r"ansible-warm: ((exec|put|fetch) via plain (ssh|docker|podman)|module ran in the shell at vanilla speed)",
                 ("shell", "plain")),
                (r"ansible-warm: agent for web1 as ", ("agent",)),
                (r" total=[^ ]*$", ("plain",)),
            ],
            "tests/smoke/run.sh": [
                (r"ansible-warm: .* via plain ssh", ("plain",)),
                (r"ansible-warm: agent for web1 as root ", ("agent",)),
            ],
        }
        for script, patterns in expected.items():
            with open(os.path.join(root, script)) as f:
                text = f.read()
            for pattern, kinds in patterns:
                self.assertIn(pattern.replace("web1", "$host").replace(" as root ", " as $who "), text, script)
                for kind in kinds:
                    self.assertRegex(lines[kind], pattern, kind)


class HubClientTests(unittest.TestCase):
    def call(self, behaviour, header, stdin=b""):
        hub = FakeHub(behaviour)
        try:
            client = shared.HubClient(hub.path)
            try:
                with self.assertRaises(shared.HubError) as caught:
                    client.call(header, stdin)
                return caught.exception, client
            finally:
                client.close()
        finally:
            hub.close()

    def test_exec_cut_off_after_sending_is_lost(self):
        e, client = self.call(hang_up, {"op": "exec", "cmd": "true"})
        self.assertEqual(e.code, "lost")
        self.assertTrue(client.broken)

    def test_garbled_answer_to_exec_is_lost(self):
        e, client = self.call(answer_other_request, {"op": "exec", "cmd": "true"})
        self.assertEqual(e.code, "lost")
        self.assertTrue(client.broken)

    def test_other_operations_cut_off_are_only_unavailable(self):
        for op in ("put", "launch", "reset"):
            e, client = self.call(hang_up, {"op": op})
            self.assertEqual(e.code, "unavailable", op)
            self.assertTrue(client.broken)

    def test_a_command_answered_without_a_status_is_lost_not_rerun(self):
        for body in (b'{"mode": "warm"}', b'{"rc": "0"}', b'{"rc": true}', b"[0]", b"not json"):
            e, client = self.call(answer(body), {"op": "exec", "cmd": "true"})
            self.assertEqual(e.code, "lost", body)
            self.assertTrue(client.broken)

    def test_a_malformed_answer_to_other_operations_is_only_unavailable(self):
        e, client = self.call(answer(b"[]"), {"op": "put"})
        self.assertEqual(e.code, "unavailable")
        self.assertTrue(client.broken)

    def test_a_status_is_only_required_for_commands(self):
        hub = FakeHub(answer(b'{"ok": true}'))
        self.addCleanup(hub.close)
        client = shared.HubClient(hub.path)
        self.addCleanup(client.close)
        self.assertEqual(client.call({"op": "put"}, b"")[0], {"ok": True})

    def test_a_malformed_hello_closes_the_socket_with_a_clear_code(self):
        proto = shared.PROTO
        cases = {
            "bad_hello": [
                hello(b"not json"),
                hello([proto]),
                hello({"proto": proto, "limits": [1]}),
                hello({"proto": proto, "limits": {"data": 0}}),
                hello({"proto": proto, "limits": {"json": "65536"}}),
                hello({"proto": proto, "become_salt": "zz"}),
                hello({"proto": proto, "become_salt": 7}),
                hello({"proto": proto}, kind=shared.STDOUT),
            ],
            "unsupported": [
                hello({"proto": proto + 1}),
                hello({"code": "unsupported", "message": "protocol 1 is not supported"}, kind=shared.ERROR),
            ],
        }
        for code, hellos in cases.items():
            for body in hellos:
                hub = FakeHub(answer_error, hello=body)
                try:
                    with self.assertRaises(shared.HubError) as caught:
                        shared.HubClient(hub.path)
                    self.assertEqual(caught.exception.code, code, body)
                finally:
                    hub.close()

    def test_stdin_is_sent_in_chunks_of_the_hubs_data_limit(self):
        hub = FakeHub(answer_error, {"data": 1000})
        self.addCleanup(hub.close)
        client = shared.HubClient(hub.path)
        self.addCleanup(client.close)
        with self.assertRaises(shared.HubError):
            client.call({"op": "exec", "cmd": "true"}, b"x" * 2500)
        self.assertEqual(hub.frames, [(shared.STDIN, 1000), (shared.STDIN, 1000), (shared.STDIN, 500), (shared.STDIN_END, 0)])

    def test_hub_errors_pass_through_and_keep_the_client(self):
        e, client = self.call(answer_error, {"op": "exec", "cmd": "true"})
        self.assertEqual(e.code, "need_launch")
        self.assertFalse(client.broken)

    def test_requests_over_the_hub_limits_are_not_sent_and_keep_the_client(self):
        hub = FakeHub(answer_error, {"data": 65536, "json": 1024, "stdin": 4096})
        try:
            client = shared.HubClient(hub.path)
            try:
                for header, stdin in (({"op": "exec", "cmd": "x" * 2000}, b""), ({"op": "put"}, b"x" * 5000)):
                    with self.assertRaises(shared.HubError) as caught:
                        client.call(header, stdin)
                    self.assertEqual(caught.exception.code, "too_large")
                    self.assertFalse(client.broken)
                with self.assertRaises(shared.HubError) as caught:
                    client.call({"op": "exec", "cmd": "true"}, b"x" * 4096)
                self.assertEqual(caught.exception.code, "need_launch")
            finally:
                client.close()
        finally:
            hub.close()

    def test_broken_client_refuses_further_calls(self):
        _, client = self.call(hang_up, {"op": "exec", "cmd": "true"})
        with self.assertRaises(shared.HubError) as caught:
            client.call({"op": "exec", "cmd": "true"}, b"")
        self.assertEqual(caught.exception.code, "unavailable")


class SocketTrustTests(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.dir = os.path.join(self.base, "sockets")
        os.mkdir(self.dir, 0o700)
        os.chmod(self.dir, 0o700)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_private_directory_is_accepted(self):
        self.assertIsNone(shared._private_dir_problem(self.dir))
        self.assertIsNone(shared._private_dir_problem(os.path.join(self.base, "missing")))

    def test_open_symlinked_or_non_directories_are_refused(self):
        os.chmod(self.dir, 0o755)
        self.assertIn("other users", shared._private_dir_problem(self.dir))
        os.chmod(self.dir, 0o700)
        link = os.path.join(self.base, "link")
        os.symlink(self.dir, link)
        self.assertEqual(shared._private_dir_problem(link), "is not a directory")
        plain = os.path.join(self.base, "file")
        open(plain, "w").close()
        self.assertEqual(shared._private_dir_problem(plain), "is not a directory")

    def test_hub_run_by_another_user_is_not_trusted(self):
        hub = FakeHub(answer_error)
        saved = shared._peer_uid
        shared._peer_uid = lambda sock, path: os.getuid() + 1
        try:
            with self.assertRaises(shared.HubError) as caught:
                shared.HubClient(hub.path)
            self.assertEqual(caught.exception.code, "untrusted")
        finally:
            shared._peer_uid = saved
            socket.socket(socket.AF_UNIX).connect(hub.path)
            hub.close()

    def test_peer_uid_is_ours_for_our_own_socket(self):
        if not hasattr(socket, "SO_PEERCRED"):
            self.skipTest("no SO_PEERCRED")
        a, b = socket.socketpair()
        with a, b:
            self.assertEqual(shared._peer_uid(a, "/nonexistent"), os.getuid())

    def test_without_peer_credentials_the_socket_owner_is_checked(self):
        saved = socket.SO_PEERCRED
        del socket.SO_PEERCRED
        try:
            hub = FakeHub(answer_error)
            try:
                self.assertEqual(shared._peer_uid(None, hub.path), os.getuid())
                shared.HubClient(hub.path).close()
            finally:
                hub.close()
        finally:
            socket.SO_PEERCRED = saved

    def test_open_socket_directory_starts_no_hub_and_falls_back(self):
        os.chmod(self.dir, 0o777)
        started = []
        stub = types.SimpleNamespace(
            _warm_hub=None,
            _WARM_PLAIN="ssh",
            _warm_hub_failed=False,
            _warm_socket_path=lambda: (self.dir, 4242),
            _warm_start_hub=lambda directory, run: started.append(run) or True,
            _warm_host=lambda: "web1",
        )
        self.assertIsNone(warm.Connection._warm_client(stub))
        self.assertTrue(stub._warm_hub_failed)
        self.assertEqual(started, [])


    def test_a_hub_that_cannot_be_executed_is_not_tried_again_in_the_run(self):
        options = {"warm_hub": os.path.join(self.dir, "missing-hub")}
        warnings = []
        saved = shared.display.warning
        shared.display.warning = warnings.append
        try:
            for _ in range(3):
                stub = types.SimpleNamespace(
                    _warm_hub=None,
                    _WARM_PLAIN="ssh",
                    _warm_hub_failed=False,
                    _warm_socket_path=lambda: (self.dir, 4242),
                    _warm_host=lambda: "web1",
                    get_option=options.get,
                )
                stub._warm_start_hub = lambda directory, run, stub=stub: warm.Connection._warm_start_hub(
                    stub, directory, run)
                self.assertIsNone(warm.Connection._warm_client(stub))
        finally:
            shared.display.warning = saved
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("cannot start the hub", warnings[0])


class RunIdTests(unittest.TestCase):
    def path(self, run):
        stub = types.SimpleNamespace(_warm_run=run, get_option=lambda name: "/tmp/warm-sockets")
        return warm.Connection._warm_socket_path(stub)

    def test_workers_use_the_playbook_pid_they_are_given(self):
        self.assertEqual(self.path("4242"), ("/tmp/warm-sockets", 4242))

    def test_the_main_process_uses_its_own_pid(self):
        self.assertEqual(self.path(None), ("/tmp/warm-sockets", os.getpid()))

    def test_without_a_hub_the_client_can_stay_away_without_starting_one(self):
        base = tempfile.mkdtemp()
        try:
            os.chmod(base, 0o700)
            started = []
            stub = types.SimpleNamespace(
                _warm_hub=None,
                _warm_hub_failed=False,
                _warm_socket_path=lambda: (base, 4242),
                _warm_start_hub=lambda directory, run: started.append(run) or True,
                _warm_host=lambda: "web1",
            )
            self.assertIsNone(warm.Connection._warm_client(stub, start=False))
            self.assertEqual(started, [])
            self.assertFalse(stub._warm_hub_failed)
        finally:
            shutil.rmtree(base, ignore_errors=True)


class ControlPathTests(unittest.TestCase):
    def target(self, control_path, ssh_args, **extra):
        calls = []
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        master = os.path.join(base, "web1-ops")
        open(master, "w").close()

        class Client:
            def call(self, request, stdin=None):
                calls.append(request)
                return {"control_path": master}, b"", b""

        options = {"control_path": control_path, "control_path_dir": base, "port": None, "remote_user": "ops",
                   "ssh_args": ssh_args, "ssh_common_args": "", "ssh_extra_args": "", "host": "web1",
                   "ssh_executable": "tools/ssh"}
        options.update(extra)
        delegate = types.SimpleNamespace(get_option=options.get)
        stub = types.SimpleNamespace(_warm_target_cache=None, _warm_delegate=delegate, _warm_host=lambda: "web1",
                                     get_option={"warm_audit": True}.get)
        stub._warm_ssh_args = lambda: warm.Connection._warm_ssh_args(stub)
        stub._warm_resolve = lambda client, args: warm.Connection._warm_resolve(stub, client, args)
        stub._warm_ssh_executable = lambda: warm.Connection._warm_ssh_executable(stub)
        target = warm.Connection._warm_target(stub, Client(), None)
        return target, calls, base

    def test_tokens_in_control_path_are_expanded_by_ssh(self):
        target, calls, base = self.target("%(directory)s/%%h-%%r", "-o ControlMaster=auto -o ControlPersist=60s")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["op"], "resolve")
        self.assertEqual(calls[0]["args"][-2:], ["-o", "ControlPath=%s/%%h-%%r" % base])
        self.assertIs(target["audit"], True)
        self.assertEqual(target["via"]["ssh"]["ssh_args"], calls[0]["args"][:-2])
        self.assertEqual(calls[0]["ssh"], os.path.abspath("tools/ssh"))
        self.assertEqual(target["via"]["ssh"]["control_path"], os.path.join(base, "web1-ops"))

    def test_port_and_user_come_where_ansible_puts_them_so_ssh_resolves_the_same_path(self):
        target, calls, base = self.target("%(directory)s/%%r@%%h:%%p", "-o ControlPersist=60s", port=2222,
                                          ssh_common_args="-o User=other -p 22", ssh_extra_args="-o Port=23")
        self.assertEqual(calls[0]["args"], ["-o", "ControlPersist=60s", "-o", "Port=2222", "-o", 'User="ops"',
                                            "-o", "User=other", "-p", "22", "-o", "Port=23",
                                            "-o", "ControlPath=%s/%%r@%%h:%%p" % base])
        self.assertNotIn("port", calls[0])
        self.assertNotIn("user", calls[0])

    def test_plain_control_path_needs_no_ssh(self):
        target, calls, base = self.target("%(directory)s/web1-ops", "-o ControlMaster=auto -o ControlPersist=60s")
        self.assertEqual(calls, [])
        self.assertEqual(target["via"]["ssh"]["control_path"], os.path.join(base, "web1-ops"))


class AgentPythonTests(unittest.TestCase):
    def python(self, payload, configured="auto"):
        stub = types.SimpleNamespace(get_option={"warm_agent_python": configured}.get)
        return warm.Connection._warm_agent_python(stub, payload)

    def test_any_absolute_interpreter_is_offered_to_the_agent(self):
        for path in ("/usr/bin/python3", "/usr/libexec/platform-python", "/opt/pypy/bin/pypy3"):
            self.assertEqual(self.python(path), path)

    def test_commands_and_relative_names_fall_back_to_python3(self):
        for payload in (None, "", "python3", "/usr/bin/env python3", "/usr/bin/python3\t-I"):
            self.assertEqual(self.python(payload), "python3")

    def test_a_configured_interpreter_wins(self):
        self.assertEqual(self.python("/usr/libexec/platform-python", "/usr/bin/python3.12"), "/usr/bin/python3.12")


class HubExecutableTests(unittest.TestCase):
    def test_the_hub_next_to_the_python_running_ansible_comes_before_path(self):
        venv = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, venv, True)
        hub = os.path.join(venv, "ansible-warm-hub")
        original = shared.sys.executable
        shared.sys.executable = os.path.join(venv, "python3")
        self.addCleanup(setattr, shared.sys, "executable", original)
        self.assertEqual(shared._hub_executable("ansible-warm-hub"), "ansible-warm-hub")
        open(hub, "w").close()
        self.assertEqual(shared._hub_executable("ansible-warm-hub"), "ansible-warm-hub")
        os.chmod(hub, 0o755)
        self.assertEqual(shared._hub_executable("ansible-warm-hub"), hub)
        self.assertEqual(shared._hub_executable("/opt/hub"), "/opt/hub")
        self.assertEqual(shared._hub_executable("my-hub"), "my-hub")


class VersionTests(unittest.TestCase):
    def test_the_plugin_reports_the_version_the_wheel_is_built_with(self):
        cargo = os.path.join(HERE, "..", "..", "..", "..", "Cargo.toml")
        with open(cargo) as f:
            section = f.read().split("[workspace.package]", 1)[1]
        version = re.search(r'^version = "([^"]+)"$', section, re.M).group(1)
        self.assertEqual(shared.VERSION, version)


class UnwrapTests(unittest.TestCase):
    def setUp(self):
        from ansible.plugins.loader import shell_loader
        self.stub = types.SimpleNamespace(_shell=shell_loader.get("sh"))

    def unwrap(self, cmd):
        return warm.Connection._warm_unwrap(self.stub, cmd)

    def test_the_shell_wrapper_ansible_builds_is_taken_apart(self):
        inner = "echo 'it''s' > /tmp/x"
        self.assertEqual(self.unwrap("/bin/sh -c %s" % shlex.quote(inner)), ("/bin/sh", inner, False))
        sleeping = self.stub._shell.append_command(inner, "sleep 0")
        self.assertEqual(self.unwrap("/bin/bash -c %s" % shlex.quote(sleeping)), ("/bin/bash", inner, True))

    def test_anything_but_the_exact_wrapper_is_run_as_it_is(self):
        for cmd in ("sh -c 'echo hi'", "/bin/sh -c  'echo hi'", "/bin/sh -c \"echo hi\"", "/bin/sh -x 'echo hi'",
                    "/bin/sh -c 'echo hi' extra"):
            self.assertEqual(self.unwrap(cmd), (None, cmd, False), cmd)
        self.assertEqual(self.unwrap("/bin/sh -c 'echo hi &&  sleep 0'"), ("/bin/sh", "echo hi &&  sleep 0", False))

    def test_a_command_shlex_cannot_split_is_left_to_plain_ssh(self):
        for cmd in ("/bin/echo hi # don't", "/bin/sh -c 'unbalanced"):
            self.assertEqual(warm.Connection._warm_unwrap(types.SimpleNamespace(), cmd), (None, cmd, False))


class BecomeRecorderTests(unittest.TestCase):
    def test_the_become_wrapper_is_remembered_with_the_command_it_wraps(self):
        from ansible.plugins.loader import shell_loader
        become = become_loader.get("sudo")
        become.set_options(direct={"become_user": "root"})
        built = {}
        recorder = shared._BecomeRecorder(become, built)
        shell = shell_loader.get("sh")
        wrapped = recorder.build_become_command("echo hi", shell)
        self.assertNotEqual(wrapped, "echo hi")
        self.assertEqual(built, {wrapped: shared._Built("echo hi", become.success, False)})
        self.assertEqual(recorder.build_become_command("", shell), "")
        self.assertEqual(len(built), 1)
        recorder.prompt = "[sudo via ansible] password:"
        self.assertEqual(become.prompt, "[sudo via ansible] password:")
        self.assertEqual(recorder.name, "sudo")


class RelaunchTests(unittest.TestCase):
    def call(self, codes):
        calls, launches = [], []

        class Client:
            def call(self, request, data):
                calls.append(request)
                if codes:
                    raise shared.HubError(codes.pop(0), "from the hub")
                return {"rc": 0}, b"", b""

        stub = types.SimpleNamespace(_warm_host=lambda: "web1",
                                     _warm_launch=lambda client, target, python: launches.append(python))
        result = warm.Connection._warm_call(stub, Client(), {"host": "web1"}, "/usr/bin/python3", {"op": "exec"}, b"")
        return result[1], len(calls), launches

    def test_a_missing_or_retired_agent_is_launched_and_the_call_sent_once_more(self):
        for code in ("need_launch", "agent_retired"):
            self.assertEqual(self.call([code]), (({"rc": 0}, b"", b""), 2, ["/usr/bin/python3"]), code)

    def test_other_errors_and_a_second_refusal_are_not_retried(self):
        for codes in (["busy"], ["need_launch", "need_launch"]):
            with self.assertRaises(shared.HubError) as caught:
                self.call(list(codes))
            self.assertEqual(caught.exception.code, codes[-1])


class LaunchTests(unittest.TestCase):
    def test_the_launch_names_its_interpreter_so_the_hub_can_remember_a_failure(self):
        calls = []

        class Client:
            def call(self, request, stdin=None, converse=None):
                calls.append(dict(request))
                if request["op"] == "stage0":
                    return {"stage0": "stage0 for " + request["python"]}, b"", b""
                return {"user": "ops", "python": "3.12"}, b"", b""

        stub = types.SimpleNamespace(get_option={"warm_agent_python": "auto"}.get, _warm_host=lambda: "web1",
                                     _warm_delegate=types.SimpleNamespace(get_option={"timeout": 10}.get),
                                     _warm_ssh_executable=lambda: None)
        stub._warm_timeout = lambda: warm.Connection._warm_timeout(stub)
        stub._warm_launch_fields = lambda command, target: warm.Connection._warm_launch_fields(stub, command, target)
        stub._warm_agent_python = lambda payload: warm.Connection._warm_agent_python(stub, payload)
        warm.Connection._warm_launch(stub, Client(), {"become_user": None}, "/usr/bin/python3")
        self.assertEqual([c["op"] for c in calls], ["stage0", "launch"])
        self.assertEqual(calls[1]["python"], "/usr/bin/python3")
        self.assertEqual(calls[1]["command"], "stage0 for /usr/bin/python3")


class SplitEnvTests(unittest.TestCase):
    def setUp(self):
        from ansible.plugins.loader import shell_loader
        self.shell = shell_loader.get("sh")

    def test_ansible_env_prefix_is_split_into_variables_and_interpreter(self):
        env = {"http_proxy": "http://p:3128", "ODD": "it's $HOME `x` \"q\" \\ \n end", "EMPTY": ""}
        cmd = self.shell.env_prefix(**env) + " /usr/bin/python3"
        self.assertEqual(shared._split_env(self.shell, cmd), (env, "/usr/bin/python3"))

    def test_anything_else_stays_one_command(self):
        for cmd in ("/usr/bin/python3", "A=1 B=2", "A=$(id) /usr/bin/python3", "A=1 /usr/bin/python3 -u",
                    "A=1  /usr/bin/python3", "1A=x /usr/bin/python3", "A=1 A=2 /usr/bin/python3",
                    "A=\"x\" /usr/bin/python3", "A='x /usr/bin/python3", "cd /tmp; A=1 /usr/bin/python3"):
            self.assertEqual(shared._split_env(self.shell, cmd), (None, cmd), cmd)


class SplitScriptTests(unittest.TestCase):
    def setUp(self):
        from ansible.plugins.loader import shell_loader
        self.shell = shell_loader.get("sh")
        self.path = "/home/ops/.ansible/tmp/ansible-tmp-1797718327.09-50921-2651/AnsiballZ_ping.py"

    def test_the_command_ansible_builds_for_a_module_file_is_recognised(self):
        for env in ({}, {"http_proxy": "http://p:3128", "ODD": "it's $HOME"}):
            cmd = self.shell.build_module_command(self.shell.env_prefix(**env) if env else "", "#!/usr/bin/python3",
                                                  self.path).strip()
            self.assertEqual(shared._split_script(self.shell, cmd), (env or None, "/usr/bin/python3", self.path), cmd)

    def test_anything_else_is_not_a_module_file(self):
        for cmd in ("/usr/bin/python3", "/usr/bin/python3 " + self.path + " /tmp/args",
                    "/usr/bin/python3 relative/AnsiballZ_ping.py", "/usr/bin/python3 /tmp/ping.py",
                    "/usr/bin/python3 /tmp/AnsiballZ_ping.py; rm -rf /tmp/x", "A=1  /usr/bin/python3 " + self.path,
                    "A=$(id) /usr/bin/python3 " + self.path, "A=1 A=2 /usr/bin/python3 " + self.path,
                    "/usr/bin/python3 '/tmp/a b/AnsiballZ_ping.py'", "X=1 " + self.path,
                    "/usr/bin/python3 -u " + self.path):
            self.assertIsNone(shared._split_script(self.shell, cmd), cmd)

class TtyNoteTests(unittest.TestCase):
    def note(self, info):
        class Client:
            def call(self, request, stdin=None):
                return info, b"", b""

        stub = types.SimpleNamespace(_warm_note=None, _warm_host=lambda: "web1", _warm_ssh_args=lambda: [])
        stub._warm_resolve = lambda client, args: info
        return warm.Connection._warm_tty_note(stub, Client())

    def test_the_ssh_client_closing_line_follows_its_log_level_and_host_name(self):
        self.assertEqual(self.note({"hostname": "web1.example", "log_level": "INFO"}),
                         b"Shared connection to web1.example closed.\r\n")
        self.assertEqual(self.note({"hostname": None, "log_level": "DEBUG3"}), b"Shared connection to web1 closed.\r\n")
        for level in ("QUIET", "FATAL", "ERROR", "error"):
            self.assertEqual(self.note({"hostname": "web1", "log_level": level}), b"")


class UnprotectedAgentTests(unittest.TestCase):
    def test_only_a_new_linux_agent_that_stayed_dumpable_is_reported(self):
        self.assertTrue(shared._unprotected({"dumpable": True, "platform": "linux", "reused": False}))
        for result in ({"dumpable": False, "platform": "linux"}, {"dumpable": True, "platform": "freebsd14"},
                       {"dumpable": True, "platform": "linux", "reused": True}, {"platform": "linux"}):
            self.assertFalse(shared._unprotected(result), result)


class HubStartTests(unittest.TestCase):
    def stub(self, base, hub):
        options = {"warm_hub": hub}
        stub = types.SimpleNamespace(_warm_hub=None, _warm_hub_failed=False, _WARM_PLAIN="ssh", get_option=options.get,
                                     _warm_socket_path=lambda: (base, 4242), _warm_host=lambda: "web1")
        for name in ("_warm_start_hub", "_warm_hub_gave_up"):
            setattr(stub, name, getattr(warm.Connection, name).__get__(stub))
        return stub

    def test_a_hub_that_exits_is_reported_once_and_not_waited_for_again(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top, True)
        base = os.path.join(top, "sockets")
        hub = os.path.join(top, "fake-hub")
        with open(hub, "w") as f:
            f.write("#!/bin/sh\necho 'ansible-warm-hub[1] Error: cannot listen: \033[31mboom' >&2\nexit 1\n")
        os.chmod(hub, 0o700)
        warnings = []
        original = shared.display.warning
        shared.display.warning = warnings.append
        try:
            started = time.monotonic()
            self.assertIsNone(warm.Connection._warm_client(self.stub(base, hub)))
            self.assertLess(time.monotonic() - started, shared.HUB_START_WAIT)
            self.assertTrue(os.path.exists(os.path.join(base, "hub-4242.failed")))
            os.unlink(hub)
            self.assertIsNone(warm.Connection._warm_client(self.stub(base, hub)))
        finally:
            shared.display.warning = original
        self.assertEqual(len(warnings), 1)
        self.assertIn("status 1: ansible-warm-hub[1] Error: cannot listen: ?[31mboom", warnings[0])


    def test_a_hub_that_answers_wrongly_is_not_replaced_by_a_second_one(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        started = os.path.join(base, "started")
        hub_program = os.path.join(base, "fake-hub")
        with open(hub_program, "w") as f:
            f.write("#!/bin/sh\ntouch %s\nsleep 30\n" % started)
        os.chmod(hub_program, 0o700)
        hub = FakeHub(answer_error, hello=hello({"proto": shared.PROTO + 1}), path=os.path.join(base, "hub-4242.sock"))
        self.addCleanup(hub.close)
        warnings = []
        original = shared.display.warning
        shared.display.warning = warnings.append
        try:
            stub = self.stub(base, hub_program)
            self.assertIsNone(warm.Connection._warm_client(stub))
        finally:
            shared.display.warning = original
        self.assertTrue(stub._warm_hub_failed)
        self.assertFalse(os.path.exists(started))
        self.assertEqual(len(warnings), 1)
        self.assertIn("hub speaks protocol", warnings[0])


class InterruptedCallTests(unittest.TestCase):
    def test_a_call_cut_short_by_a_task_timeout_leaves_the_connection_for_a_new_one(self):
        class TaskTimeout(Exception):
            pass

        def interrupt(request, converse=None):
            raise TaskTimeout()

        hub = FakeHub(answer_error)
        self.addCleanup(hub.close)
        client = shared.HubClient(hub.path)
        client._answer = interrupt
        with self.assertRaises(TaskTimeout):
            client.call({"op": "exec"})
        self.assertTrue(client.interrupted)
        self.assertFalse(client.broken)
        with self.assertRaises(shared.HubError):
            client.call({"op": "exec"})
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        os.chmod(base, 0o700)
        stub = types.SimpleNamespace(_warm_hub=client, _warm_hub_failed=False, _WARM_PLAIN="ssh",
                                     _warm_socket_path=lambda: (base, 4242), _warm_host=lambda: "web1")
        self.assertIsNone(warm.Connection._warm_client(stub, start=False))
        self.assertIsNone(stub._warm_hub)
        self.assertFalse(stub._warm_hub_failed)
        self.assertEqual(client.sock.fileno(), -1)


class Stub:
    _WARM_PLAIN = "ssh"

    def _warm_host(self):
        return "web1"


class PlainTests(unittest.TestCase):
    def test_plain_ssh_runs_the_call_and_logs_why_even_when_it_fails(self):
        logged = []
        stub = types.SimpleNamespace(get_option={"warm_enabled": True}.get, _warm_host=lambda: "web1", _WARM_PLAIN="ssh")
        saved = shared.display.vvv
        shared.display.vvv = lambda message, host=None: logged.append(message.split(" total=")[0])
        try:
            self.assertEqual(warm.Connection._warm_plain(stub, "put", "relative path", lambda a, b: (a, b), 1, b=2),
                             (1, 2))
            with self.assertRaises(ZeroDivisionError):
                warm.Connection._warm_plain(stub, "exec", "no hub", lambda: 1 / 0)
            stub.get_option = {"warm_enabled": False}.get
            warm.Connection._warm_plain(stub, "fetch", "fetch is not offloaded", lambda: None)
        finally:
            shared.display.vvv = saved
        self.assertEqual(logged, ["ansible-warm: put via plain ssh (relative path)",
                                  "ansible-warm: exec via plain ssh (no hub)"])


class ErrorHandlingTests(unittest.TestCase):
    def test_lost_exec_fails_the_task_instead_of_running_it_again(self):
        with self.assertRaises(AnsibleConnectionFailure):
            warm.Connection._warm_handle_error(Stub(), shared.HubError("lost", "hub went away"))

    def test_a_put_whose_control_path_cannot_be_resolved_uses_plain_ssh(self):
        def resolve_fails(client, become_user, become_key=None):
            raise shared.HubError("resolve_failed", "ssh -G failed")

        options = {"warm_enabled": True, "warm_put_max": 1 << 20}
        stub = types.SimpleNamespace(get_option=options.get, _warm_client=lambda: object(), _warm_target=resolve_fails,
                                     _warm_host=lambda: "web1", _shell=None, _WARM_PLAIN="ssh",
                                     _warm_unavailable=lambda: None)
        stub._warm_ready = lambda: warm.Connection._warm_ready(stub)
        stub._warm_handle_error = lambda e: warm.Connection._warm_handle_error(stub, e)
        with tempfile.NamedTemporaryFile() as f:
            with self.assertRaisesRegex(shared._Fallback, "^resolve_failed$"):
                warm.Connection._warm_fast_put(stub, f.name, "/tmp/x")

    def test_a_put_the_agent_cannot_write_fails_under_ssh_and_falls_back_in_containers(self):
        def call(client, target, become, request, data):
            self.assertEqual(request, {"op": "put", "target": {}, "path": "/tmp/x", "mode": 0o600})
            raise shared.HubError("failed", "no space")

        options = {"warm_enabled": True, "warm_put_max": 1 << 20}
        for falls_back in (False, True):
            stub = types.SimpleNamespace(get_option=options.get, _warm_client=lambda: object(), _warm_host=lambda: "web1",
                                         _warm_target=lambda client, become_user: {}, _warm_call=call,
                                         _warm_put_fields=lambda path, st: {"path": path, "mode": 0o600},
                                         _WARM_PUT_FAILURE_FALLS_BACK=falls_back, _warm_ready=lambda: None)
            with tempfile.NamedTemporaryFile() as f:
                if falls_back:
                    with self.assertRaisesRegex(shared._Fallback, "^the agent could not write the file: no space$"):
                        warm.Connection._warm_fast_put(stub, f.name, "/tmp/x")
                else:
                    with self.assertRaisesRegex(shared.AnsibleError, "^failed to transfer file to /tmp/x: no space$"):
                        warm.Connection._warm_fast_put(stub, f.name, "/tmp/x")
        self.assertIs(warm.Connection._WARM_PUT_FAILURE_FALLS_BACK, False)
        self.assertIs(docker.Connection._WARM_PUT_FAILURE_FALLS_BACK, True)
        self.assertIs(podman.Connection._WARM_PUT_FAILURE_FALLS_BACK, True)

    def test_unavailable_hub_falls_back_to_plain_ssh(self):
        with self.assertRaisesRegex(shared._Fallback, "^unavailable$"):
            warm.Connection._warm_handle_error(Stub(), shared.HubError("unavailable", "x"))


class BecomeKeyTests(unittest.TestCase):
    class Client:
        become_salt = "11" * 32

    def key(self, client=None, **options):
        plugin = become_loader.get("sudo")
        plugin.set_options(direct=options)
        stub = types.SimpleNamespace(become=types.SimpleNamespace(_plugin=plugin))
        stub._warm_become_options = lambda: warm.Connection._warm_become_options(stub)
        return warm.Connection._warm_become_key(stub, client or self.Client())

    def test_same_settings_give_the_same_key(self):
        self.assertEqual(self.key(become_pass="pw", become_user="root"), self.key(become_pass="pw", become_user="root"))
        self.assertRegex(self.key(become_pass="pw"), "^[0-9a-f]{64}$")

    def test_password_flags_exe_and_user_change_the_key(self):
        base = self.key(become_pass="pw", become_user="root")
        for changed in (dict(become_pass="other"), dict(become_flags="-E"), dict(become_exe="/opt/sudo"),
                        dict(become_user="app")):
            options = dict(become_pass="pw", become_user="root")
            options.update(changed)
            self.assertNotEqual(self.key(**options), base, changed)

    def test_key_depends_on_the_hub_salt(self):
        other = types.SimpleNamespace(become_salt="22" * 32)
        self.assertNotEqual(self.key(become_pass="pw"), self.key(other, become_pass="pw"))

    def test_without_a_salt_there_is_no_key(self):
        self.assertIsNone(self.key(types.SimpleNamespace(become_salt=None), become_pass="pw"))

def become(name, **options):
    from ansible.plugins.loader import shell_loader
    plugin = become_loader.get(name)
    plugin.set_options(direct=dict({"become_user": "root"}, **options))
    plugin.build_become_command("echo hi", shell_loader.get("sh"))
    return plugin


SUDO_PROMPT = "[sudo via ansible, key=%s] password:"


class BecomeConversationTests(unittest.TestCase):
    def talk(self, plugin, *chunks):
        conversation = warm._BecomeConversation(plugin, PlayContext(), 10)
        return [conversation(kind, data)["become"] for kind, data in chunks], conversation

    def test_the_port_examines_output_exactly_like_ansible_builtin_ssh(self):
        from ansible.plugins.connection import ssh as vanilla
        cases = [
            ("sudo", {"become_pass": "pw"}, [b"[sudo via ansible, key=K] password:", b"Sorry, try again.\n"]),
            ("sudo", {}, [b"sudo: a password is required\n", b"Sorry, a password is required to run sudo\n"]),
            ("su", {"become_pass": "pw"}, [b"Password: ", b"\n", b"su: Authentication failure\n"]),
            ("su", {}, [b"Password: ", b"su: Authentication fail", b"ure\nmore"]),
            ("su", {"become_pass": "pw"}, [b"debug1: Password: \n", b"debug3: su: Authentication failure\n"]),
            ("sudo", {"become_pass": "pw"}, [b"motd\nBECOME-SUC", b"CESS-K \r\nrest\n", b"partial"]),
            ("su", {"become_pass": "pw"}, [b"\xff\xfe broken\n", b"Passwort: ", b"\xe5\xaf\x86\xe7\xa0\x81\xef\xbc\x9a"]),
        ]
        for name, options, chunks in cases:
            plugin = become(name, **options)
            plugin.success = "BECOME-SUCCESS-K"
            if name == "sudo" and options:
                plugin.prompt = SUDO_PROMPT % "K"
            ours = warm._BecomeConversation(plugin, PlayContext(), 10)
            theirs = types.SimpleNamespace(become=plugin, _flags=dict(
                become_prompt=False, become_success=False, become_error=False, become_nopasswd_error=False))
            pending = b""
            for chunk in chunks:
                expected = vanilla.Connection._examine_output(theirs, "stderr", "awaiting_prompt", pending + chunk, True)
                got = ours._examine(pending + chunk)
                self.assertEqual(got, expected, (name, chunk))
                pending = got[1]
                flags = {"prompt": theirs._flags["become_prompt"], "success": theirs._flags["become_success"],
                         "error": theirs._flags["become_error"], "nopasswd": theirs._flags["become_nopasswd_error"]}
                self.assertEqual(ours.flags, flags, (name, chunk))

    def test_sudo_with_a_password_answers_the_prompt_then_sees_the_marker(self):
        plugin = become("sudo", become_pass="s3cret")
        said, conversation = self.talk(plugin, (shared.STDERR, plugin.prompt.encode()),
                                       (shared.STDOUT, plugin.success.encode() + b"\n"), (shared.STDOUT, b"late"))
        self.assertEqual(said, ["password", "success", "wait"])
        self.assertFalse(conversation.waiting)

    def test_the_password_is_the_become_password(self):
        plugin = become("su", become_pass="s3cret")
        conversation = warm._BecomeConversation(plugin, PlayContext(), 10)
        self.assertEqual(conversation(shared.STDERR, b"Password: "), {"become": "password", "password": "s3cret"})

    def test_wrong_and_missing_passwords_are_told_apart(self):
        sudo = become("sudo", become_pass="pw")
        self.assertEqual(self.talk(sudo, (shared.STDERR, sudo.prompt.encode()), (shared.STDERR, b"Sorry, try again.\n"))[0],
                         ["password", "incorrect"])
        self.assertEqual(self.talk(sudo, (shared.STDERR, sudo.prompt.encode()), (shared.STDERR, sudo.prompt.encode()))[0],
                         ["password", "incorrect"])
        self.assertEqual(self.talk(become("sudo"), (shared.STDERR, b"sudo: a password is required\n"))[0], ["missing"])
        self.assertEqual(self.talk(become("su", become_pass="pw"), (shared.STDERR, b"Password: "),
                                   (shared.STDERR, b"\nsu: Authentication failure\n"))[0], ["password", "incorrect"])

    def test_su_without_a_password_only_waits_like_ansible_builtin_ssh(self):
        said, conversation = self.talk(become("su"), (shared.STDERR, b"Password: "))
        self.assertEqual(said, ["wait"])
        self.assertTrue(conversation.waiting)
        self.assertEqual(conversation.timeout, 12)

    def test_the_timeout_reports_the_output_ansible_builtin_ssh_would(self):
        plugin = become("sudo", become_pass="pw")
        _, conversation = self.talk(plugin, (shared.STDOUT, b"motd\n"), (shared.STDERR, plugin.prompt.encode()),
                                    (shared.STDOUT, b"half"))
        e = conversation.timed_out()
        self.assertIs(type(e), warm._BECOME_TIMEOUT)
        self.assertEqual(str(e), str(warm._BECOME_TIMEOUT("Timeout (12s) waiting for privilege escalation prompt: "
                                                          "motd\n")))

    def test_the_timeout_is_the_exception_ansible_builtin_ssh_raises(self):
        import inspect
        from ansible.plugins.connection import ssh as vanilla
        source = inspect.getsource(vanilla)
        self.assertIn("raise %s('Timeout (%%ds) waiting for privilege escalation prompt" % warm._BECOME_TIMEOUT.__name__,
                      source)


def converse_with(*answers_wanted):
    def behaviour(conn, request):
        for kind, body in answers_wanted:
            conn.sendall(frame(kind, request, body))
            f = read_frame(conn)
            behaviour.answers.append((f[0], f[1], json.loads(f[2])))
        conn.sendall(frame(shared.RESULT, request, b'{"user": "root"}'))
    behaviour.answers = []
    return behaviour


class ConversingCallTests(unittest.TestCase):
    def test_each_become_output_frame_is_answered_for_its_request(self):
        plugin = become("su", become_pass="pw")
        behaviour = converse_with((shared.STDERR, b"Password: "), (shared.STDOUT, plugin.success.encode() + b"\n"))
        hub = FakeHub(behaviour, takes_stdin=False)
        self.addCleanup(hub.close)
        client = shared.HubClient(hub.path)
        self.addCleanup(client.close)
        conversation = warm._BecomeConversation(plugin, PlayContext(), 10)
        self.assertEqual(client.call({"op": "launch"}, converse=conversation)[0], {"user": "root"})
        self.assertEqual(behaviour.answers, [(shared.STDIN, 1, {"become": "password", "password": "pw"}),
                                             (shared.STDIN, 1, {"become": "success"})])
        self.assertIsNone(client.sock.gettimeout())

    def test_silence_while_waiting_is_the_timeout_of_ansible_builtin_ssh(self):
        def silent(conn, request):
            conn.recv(1)
        hub = FakeHub(silent, takes_stdin=False)
        self.addCleanup(hub.close)
        client = shared.HubClient(hub.path)
        self.addCleanup(client.close)
        conversation = warm._BecomeConversation(become("su"), PlayContext(), 10)
        conversation.timeout = 0.2
        with self.assertRaises(warm._BECOME_TIMEOUT) as caught:
            client.call({"op": "launch"}, converse=conversation)
        self.assertIn("waiting for privilege escalation prompt", str(caught.exception))
        self.assertTrue(client.broken)


class RealPluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from ansible.plugins.loader import init_plugin_loader
        except ImportError:
            return
        init_plugin_loader([COLLECTIONS])

    def connection(self):
        c = connection_loader.get("jan_krueger.warm.ssh", PlayContext(), None)
        c.set_options(var_options={"ansible_host": "target-a"})
        return c

    def test_the_plugin_loads_and_hands_its_options_to_ssh(self):
        c = self.connection()
        self.assertEqual(c._warm_delegate.get_option("host"), "target-a")
        self.assertTrue(c.get_option("warm_enabled"))

    def test_the_delegate_is_the_builtin_ssh_under_the_name_ansible_preloads(self):
        c = self.connection()
        builtin = os.path.splitext(warm.ssh_connection.__file__)[0] + ".py"
        self.assertEqual(os.path.realpath(inspect.getfile(type(c._warm_delegate))), os.path.realpath(builtin))
        self.assertEqual(warm._ssh_delegate_name(), "ansible.legacy.ssh")
        self.assertEqual(c._warm_delegate._load_name, "ssh")

    def test_a_shadowing_ssh_plugin_keeps_the_builtin_delegate(self):
        found = types.SimpleNamespace(resolved=True, plugin_resolved_path="/elsewhere/connection_plugins/ssh.py")
        original = connection_loader.find_plugin_with_context
        connection_loader.find_plugin_with_context = lambda name: found
        try:
            self.assertEqual(warm._ssh_delegate_name(), "ansible.builtin.ssh")
        finally:
            connection_loader.find_plugin_with_context = original

    def test_options_are_found_by_the_name_the_connection_is_used_under(self):
        from ansible import constants as C
        c = self.connection()
        names = getattr(c, "ansible_aliases", None)
        if not names:
            self.skipTest("this ansible-core has no plugin aliases")
        for name in names:
            self.assertEqual(C.config.get_plugin_options_from_var("connection", name, "ansible_host"), ["host"])
            self.assertEqual(C.config.get_plugin_options_from_var("connection", name, "ansible_user"),
                             C.config.get_plugin_options_from_var("connection", "ssh", "ansible_user"))

    def test_set_option_reaches_the_ssh_delegate(self):
        c = self.connection()
        c.set_option("timeout", 3)
        self.assertEqual((c.get_option("timeout"), c._warm_delegate.get_option("timeout")), (3, 3))
        c.set_option("warm_put_max", 5)
        self.assertEqual(c.get_option("warm_put_max"), 5)

    def test_the_default_control_path_is_no_longer_than_the_one_ssh_makes(self):
        c = self.connection()
        ours = c._warm_delegate.get_option("control_path")
        theirs = warm.ssh_connection.Connection._create_control_path("target-a", None, None)
        self.assertNotEqual(ours, theirs)
        self.assertEqual(len(ours), len(theirs))

    def test_windows_shells_get_the_module_settings_of_ssh_and_no_fast_path(self):
        pc = PlayContext()
        pc.shell = "powershell"
        c = connection_loader.get("jan_krueger.warm.ssh", pc, None)
        c.set_options(var_options={"ansible_host": "win1"})
        d = c._warm_delegate
        self.assertTrue(c._shell._IS_WINDOWS)
        for name in ("allow_executable", "always_pipeline_modules", "has_native_async",
                     "module_implementation_preferences"):
            self.assertEqual(getattr(c, name), getattr(d, name), name)
        self.assertFalse(c.allow_executable)
        self.assertEqual(c.module_implementation_preferences[0], ".ps1")
        fallback = sys.modules[type(c).__module__]._Fallback
        with self.assertRaisesRegex(fallback, "^windows shell$"):
            c._warm_fast_exec("/bin/sh -c 'true'", None)
        with self.assertRaisesRegex(fallback, "^windows shell$"):
            c._warm_fast_put(__file__, "/tmp/x")

    def test_a_replaced_play_context_reaches_the_ssh_delegate(self):
        c = self.connection()
        self.assertIs(c._warm_delegate._play_context, c._play_context)
        replacement = PlayContext()
        c._play_context = replacement
        self.assertIs(c._warm_delegate._play_context, replacement)


if __name__ == "__main__":
    unittest.main()


docker = importlib.import_module("ansible_collections.jan_krueger.warm.plugins.connection.docker")
podman = importlib.import_module("ansible_collections.jan_krueger.warm.plugins.connection.podman")


class CollectionVersionTests(unittest.TestCase):
    def root(self, name, text):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        with open(os.path.join(root, name), "w") as f:
            f.write(text)
        return root

    def test_the_version_comes_from_the_manifest_or_from_galaxy_yml(self):
        self.assertEqual(shared._collection_version(self.root(
            "MANIFEST.json", json.dumps({"collection_info": {"version": "3.13.10"}}))), (3, 13, 10))
        self.assertEqual(shared._collection_version(self.root("galaxy.yml", "version: 1.18.1-dev0\n")), (1, 18, 1))
        self.assertIsNone(shared._collection_version(self.root("galaxy.yml", "version: next\n")))
        self.assertIsNone(shared._collection_version(self.root("README", "")))


class DockerConversationTests(unittest.TestCase):
    def talk(self, plugin, *chunks):
        conversation = docker._DockerConversation(plugin, PlayContext(), 10)
        return [conversation(kind, data)["become"] for kind, data in chunks], conversation

    def test_the_password_is_written_once_for_the_prompt_like_community_docker(self):
        plugin = become("sudo", become_pass="pw")
        said, conversation = self.talk(plugin, (shared.STDERR, b"motd\n"), (shared.STDERR, plugin.prompt.encode()),
                                       (shared.STDOUT, plugin.success.encode() + b"\n"))
        self.assertEqual(said, ["wait", "password", "success"])
        first = docker._DockerConversation(plugin, PlayContext(), 10)
        self.assertEqual(first(shared.STDERR, plugin.prompt.encode()), {"become": "password", "password": "pw"})

    def test_output_is_examined_as_a_whole_across_frames(self):
        plugin = become("sudo", become_pass="pw")
        prompt = plugin.prompt.encode()
        said, _ = self.talk(plugin, (shared.STDOUT, prompt[:5]), (shared.STDERR, prompt[5:]))
        self.assertEqual(said, ["wait", "password"])

    def test_the_marker_before_any_prompt_needs_no_password(self):
        plugin = become("sudo", become_pass="pw")
        self.assertEqual(self.talk(plugin, (shared.STDOUT, plugin.success.encode() + b"\n"))[0], ["success"])

    def test_what_community_docker_would_not_answer_is_left_to_it(self):
        sudo = become("sudo", become_pass="pw")
        self.assertEqual(self.talk(sudo, (shared.STDERR, sudo.prompt.encode()),
                                   (shared.STDERR, b"Sorry, try again.\n" + sudo.prompt.encode()))[0],
                         ["password", "abandon"])
        self.assertEqual(self.talk(become("su"), (shared.STDERR, b"Password: "))[0], ["abandon"])

    def test_only_a_conversation_with_a_password_has_a_timeout(self):
        self.assertFalse(self.talk(become("sudo"))[1].waiting)
        plugin = become("sudo", become_pass="pw")
        said, conversation = self.talk(plugin)
        self.assertTrue(conversation.waiting)
        self.assertEqual(conversation.timeout, 10)
        conversation(shared.STDERR, plugin.prompt.encode())
        self.assertFalse(conversation.waiting)

    def test_the_timeout_reports_the_output_like_community_docker(self):
        plugin = become("sudo", become_pass="pw")
        _, conversation = self.talk(plugin, (shared.STDOUT, b"motd\n"))
        e = conversation.timed_out()
        self.assertIs(type(e), shared.AnsibleError)
        self.assertEqual(str(e), str(shared.AnsibleError("timeout waiting for privilege escalation password prompt:\nmotd\n")))


class ContainerResultTests(unittest.TestCase):
    def test_docker_keeps_the_marker_line_when_no_password_is_set(self):
        without = shared._Built("id", "BECOME-SUCCESS-K", False)
        with_password = shared._Built("id", "BECOME-SUCCESS-K", True)
        self.assertEqual(docker.Connection._warm_result(None, 0, b"root\n", b"", None, without),
                         (0, b"BECOME-SUCCESS-K\nroot\n", b""))
        self.assertEqual(docker.Connection._warm_result(None, 0, b"root\n", b"", None, with_password), (0, b"root\n", b""))
        self.assertEqual(docker.Connection._warm_result(None, 0, b"x", b"", None, None), (0, b"x", b""))

    def podman(self):
        module = types.ModuleType("fake_podman_plugin")
        module.PodmanConnectionError = type("PodmanConnectionError", (AnsibleConnectionFailure,), {})
        delegate_class = type("Connection", (), {"__module__": module.__name__})
        sys.modules[module.__name__] = module
        self.addCleanup(sys.modules.pop, module.__name__)
        stub = types.SimpleNamespace(_warm_delegate=delegate_class(), _warm_host=lambda: "web")
        return stub, module.PodmanConnectionError

    def test_podman_always_keeps_the_marker_line(self):
        stub, _ = self.podman()
        built = shared._Built("id", "BECOME-SUCCESS-K", True)
        self.assertEqual(podman.Connection._warm_result(stub, 0, b"root\n", b"", None, built),
                         (0, b"BECOME-SUCCESS-K\nroot\n", b""))

    def test_podman_turns_a_failure_that_reads_like_a_missing_container_into_its_error(self):
        stub, error = self.podman()
        with self.assertRaises(error) as caught:
            podman.Connection._warm_result(stub, 1, b"", b"that file Does Not Exist\n", None, None)
        self.assertEqual(str(caught.exception), "Command execution failed: Container 'web' not found")
        self.assertIs(stub._warm_delegate._connected, False)
        self.assertEqual(podman.Connection._warm_result(stub, 0, b"", b"does not exist", None, None),
                         (0, b"", b"does not exist"))


class ContainerTargetTests(unittest.TestCase):
    def docker_target(self, play_user="pcuser", **options):
        options.setdefault("remote_addr", "web")
        d = types.SimpleNamespace(get_option=options.get, docker_cmd="/usr/bin/docker")
        pc = PlayContext()
        pc.remote_user = play_user
        stub = types.SimpleNamespace(_warm_delegate=d, _play_context=pc, get_option=lambda name: False)
        stub._warm_host = lambda: options["remote_addr"]
        return docker.Connection._warm_target(stub, None, "root", "key")

    def test_docker_targets_carry_what_community_docker_passes_to_docker_exec(self):
        target = self.docker_target(docker_extra_args="--log-level warn", extra_env={"A": "1"}, working_dir="/srv",
                                    privileged=True)
        self.assertEqual(target, {"via": {"container": {
            "engine": "docker", "executable": "/usr/bin/docker", "name": "web",
            "engine_args": ["--log-level", "warn"], "user": "pcuser", "env": {"A": "1"}, "workdir": "/srv",
            "privileged": True, "shell": "/bin/sh"}}, "become_user": "root", "become_key": "key", "audit": False})
        self.assertEqual(self.docker_target(remote_user="app")["via"]["container"]["user"], "app")
        self.assertIsNone(self.docker_target(play_user=None)["via"]["container"]["user"])

    def test_a_killed_command_is_reported_the_way_each_engine_reports_it(self):
        pc = PlayContext()
        pc.executable = "/bin/bash"
        stub = types.SimpleNamespace(_play_context=pc)
        self.assertEqual(docker.Connection._warm_exec_fields(stub, False, None), {"session": {"shell": "/bin/bash"}})
        self.assertEqual(docker.Connection._warm_exec_fields(stub, True, b"x"), {"session": "exec"})
        self.assertEqual(podman.Connection._warm_exec_fields(stub, False, b"x"), {"session": "exec", "stdin_null": False})
        self.assertEqual(podman.Connection._warm_exec_fields(stub, False, None), {"session": "exec", "stdin_null": True})
        self.assertEqual(warm.Connection._warm_exec_fields(stub, False, None), {})

    def test_podman_agents_start_from_the_words_containers_podman_would_run(self):
        stub, _ = self.podman_put_stub()
        self.assertEqual(podman.Connection._warm_launch_fields(stub, "sudo -u root /bin/sh -c 'echo x; python3'",
                                                               {"become_user": None}),
                         {"argv": ["sudo", "-u", "root", "/bin/sh", "-c", "echo x; python3"]})

    def test_a_podman_agent_for_a_remote_user_learns_the_default_group_once_at_launch(self):
        for become_user, answer, expected in ((None, (0, b"60\n", b""), {"default_gid": 60}),
                                              (None, (1, b"", b"no id"), {}),
                                              (None, RuntimeError("gone"), {}),
                                              (None, (0, b"games\n", b""), {}),
                                              ("root", (0, b"60\n", b""), {})):
            stub, delegate = self.podman_put_stub(remote_user="ops")
            calls = []

            def run(args, include_container=True, answer=answer):
                calls.append((args, include_container))
                if isinstance(answer, Exception):
                    raise answer
                return answer

            delegate._run_podman_command = run
            stub._warm_host = lambda: "web"
            stub._warm_default_gid = lambda: podman.Connection._warm_default_gid(stub)
            fields = podman.Connection._warm_launch_fields(stub, "python3", {"become_user": become_user})
            self.assertEqual(fields, dict({"argv": ["python3"]}, **expected))
            self.assertEqual(calls, [] if become_user else [(["exec", "web", "id", "-g"], False)])
        stub, delegate = self.podman_put_stub()
        delegate._run_podman_command = None
        self.assertEqual(podman.Connection._warm_launch_fields(stub, "python3", {"become_user": None}),
                         {"argv": ["python3"]})

    def test_a_non_string_extra_env_value_is_left_to_community_docker(self):
        with self.assertRaises(shared._Fallback):
            self.docker_target(extra_env={"A": 1})

    def test_docker_puts_only_normalised_paths_with_the_container_umask(self):
        st = os.stat(__file__)
        self.assertEqual(docker.Connection._warm_put_fields(None, "/tmp/x", st), {"path": "/tmp/x", "mode": None})
        for path in ("/tmp/./x", "/tmp/a/../x", "/tmp//x"):
            with self.assertRaisesRegex(shared._Fallback, "^path is not normalised$"):
                docker.Connection._warm_put_fields(None, path, st)

    def podman_put_stub(self, mount=None, **options):
        options = dict({"remote_user": None, "mount_detection": True}, **options)
        delegate = types.SimpleNamespace(get_option=options.get, _mount_point=None, mounts=0)

        def setup():
            delegate.mounts += 1
            if isinstance(mount, Exception):
                raise mount
            delegate._mount_point = mount

        delegate._setup_mount_point = setup
        return types.SimpleNamespace(_warm_delegate=delegate), delegate

    def podman_put_fields(self, stub, path="/tmp/x", mode=0o751, ns=1577934245600000000):
        st = types.SimpleNamespace(st_mode=0o100000 | mode, st_mtime_ns=ns)
        stub._warm_refuse_mounted = lambda: podman.Connection._warm_refuse_mounted(stub)
        return podman.Connection._warm_put_fields(stub, path, st)

    def test_podman_puts_through_the_agent_only_where_podman_cp_would_copy(self):
        expected = {"path": "/tmp/x", "mode": 0o751, "archive": {"mtime": 1577934246}}
        stub, delegate = self.podman_put_stub()
        self.assertEqual(self.podman_put_fields(stub), expected)
        self.assertEqual(delegate.mounts, 1)
        stub, delegate = self.podman_put_stub(mount_detection=False)
        self.assertEqual(self.podman_put_fields(stub), expected)
        self.assertEqual(delegate.mounts, 0)
        stub, delegate = self.podman_put_stub(remote_user="ops")
        self.assertEqual(self.podman_put_fields(stub),
                         dict(expected, archive={"mtime": 1577934246, "default_group": True}))
        self.assertEqual(delegate.mounts, 1)
        stub, delegate = self.podman_put_stub()
        del delegate._mount_point
        for stub, why in ((self.podman_put_stub(remote_user="ops:ops")[0], "remote_user names a group"),
                          (self.podman_put_stub(mount="/merged")[0], "the container is mounted"),
                          (self.podman_put_stub(mount=RuntimeError("no"))[0], "the container could not be mounted"),
                          (stub, "containers.podman has no mount detection the plugin knows")):
            with self.assertRaisesRegex(shared._Fallback, "^%s$" % why):
                self.podman_put_fields(stub)
        for path in ("/tmp/./x", "/tmp/a/../x", "/tmp//x"):
            with self.assertRaisesRegex(shared._Fallback, "^path is not normalised$"):
                self.podman_put_fields(self.podman_put_stub()[0], path)

    def test_podman_puts_keep_the_mode_and_the_rounded_mtime_like_podman_cp(self):
        for ns, mtime in ((1577934245499999999, 1577934245), (1577934245500000000, 1577934246),
                          (1577934245000000000, 1577934245), (0, 0)):
            self.assertEqual(self.podman_put_fields(self.podman_put_stub()[0], ns=ns)["archive"], {"mtime": mtime})
        for mode, ns, why in ((0o4755, 0, "the file has special mode bits"), (0o1777, 0, "the file has special mode bits"),
                              (0o644, -1, "the file is older than 1970")):
            with self.assertRaisesRegex(shared._Fallback, "^%s$" % why):
                self.podman_put_fields(self.podman_put_stub()[0], mode=mode, ns=ns)

    def test_podman_settings_the_agent_cannot_honour_turn_it_off(self):
        for options, why in (({"privilege_escalation_method": "sudo", "container_timeout": 0},
                              "privilege_escalation_method sudo"),
                             ({"privilege_escalation_method": "auto", "container_timeout": 5}, "container_timeout is set"),
                             ({"privilege_escalation_method": "none", "container_timeout": 0}, None)):
            stub = types.SimpleNamespace(_warm_off=None, _warm_delegate=types.SimpleNamespace(get_option=options.get))
            self.assertEqual(podman.Connection._warm_unavailable(stub), why)


class ContainerTransportTests(unittest.TestCase):
    def test_action_plugins_see_the_upstream_transports(self):
        self.assertEqual(docker.Connection.transport, "community.docker.docker")
        self.assertEqual(podman.Connection.transport, "containers.podman.podman")
