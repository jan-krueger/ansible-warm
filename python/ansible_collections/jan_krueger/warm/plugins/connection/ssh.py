# SPDX-License-Identifier: GPL-3.0-or-later
DOCUMENTATION = """
name: ssh
short_description: ssh with a persistent agent per host and user
description:
  - Runs tasks through ansible.builtin.ssh and, once its ControlMaster is up,
    through a persistent agent on the target, started over that master.
  - Anything the agent cannot do exactly like ssh is handed to ansible.builtin.ssh.
extends_documentation_fragment:
  - jan_krueger.warm.ssh_options
options:
  warm_enabled:
    description: Use the agent. When false, the plugin behaves exactly like ansible.builtin.ssh.
    type: bool
    default: true
    env:
      - name: ANSIBLE_WARM_ENABLED
    ini:
      - section: warm_connection
        key: enabled
    vars:
      - name: ansible_warm_enabled
  warm_hub:
    description:
      - Path or name of the ansible-warm-hub executable.
      - The default is looked for next to the Python that runs Ansible first, then on C(PATH).
    default: ansible-warm-hub
    env:
      - name: ANSIBLE_WARM_HUB
    ini:
      - section: warm_connection
        key: hub
    vars:
      - name: ansible_warm_hub
  warm_socket_dir:
    description:
      - Private directory for the hub socket. Created with mode 0700 and refused when
        other users can enter it.
      - Defaults to C($XDG_RUNTIME_DIR/ansible-warm), else C(~/.ansible/warm).
    env:
      - name: ANSIBLE_WARM_SOCKET_DIR
    ini:
      - section: warm_connection
        key: socket_dir
  warm_agent_python:
    description: Interpreter for the agent. C(auto) uses the task's interpreter when it is known, else C(python3).
    default: auto
    env:
      - name: ANSIBLE_WARM_AGENT_PYTHON
    ini:
      - section: warm_connection
        key: agent_python
    vars:
      - name: ansible_warm_agent_python
  warm_put_max:
    description: Files larger than this many bytes are transferred by ansible.builtin.ssh.
    type: int
    default: 16777216
    env:
      - name: ANSIBLE_WARM_PUT_MAX
    ini:
      - section: warm_connection
        key: put_max
    vars:
      - name: ansible_warm_put_max
  warm_audit:
    description: Have the agent log each operation to the target's syslog (authpriv).
    type: bool
    default: false
    env:
      - name: ANSIBLE_WARM_AUDIT
    ini:
      - section: warm_connection
        key: audit
    vars:
      - name: ansible_warm_audit
"""

import hashlib
import hmac
import json
import multiprocessing
import os
import re
import shlex
import socket
import stat
import struct
import subprocess
import sys
import sysconfig
import time

from ansible import constants as C
from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.module_utils.common.text.converters import to_bytes, to_native, to_text
from ansible.plugins.connection import ConnectionBase
from ansible.plugins.connection import ssh as ssh_connection
from ansible.plugins.loader import become_loader, connection_loader
from ansible.release import __version__ as ansible_version
from ansible.utils.display import Display
from ansible.utils.path import unfrackpath
import yaml


def _plain(value):
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return str(value)


def ssh_option_definitions():
    connection_loader.get("ssh", class_only=True)
    return _plain(dict(C.config.get_configuration_definitions("connection", "ssh")))


def _mark(entry, field, name_field, collection):
    if isinstance(entry, dict) and field in entry and name_field not in entry:
        entry[name_field] = collection


def _mark_deprecation(deprecation, collection):
    for field in ("removed_at_date", "version"):
        _mark(deprecation, field, "collection_name", collection)


def mark_collection(options, collection):
    for option in options.values():
        if not isinstance(option, dict):
            continue
        _mark(option, "version_added", "version_added_collection", collection)
        for key in ("env", "ini", "vars"):
            if isinstance(option.get(key), list):
                for specifier in option[key]:
                    _mark(specifier, "version_added", "version_added_collection", collection)
                    if isinstance(specifier, dict):
                        _mark_deprecation(specifier.get("deprecated"), collection)
        _mark_deprecation(option.get("deprecated"), collection)
        if isinstance(option.get("suboptions"), dict):
            mark_collection(option["suboptions"], collection)
    return options


def _register_options(module_name):
    parts = module_name.split(".")
    if len(parts) != 6 or parts[0] != "ansible_collections":
        return
    if C.config.get_configuration_definitions("connection", module_name):
        return
    options = mark_collection(ssh_option_definitions(), ".".join(parts[1:3]))
    options.update(yaml.load(DOCUMENTATION, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))["options"])
    C.config.initialize_plugin_configuration_definitions("connection", module_name, options)


_register_options(__name__)


display = Display()

VERSION = "0.2.1"
HUB = "ansible-warm-hub"
PROTO = 2
HELLO = 1
REQUEST = 2
STDIN = 3
STDIN_END = 4
STDOUT = 5
STDERR = 6
RESULT = 7
ERROR = 8
HUB_START_WAIT = 3.0
HUB_ERRORS = frozenset((
    "unsupported", "invalid_request", "need_launch", "no_master", "bootstrap_failed", "launch_failed_earlier",
    "become_incorrect", "become_missing", "agent_lost", "agent_retired", "busy", "failed", "resolve_failed",
    "protocol",
))
_ANSIBLE = tuple(int(p) for p in ansible_version.split(".")[:2])
_BECOME_TIMEOUT = AnsibleConnectionFailure if _ANSIBLE >= (2, 19) else AnsibleError
_SSH_DEBUG = getattr(ssh_connection, "SSH_DEBUG", re.compile(r"^debug\d+: .*"))
BECOME_METHODS = ("sudo", "su")
LOG_AGENT = "ansible-warm: agent for %s as %s (python %s) in %s"
LOG_SHELL_SPEED = "ansible-warm: module ran in the shell at vanilla speed: %s"
LOG_PLAIN = "ansible-warm: %s via plain ssh (%s) total=%s"



def _hub_executable(configured):
    if configured != HUB:
        return configured
    dirs = [os.path.dirname(sys.executable), sysconfig.get_path("scripts")]
    preferred = getattr(sysconfig, "get_preferred_scheme", None)
    if preferred is not None:
        dirs.append(sysconfig.get_path("scripts", preferred("user")))
    for directory in dirs:
        candidate = os.path.join(directory, HUB)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return HUB


def _unprotected(result):
    return result.get("dumpable") is True and not result.get("reused") and \
        str(result.get("platform") or "").startswith("linux")


def _ms(started, until=None):
    return "%.1fms" % (((until or time.monotonic()) - started) * 1000)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _timing(result, size):
    parts = []
    if _number(result.get("hub_ms")):
        parts.append("hub=%.1fms" % result["hub_ms"])
    if _number(result.get("sent")):
        parts.append("sent=%d/%dB" % (result["sent"], size))
    if _number(result.get("received")):
        parts.append("received=%dB" % result["received"])
    if _number(result.get("encode_ms")):
        parts.append("encode=%.1fms" % result["encode_ms"])
    timing = result.get("timing")
    if isinstance(timing, dict):
        parts.extend("%s=%.1f" % (k, v) for k, v in sorted(timing.items())
                     if isinstance(k, str) and k.replace("_", "").isalpha() and k.islower() and _number(v))
    return " ".join(parts)

def _mark_hub_failed(directory, run):
    try:
        os.close(os.open(os.path.join(directory, "hub-%d.failed" % run),
                         os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    except OSError:
        pass


def _private_dir_problem(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        return str(e)
    if not stat.S_ISDIR(st.st_mode):
        return "is not a directory"
    if st.st_uid != os.getuid():
        return "is owned by another user"
    if st.st_mode & 0o077:
        return "is accessible by other users (mode must be 0700)"
    return None


def _peer_uid(sock, path):
    if not hasattr(socket, "SO_PEERCRED"):
        return os.stat(path).st_uid
    data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    return struct.unpack("iII", data)[1]


class _Fallback(Exception):
    pass


class HubError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
SCRIPT_NAME = re.compile(r"/[^\0]*/AnsiballZ_[A-Za-z0-9_.-]+\.py\Z")


def _split_env(shell, cmd):
    try:
        words = shlex.split(cmd)
    except ValueError:
        return None, cmd
    env = {}
    for word in words[:-1]:
        name, sep, value = word.partition("=")
        if not sep or not ENV_NAME.match(name) or name in env:
            return None, cmd
        env[name] = value
    if not env or "=" in words[-1] or shell.env_prefix(**env) + " " + words[-1] != cmd:
        return None, cmd
    return env, words[-1]


def _split_script(shell, cmd):
    try:
        words = shlex.split(cmd)
    except ValueError:
        return None
    if len(words) < 2:
        return None
    python, script = words[-2:]
    env = {}
    for word in words[:-2]:
        name, sep, value = word.partition("=")
        if not sep or not ENV_NAME.match(name) or name in env:
            return None
        env[name] = value
    command = "%s %s" % (python, script)
    if "=" in python or not SCRIPT_NAME.match(script) or shlex.quote(script) != script:
        return None
    if (shell.env_prefix(**env) + " " + command if env else command) != cmd:
        return None
    return env or None, python, script


def _hub_error(body):
    code = body.get("code")
    return HubError(code if isinstance(code, str) and code in HUB_ERRORS else "protocol", str(body.get("message", "")))


def _limit(limits, name, default):
    value = limits.get(name, default)
    if type(value) is not int or value <= 0:
        raise ValueError("the %s limit is %r" % (name, value))
    return value


class HubClient:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.connect(path)
            peer = _peer_uid(self.sock, path)
        except OSError:
            self.sock.close()
            raise
        if peer != os.getuid():
            self.sock.close()
            raise HubError("untrusted", "the hub socket %s belongs to uid %d" % (path, peer))
        self.file = self.sock.makefile("rwb")
        self.broken = False
        self.interrupted = False
        self.next_id = 1
        try:
            self._hello()
        except BaseException:
            self.close()
            raise

    def _hello(self):
        self._send(HELLO, 0, self._json({"proto": PROTO, "client": "ansible-warm-plugin", "version": VERSION}))
        self.file.flush()
        kind, _, body = self._recv()
        try:
            hello = self._load(body)
            if kind == ERROR:
                raise _hub_error(hello)
            if kind != HELLO:
                raise HubError("bad_hello", "hub did not answer HELLO")
            if hello.get("proto") != PROTO:
                raise HubError("unsupported", "hub speaks protocol %r" % hello.get("proto"))
            limits = hello.get("limits", {})
            if not isinstance(limits, dict):
                raise ValueError("limits are not an object")
            self.data_limit = _limit(limits, "data", 1024 * 1024)
            self.json_limit = _limit(limits, "json", 64 * 1024)
            self.stdin_limit = _limit(limits, "stdin", 64 * 1024 * 1024)
            self.become_salt = hello.get("become_salt")
            if self.become_salt is not None:
                bytes.fromhex(self.become_salt)
        except (ValueError, TypeError) as e:
            raise HubError("bad_hello", "the hub's HELLO is malformed: %s" % e)

    @staticmethod
    def _json(value):
        return json.dumps(value, separators=(",", ":")).encode()

    @staticmethod
    def _load(body):
        value = json.loads(body.decode())
        if not isinstance(value, dict):
            raise ValueError("the hub sent %s instead of an object" % type(value).__name__)
        return value

    def _send(self, kind, request, body=b""):
        self.file.write(struct.pack(">IBI", len(body) + 5, kind, request) + body)

    def _recv(self):
        head = self.file.read(9)
        if len(head) != 9:
            raise HubError("protocol", "hub closed the connection")
        length, kind, request = struct.unpack(">IBI", head)
        body = self.file.read(length - 5) if length > 5 else b""
        if len(body) != max(length - 5, 0):
            raise HubError("protocol", "hub closed the connection")
        return kind, request, body

    def call(self, header, stdin=None, converse=None):
        if self.broken or self.interrupted:
            raise HubError("unavailable", "the hub connection is no longer usable")
        body = self._json(header)
        if len(body) > self.json_limit or len(stdin or b"") > self.stdin_limit:
            raise HubError("too_large", "the request exceeds the hub's limits")
        request = self.next_id
        self.next_id += 1
        try:
            self._send(REQUEST, request, body)
            if stdin is not None:
                view = memoryview(stdin)
                for start in range(0, len(view), self.data_limit):
                    self._send(STDIN, request, bytes(view[start:start + self.data_limit]))
                self._send(STDIN_END, request)
            self.file.flush()
        except OSError as e:
            self.broken = True
            raise HubError("unavailable", "cannot send to the hub: %s" % e)
        except BaseException:
            self.interrupted = True
            raise
        try:
            kind, body, out, err = self._answer(request, converse)
        except socket.timeout:
            self.broken = True
            self.close()
            raise converse.timed_out()
        except (OSError, ValueError, HubError) as e:
            self.broken = True
            code = "lost" if header.get("op") == "exec" else "unavailable"
            raise HubError(code, "the hub connection broke during the request: %s" % e)
        except BaseException:
            self.interrupted = True
            raise
        if kind == ERROR:
            raise _hub_error(body)
        if header.get("op") == "exec" and type(body.get("rc")) is not int:
            self.broken = True
            raise HubError("lost", "the hub answered the command without a status")
        return body, out, err

    def _answer(self, request, converse=None):
        out, err = [], []
        while True:
            if converse is not None:
                self.sock.settimeout(converse.timeout if converse.waiting else None)
            kind, req, body = self._recv()
            if req != request:
                raise HubError("protocol", "answer for another request")
            if converse is not None and kind in (STDOUT, STDERR):
                self._send(STDIN, request, self._json(converse(kind, body)))
                self.file.flush()
            elif kind == STDOUT:
                out.append(body)
            elif kind == STDERR:
                err.append(body)
            elif kind in (RESULT, ERROR):
                return kind, self._load(body), b"".join(out), b"".join(err)
            else:
                raise HubError("protocol", "unexpected frame type %d" % kind)

    def close(self):
        try:
            self.file.close()
        except OSError:
            pass
        finally:
            self.sock.close()


class _BecomeConversation:
    def __init__(self, become, play_context, timeout):
        self.become = become
        self.play_context = play_context
        self.timeout = 2 + timeout
        self.prompting = bool(getattr(become, "prompt", None))
        self.waiting = True
        self.flags = dict.fromkeys(("prompt", "success", "error", "nopasswd"), False)
        self.pending = {STDOUT: b"", STDERR: b""}
        self.stdout = b""

    def _examine(self, b_chunk):
        output = []
        for b_line in b_chunk.splitlines(True):
            suppress = False
            if _SSH_DEBUG.match(to_text(b_line).rstrip("\r\n")):
                pass
            elif self.become.expect_prompt() and self.become.check_password_prompt(b_line):
                self.flags["prompt"] = suppress = True
            elif self.become.success and self.become.check_success(b_line):
                self.flags["success"] = suppress = True
            elif self.become.check_incorrect_password(b_line):
                self.flags["error"] = True
            elif self.become.check_missing_password(b_line):
                self.flags["nopasswd"] = True
            if not suppress:
                output.append(b_line)
        remainder = b""
        if output and not output[-1].endswith(b"\n"):
            remainder = output.pop()
        return b"".join(output), remainder

    def _outcome(self):
        if self.flags["success"]:
            return "success"
        if self.flags["error"]:
            return "incorrect"
        if self.flags["nopasswd"]:
            return "missing"
        if self.flags["prompt"]:
            return "incorrect"
        return None

    def __call__(self, kind, b_chunk):
        if not self.waiting:
            return {"become": "wait"}
        output, self.pending[kind] = self._examine(self.pending[kind] + b_chunk)
        if kind == STDOUT:
            self.stdout += output
        answer = {"become": "wait"}
        if self.prompting:
            if self.flags["prompt"]:
                self.flags["prompt"] = self.prompting = False
                password = self.become.get_option("become_pass", playcontext=self.play_context)
                answer = {"become": "password", "password": to_text(password, errors="surrogate_or_strict")}
            elif self.flags["success"]:
                self.prompting = False
        if not self.prompting:
            outcome = self._outcome()
            if outcome is not None:
                self.waiting = False
                answer = {"become": outcome}
        return answer

    def timed_out(self):
        return _BECOME_TIMEOUT("Timeout (%ds) waiting for privilege escalation prompt: %s" % (
            self.timeout, to_native(self.stdout)))


class _BecomeRecorder:
    def __init__(self, plugin, built):
        object.__setattr__(self, "_plugin", plugin)
        object.__setattr__(self, "_warm_built", built)

    def __getattr__(self, name):
        return getattr(self._plugin, name)

    def __setattr__(self, name, value):
        setattr(self._plugin, name, value)

    def build_become_command(self, cmd, shell):
        out = self._plugin.build_become_command(cmd, shell)
        if out != cmd:
            self._warm_built[out] = cmd
        return out


_NOT_SSH_ERRORS_IN_STDERR = _ANSIBLE >= (2, 13)


def _ssh_session_error(rc, out, err, no_log, in_data=None, host=None):
    if rc != 255:
        return
    if in_data:
        raise AnsibleConnectionFailure('Data could not be sent to remote host "%s". Make sure this host can be reached '
                                       'over ssh: %s' % (host, to_native(err)))
    streams = (out, err) if _NOT_SSH_ERRORS_IN_STDERR else (out,)
    if any(s in stream for s in ssh_connection.b_NOT_SSH_ERRORS for stream in streams):
        return
    msg = "Failed to connect to the host via ssh:"
    if no_log:
        raise AnsibleConnectionFailure("%s <error censored due to no log>" % msg)
    raise AnsibleConnectionFailure("%s %s" % (msg, to_text(err).rstrip()))


def _ansible_persistence(args):
    persist = path = False
    for arg in (a.lower() for a in args):
        if "controlpersist" in arg:
            persist = True
        elif "controlpath" in arg:
            path = True
    return persist, path


def _ssh_delegate_name():
    try:
        found = connection_loader.find_plugin_with_context("ansible.legacy.ssh")
    except Exception:
        return "ansible.builtin.ssh"
    path = getattr(found, "plugin_resolved_path", None)
    builtin = os.path.splitext(ssh_connection.__file__)[0] + ".py"
    if getattr(found, "resolved", False) and path and os.path.realpath(path) == os.path.realpath(builtin):
        return "ansible.legacy.ssh"
    return "ansible.builtin.ssh"


class Connection(ConnectionBase):
    transport = "ssh"
    has_pipelining = True

    def __init__(self, play_context, *args, **kwargs):
        self._warm_created = time.monotonic()
        super().__init__(play_context, *args, **kwargs)
        self._warm_delegate = connection_loader.get(_ssh_delegate_name(), play_context, *args, **kwargs)
        for name in ("allow_executable", "always_pipeline_modules", "has_native_async",
                     "module_implementation_preferences"):
            setattr(self, name, getattr(self._warm_delegate, name))
        self._warm_built = {}
        self._warm_hub = None
        self._warm_hub_failed = False
        self._warm_target_cache = None
        self._warm_run = kwargs.get("ansible_playbook_pid")
        self._warm_note = None

    @property
    def _play_context(self):
        return self._warm_play_context

    @_play_context.setter
    def _play_context(self, value):
        self._warm_play_context = value
        delegate = self.__dict__.get("_warm_delegate")
        if delegate is not None:
            delegate._play_context = value

    def set_option(self, option, value):
        super().set_option(option, value)
        if not option.startswith("warm_"):
            self._warm_delegate.set_option(option, value)
            if option in ("host", "port", "remote_user", "control_path", "control_path_dir", "ssh_args",
                          "ssh_common_args", "ssh_extra_args", "ssh_executable"):
                self._warm_target_cache = None

    def set_options(self, task_keys=None, var_options=None, direct=None):
        super().set_options(task_keys=task_keys, var_options=var_options, direct=direct)
        for name in getattr(self, "ansible_aliases", None) or ():
            if not C.config.get_configuration_definitions("connection", name):
                C.config.initialize_plugin_configuration_definitions(
                    "connection", name, C.config.get_configuration_definitions("connection", self._load_name))
        self._warm_delegate.set_options(task_keys=task_keys, var_options=var_options, direct=direct)
        if self.get_option("warm_enabled") and not self._warm_delegate.get_option("control_path"):
            key = "\0".join(str(self._warm_delegate.get_option(n)) for n in ("host", "port", "remote_user"))
            self._warm_delegate.set_option("control_path", "%(directory)s/" + hashlib.sha256(("warm\0" + key).encode()).hexdigest()[:10])
        self._warm_target_cache = None

    def set_become_plugin(self, plugin):
        super().set_become_plugin(_BecomeRecorder(plugin, self._warm_built) if plugin else plugin)
        self._warm_delegate.set_become_plugin(plugin)

    def _connect(self):
        self._connected = True
        return self

    def _warm_ssh_args(self):
        d = self._warm_delegate
        args = shlex.split(to_text(d.get_option("ssh_args") or ""))
        port = d.get_option("port")
        if port is not None:
            args += ["-o", "Port=%s" % port]
        user = d.get_option("remote_user")
        if user:
            args += ["-o", 'User="%s"' % to_text(user)]
        for name in ("ssh_common_args", "ssh_extra_args"):
            args += shlex.split(to_text(d.get_option(name) or ""))
        return args

    def _warm_socket_path(self):
        base = self.get_option("warm_socket_dir")
        if not base:
            runtime = os.environ.get("XDG_RUNTIME_DIR")
            if runtime and os.path.isabs(runtime):
                base = os.path.join(runtime, "ansible-warm")
            else:
                home = os.path.expanduser("~/.ansible")
                os.makedirs(home, mode=0o700, exist_ok=True)
                base = os.path.join(home, "warm")
        run = self._warm_run
        if not run:
            run = os.getpid() if multiprocessing.parent_process() is None else os.getppid()
        return os.path.abspath(base), int(run)

    def _warm_client(self, start=True):
        if self._warm_hub is not None and self._warm_hub.interrupted:
            self._warm_hub.close()
            self._warm_hub = None
        if self._warm_hub is not None and self._warm_hub.broken:
            self._warm_hub.close()
            self._warm_hub = None
            self._warm_hub_failed = True
        if self._warm_hub is not None or self._warm_hub_failed:
            return self._warm_hub
        directory, run = self._warm_socket_path()
        path = os.path.join(directory, "hub-%d.sock" % run)
        failed = os.path.join(directory, "hub-%d.failed" % run)
        deadline = proc = None
        while True:
            problem = _private_dir_problem(directory)
            if problem is not None:
                display.warning("ansible-warm: not using the hub, %s %s; using plain ssh" % (directory, problem))
                break
            try:
                self._warm_hub = HubClient(path)
                return self._warm_hub
            except (OSError, HubError) as e:
                if getattr(e, "code", None) in ("untrusted", "unsupported", "bad_hello"):
                    display.warning("ansible-warm: not using the hub, %s; using plain ssh" % e)
                    break
                if not start:
                    return None
                if deadline is None:
                    if os.path.exists(failed):
                        display.vvv("ansible-warm: the hub failed to start earlier in this run; using plain ssh",
                                    host=self._warm_host())
                        break
                    deadline = time.monotonic() + HUB_START_WAIT
                    proc = self._warm_start_hub(directory, run)
                    if proc is None:
                        break
                elif proc.poll() not in (None, 0):
                    self._warm_hub_gave_up(directory, run, "the hub exited with status %d" % proc.returncode)
                    break
                elif time.monotonic() > deadline:
                    self._warm_hub_gave_up(directory, run, "the hub did not answer within %.0f s (%s)" % (
                        HUB_START_WAIT, e))
                    break
                time.sleep(0.02)
        self._warm_hub_failed = True
        return None

    def _warm_start_hub(self, directory, run):
        hub = _hub_executable(self.get_option("warm_hub"))
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        except OSError as e:
            display.warning("ansible-warm: cannot create %s (%s); using plain ssh" % (directory, e))
            return None
        problem = _private_dir_problem(directory)
        if problem is not None:
            display.warning("ansible-warm: not using the hub, %s %s; using plain ssh" % (directory, problem))
            return None
        try:
            log = os.open(os.path.join(directory, "hub-%d.log" % run),
                          os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as e:
            display.warning("ansible-warm: cannot create the hub log in %s (%s); using plain ssh" % (directory, e))
            return None
        try:
            return subprocess.Popen(
                [hub, "--parent-pid", str(run), "--socket-dir", directory],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as e:
            display.warning("ansible-warm: cannot start the hub %r (%s); using plain ssh" % (hub, e))
            _mark_hub_failed(directory, run)
            return None
        finally:
            os.close(log)

    def _warm_hub_gave_up(self, directory, run, why):
        log = os.path.join(directory, "hub-%d.log" % run)
        try:
            with open(log, "rb") as f:
                f.seek(max(0, os.fstat(f.fileno()).st_size - 2048))
                tail = f.read()
        except OSError:
            tail = b""
        lines = [line for line in to_text(tail, errors="replace").splitlines() if line.strip()]
        detail = "".join(c if c.isprintable() else "?" for c in lines[-1]) if lines else ""
        display.warning("ansible-warm: not using the hub for this run, %s%s; see %s; using plain ssh" % (
            why, ": " + detail if detail else "", log))
        _mark_hub_failed(directory, run)

    def _warm_host(self):
        return self._warm_delegate.get_option("host")

    def _warm_target(self, client, become_user, become_key=None):
        if self._warm_target_cache is None:
            d = self._warm_delegate
            ssh_args = self._warm_ssh_args()
            args = ssh_args
            persist, has_path = _ansible_persistence(args)
            cp = None
            if persist and not has_path:
                cp = d.get_option("control_path") % dict(directory=unfrackpath(d.get_option("control_path_dir")))
                if "%" in cp:
                    args, cp = args + ["-o", "ControlPath=" + cp], None
            if cp is None:
                cp = self._warm_resolve(client, args).get("control_path")
            self._warm_target_cache = (cp, ssh_args)
        cp, ssh_args = self._warm_target_cache
        if not cp or not os.path.exists(cp):
            raise _Fallback("no ssh master yet")
        return {"control_path": cp, "host": self._warm_host(), "become_user": become_user, "become_key": become_key,
                "audit": bool(self.get_option("warm_audit")), "ssh_args": ssh_args}

    def _warm_resolve(self, client, args):
        return client.call({
            "op": "resolve",
            "args": args,
            "host": self._warm_host(),
            "ssh": self._warm_ssh_executable(),
        })[0]

    def _warm_ssh_executable(self):
        ssh = self._warm_delegate.get_option("ssh_executable") or None
        if ssh and os.sep in ssh:
            ssh = os.path.abspath(ssh)
        return ssh

    def _warm_tty_note(self, client):
        if self._warm_note is None:
            info = self._warm_resolve(client, self._warm_ssh_args())
            if (info.get("log_level") or "INFO").upper() in ("QUIET", "FATAL", "ERROR"):
                self._warm_note = b""
            else:
                host = info.get("hostname") or self._warm_host()
                self._warm_note = to_bytes("Shared connection to %s closed.\r\n" % host)
        return self._warm_note

    def _warm_unwrap(self, cmd):
        executable, inner, sleep = None, cmd, False
        try:
            parts = shlex.split(cmd) if cmd.startswith("/") else []
        except ValueError:
            parts = []
        if len(parts) == 3 and parts[1] == "-c" and "%s -c %s" % (parts[0], shlex.quote(parts[2])) == cmd:
            executable, inner = parts[0], parts[2]
        if executable and inner.endswith(" && sleep 0"):
            base = inner[: -len(" && sleep 0")]
            if self._shell.append_command(base, "sleep 0") == inner:
                inner, sleep = base, True
        return executable, inner, sleep

    def _warm_become_options(self):
        plugin = self.become._plugin
        name = plugin._load_name
        options = {}
        for opt in C.config.get_configuration_definitions("become", name) or {}:
            try:
                options[opt] = plugin.get_option(opt)
            except KeyError:
                pass
        return name, options

    def _warm_become_key(self, client):
        if not client.become_salt:
            return None
        data = json.dumps(list(self._warm_become_options()), sort_keys=True, default=to_text, separators=(",", ":"))
        return hmac.new(bytes.fromhex(client.become_salt), to_bytes(data), hashlib.sha256).hexdigest()

    def _warm_fresh_become(self):
        name, options = self._warm_become_options()
        fresh = become_loader.get(name)
        if fresh is None:
            return None
        fresh.set_options(direct=options)
        return fresh

    def _warm_agent_python(self, payload):
        configured = self.get_option("warm_agent_python")
        if configured and configured != "auto":
            return configured
        if payload and os.path.isabs(payload) and not any(c.isspace() for c in payload):
            return payload
        return "python3"

    def _warm_launch(self, client, target, payload):
        python = self._warm_agent_python(payload)
        stage0 = client.call({"op": "stage0", "python": python})[0]["stage0"]
        timeout = int(self._warm_delegate.get_option("timeout") or 10)
        conversation = None
        request = {
            "op": "launch",
            "target": target,
            "command": stage0,
            "become": None,
            "expected_user": None,
            "timeout": timeout + 20,
            "ssh": self._warm_ssh_executable(),
            "python": python,
        }
        if target["become_user"] is not None:
            b = self._warm_fresh_become()
            if b is None:
                raise HubError("unsupported", "become plugin unavailable")
            request["command"] = b.build_become_command(stage0, self._shell)
            request["become"] = {"success": b.success}
            request["expected_user"] = target["become_user"]
            conversation = _BecomeConversation(b, self._play_context, timeout)
        started = time.monotonic()
        result = client.call(request, converse=conversation)[0]
        display.vvv(LOG_AGENT % (
            self._warm_host(), result.get("user"), result.get("python"), _ms(started)), host=self._warm_host())
        if _unprotected(result):
            display.warning("ansible-warm: the agent for %s as %s could not hide its memory from other processes "
                            "of that user (prctl PR_SET_DUMPABLE failed)" % (self._warm_host(), result.get("user")))

    def _warm_fast_exec(self, cmd, in_data, sudoable=True):
        if not self.get_option("warm_enabled"):
            raise _Fallback("warm_enabled is off")
        if getattr(self._shell, "_IS_WINDOWS", False):
            raise _Fallback("windows shell")
        executable, inner, sleep = self._warm_unwrap(cmd)
        if executable is None:
            raise _Fallback("not run through a shell")
        become_user = None
        if inner in self._warm_built:
            if self.become.name not in BECOME_METHODS:
                raise _Fallback("become method %s" % self.become.name)
            become_user = self.become.get_option("become_user") or "root"
            inner = self._warm_built[inner]
            executable = getattr(self._shell, "executable", None) or "/bin/sh"
        client = self._warm_client()
        if client is None:
            raise _Fallback("no hub")
        try:
            become_key = None
            if become_user is not None:
                become_key = self._warm_become_key(client)
                if become_key is None:
                    raise _Fallback("the hub cannot key become")
            target = self._warm_target(client, become_user, become_key)
            env, command, script = None, inner, None
            if in_data is not None:
                env, command = _split_env(self._shell, inner)
            else:
                split = _split_script(self._shell, inner)
                if split is not None and self._warm_agent_python(split[1]) == split[1]:
                    env, command, script = split
            payload_is_python = (in_data is not None or script is not None) and \
                self._warm_agent_python(command) == command
            python = command if payload_is_python else None
            request = {
                "op": "exec",
                "target": target,
                "cmd": self._shell.append_command(inner, "sleep 0") if sleep else inner,
                "python": python,
                "executable": executable,
            }
            if env and python:
                request["env"] = env
            if script:
                request["script"] = script
            note = b""
            if not in_data and sudoable and self._warm_delegate.get_option("use_tty"):
                note = self._warm_tty_note(client)
                request["tty"] = True
                if os.environ.get("TERM"):
                    request["term"] = os.environ["TERM"]
            started, (result, out, err) = self._warm_call(client, target, python, request, in_data or b"")
            display.vvvv("ansible-warm: exec mode=%s rc=%s total=%s age=%s pre=%s %s" % (
                result.get("mode"), result.get("rc"), _ms(started), _ms(self._warm_created, started),
                _ms(self._warm_entered, started), _timing(result, len(in_data or b""))), host=self._warm_host())
            if python and result.get("mode") == "shell" and result.get("reason"):
                display.vvv(LOG_SHELL_SPEED % result["reason"], host=self._warm_host())
            elif in_data is not None and python is None:
                display.vvv(LOG_SHELL_SPEED % "interpreter %r is not one the agent runs (warm_agent_python is %s)" % (
                    command, self.get_option("warm_agent_python")), host=self._warm_host())
            _ssh_session_error(result["rc"], out, err + note, self._play_context.no_log, in_data, self._warm_host())
            return result["rc"], out, err + note
        except HubError as e:
            self._warm_handle_error(e)

    def _warm_call(self, client, target, python, request, data):
        started = time.monotonic()
        try:
            return started, client.call(request, data)
        except HubError as e:
            if e.code not in ("need_launch", "agent_retired"):
                raise
            if e.code == "agent_retired":
                display.vvv("ansible-warm: restarting the agent: %s" % e, host=self._warm_host())
        self._warm_launch(client, target, python)
        started = time.monotonic()
        return started, client.call(request, data)

    def _warm_handle_error(self, e):
        if e.code == "become_incorrect":
            raise AnsibleError("Incorrect %s password" % self.become.name)
        if e.code == "become_missing":
            raise AnsibleError("Missing %s password" % self.become.name)
        if e.code == "lost":
            raise AnsibleConnectionFailure(
                "ansible-warm: lost the hub while a command was running on %s; it may have run, so it is not "
                "retried: %s" % (self._warm_host(), e))
        if e.code == "agent_lost":
            raise AnsibleConnectionFailure("ansible-warm: lost the agent on %s: %s" % (self._warm_host(), e))
        if e.code == "bootstrap_failed":
            display.warning("ansible-warm: no agent on %s, using plain ssh: %s" % (self._warm_host(), e))
        else:
            display.vvv("ansible-warm: using plain ssh (%s: %s)" % (e.code, e), host=self._warm_host())
        raise _Fallback(e.code)

    def exec_command(self, cmd, in_data=None, sudoable=True):
        super().exec_command(cmd, in_data=in_data, sudoable=sudoable)
        self._warm_entered = time.monotonic()
        try:
            return self._warm_fast_exec(cmd, in_data, sudoable)
        except _Fallback as e:
            why = str(e)
        return self._warm_plain("exec", why, self._warm_delegate.exec_command, cmd, in_data=in_data,
                                sudoable=sudoable)

    def put_file(self, in_path, out_path):
        super().put_file(in_path, out_path)
        try:
            return self._warm_fast_put(in_path, out_path)
        except _Fallback as e:
            why = str(e)
        return self._warm_plain("put", why, self._warm_delegate.put_file, in_path, out_path)

    def _warm_fast_put(self, in_path, out_path):
        if not self.get_option("warm_enabled"):
            raise _Fallback("warm_enabled is off")
        if getattr(self._shell, "_IS_WINDOWS", False):
            raise _Fallback("windows shell")
        if not os.path.isabs(out_path):
            raise _Fallback("relative path")
        try:
            size = os.path.getsize(in_path)
        except OSError:
            raise _Fallback("unreadable source")
        if size > int(self.get_option("warm_put_max")):
            raise _Fallback("larger than warm_put_max")
        client = self._warm_client()
        if client is None:
            raise _Fallback("no hub")
        try:
            target = self._warm_target(client, None)
            with open(in_path, "rb") as f:
                data = f.read()
                mode = stat.S_IMODE(os.fstat(f.fileno()).st_mode)
            request = {"op": "put", "target": target, "path": out_path, "mode": mode}
            started, (result, _, _) = self._warm_call(client, target, None, request, data)
            display.vvvv("ansible-warm: put %dB total=%s %s" % (
                len(data), _ms(started), _timing(result, len(data))), host=self._warm_host())
            return None
        except HubError as e:
            if e.code == "failed":
                raise AnsibleError("failed to transfer file to %s: %s" % (out_path, e))
            self._warm_handle_error(e)

    def fetch_file(self, in_path, out_path):
        super().fetch_file(in_path, out_path)
        return self._warm_plain("fetch", "fetch is not offloaded", self._warm_delegate.fetch_file, in_path, out_path)

    def _warm_plain(self, op, why, call, *args, **kwargs):
        started = time.monotonic()
        try:
            return call(*args, **kwargs)
        finally:
            if self.get_option("warm_enabled"):
                display.vvv(LOG_PLAIN % (op, why, _ms(started)), host=self._warm_host())

    def reset(self):
        client = self._warm_client(start=False) if self.get_option("warm_enabled") else None
        if client is not None:
            try:
                target = self._warm_target(client, None)
                client.call({"op": "reset", "control_path": target["control_path"], "host": target["host"]})
            except _Fallback:
                pass
            except HubError as e:
                display.vvv("ansible-warm: reset failed: %s" % e, host=self._warm_host())
        return self._warm_delegate.reset()

    def close(self):
        if self._warm_hub is not None:
            self._warm_hub.close()
            self._warm_hub = None
        self._connected = False
        return self._warm_delegate.close()
