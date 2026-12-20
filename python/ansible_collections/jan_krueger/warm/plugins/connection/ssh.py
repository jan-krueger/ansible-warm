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
import os
import re
import shlex

from ansible import constants as C
from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.module_utils.common.text.converters import to_bytes, to_native, to_text
from ansible.plugins.connection import ssh as ssh_connection
from ansible.plugins.loader import connection_loader
from ansible.utils.path import unfrackpath
import yaml

from ansible_collections.jan_krueger.warm.plugins.plugin_utils.warm import (
    STDERR, STDOUT, WarmConnection, HubError, _ANSIBLE, _Fallback, _plain, display, mark_collection,
)


def ssh_option_definitions():
    connection_loader.get("ssh", class_only=True)
    return _plain(dict(C.config.get_configuration_definitions("connection", "ssh")))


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


_BECOME_TIMEOUT = AnsibleConnectionFailure if _ANSIBLE >= (2, 19) else AnsibleError


_SSH_DEBUG = getattr(ssh_connection, "SSH_DEBUG", re.compile(r"^debug\d+: .*"))


BECOME_METHODS = ("sudo", "su")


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


class Connection(WarmConnection):
    transport = "ssh"
    has_pipelining = True
    _WARM_PLAIN = "ssh"
    _WARM_TARGET_OPTIONS = ("host", "port", "remote_user", "control_path", "control_path_dir", "ssh_args",
                            "ssh_common_args", "ssh_extra_args", "ssh_executable")
    _WARM_BECOME_METHODS = BECOME_METHODS

    def __init__(self, play_context, *args, **kwargs):
        super().__init__(play_context, *args, **kwargs)
        self._warm_note = None

    def _warm_delegate_name(self):
        return _ssh_delegate_name()

    def set_options(self, task_keys=None, var_options=None, direct=None):
        super().set_options(task_keys=task_keys, var_options=var_options, direct=direct)
        if self.get_option("warm_enabled") and not self._warm_delegate.get_option("control_path"):
            key = "\0".join(str(self._warm_delegate.get_option(n)) for n in ("host", "port", "remote_user"))
            self._warm_delegate.set_option("control_path", "%(directory)s/" + hashlib.sha256(("warm\0" + key).encode()).hexdigest()[:10])
        self._warm_target_cache = None

    def _warm_timeout(self):
        return int(self._warm_delegate.get_option("timeout") or 10)

    def _warm_conversation(self, become, timeout):
        return _BecomeConversation(become, self._play_context, timeout)

    def _warm_launch_fields(self):
        return {"ssh": self._warm_ssh_executable()}

    def _warm_tty(self, client, request, in_data, sudoable):
        if in_data or not sudoable or not self._warm_delegate.get_option("use_tty"):
            return b""
        note = self._warm_tty_note(client)
        request["tty"] = True
        if os.environ.get("TERM"):
            request["term"] = os.environ["TERM"]
        return note

    def _warm_check_result(self, rc, out, err, in_data):
        _ssh_session_error(rc, out, err, self._play_context.no_log, in_data, self._warm_host())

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
        return {"via": {"ssh": {"control_path": cp, "host": self._warm_host(), "ssh_args": ssh_args}},
                "become_user": become_user, "become_key": become_key, "audit": bool(self.get_option("warm_audit"))}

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

    def reset(self):
        client = self._warm_client(start=False) if self.get_option("warm_enabled") else None
        if client is not None:
            try:
                ssh = self._warm_target(client, None)["via"]["ssh"]
                client.call({"op": "reset", "control_path": ssh["control_path"], "host": ssh["host"]})
            except _Fallback:
                pass
            except HubError as e:
                display.vvv("ansible-warm: reset failed: %s" % e, host=self._warm_host())
        return self._warm_delegate.reset()
