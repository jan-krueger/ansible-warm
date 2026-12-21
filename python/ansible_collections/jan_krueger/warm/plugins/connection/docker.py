# SPDX-License-Identifier: GPL-3.0-or-later
DOCUMENTATION = """
name: docker
short_description: community.docker.docker with a persistent agent per container and user
description:
  - Runs tasks through community.docker.docker and through a persistent agent in the container,
    started with docker exec.
  - Anything the agent cannot do exactly like community.docker.docker is handed to it.
  - Needs community.docker 3.13 or later for the agent. With an older version the plugin
    behaves exactly like community.docker.docker.
extends_documentation_fragment:
  - jan_krueger.warm.docker_options
  - jan_krueger.warm.warm_options
"""

import os

from ansible.errors import AnsibleError
from ansible.module_utils.common.text.converters import to_bytes, to_text

from ansible_collections.jan_krueger.warm.plugins.plugin_utils.warm import (
    WarmConnection, _Fallback, register_options, upstream_definitions, upstream_version,
)

UPSTREAM = "community.docker.docker"
MINIMUM = (3, 13)
BECOME_METHODS = ("sudo", "su")


def docker_option_definitions():
    return upstream_definitions(UPSTREAM)


register_options(__name__, docker_option_definitions())


class _DockerConversation:
    def __init__(self, become, play_context, timeout):
        self.become = become
        self.play_context = play_context
        self.prompting = become.expect_prompt()
        self.timeout = timeout
        self.waiting = self.prompting
        self.answered = False
        self.output = b""

    def __call__(self, kind, b_chunk):
        self.output += b_chunk
        if self.become.check_success(self.output):
            self.waiting = False
            return {"become": "success"}
        if self.become.check_password_prompt(self.output):
            if not self.prompting or self.answered:
                self.waiting = False
                return {"become": "abandon"}
            self.answered = True
            self.waiting = False
            self.output = b""
            password = self.become.get_option("become_pass", playcontext=self.play_context)
            return {"become": "password", "password": to_text(password, errors="surrogate_or_strict")}
        return {"become": "wait"}

    def timed_out(self):
        return AnsibleError("timeout waiting for privilege escalation password prompt:\n" + to_text(self.output))


class Connection(WarmConnection):
    transport = UPSTREAM
    has_pipelining = True
    _WARM_PLAIN = "docker"
    _WARM_BECOME_METHODS = BECOME_METHODS

    def __init__(self, play_context, *args, **kwargs):
        super().__init__(play_context, *args, **kwargs)
        version = upstream_version(UPSTREAM)
        self._warm_off = None
        if version is None or version < MINIMUM:
            self._warm_off = "community.docker %s is older than %s" % (
                ".".join(map(str, version)) if version else "of unknown version", ".".join(map(str, MINIMUM)))

    def _warm_delegate_name(self):
        return UPSTREAM

    def _warm_unavailable(self):
        return self._warm_off

    def _warm_host(self):
        return self._warm_delegate.get_option("remote_addr")

    def _warm_timeout(self):
        d = self._warm_delegate
        timeout = d.get_option("container_timeout")
        if timeout == 10 and timeout != self._play_context.timeout:
            timeout = self._play_context.timeout
        return timeout

    def _warm_conversation(self, become, timeout):
        return _DockerConversation(become, self._play_context, timeout)

    def _warm_bare_executable(self):
        return self._play_context.executable

    def _warm_exec_fields(self, bare, in_data):
        return {"session": "exec" if bare else {"shell": self._play_context.executable}}

    def _warm_target(self, client, become_user, become_key=None):
        d = self._warm_delegate
        env = d.get_option("extra_env") or {}
        for key, value in env.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise _Fallback("extra_env has a value that is not a string")
        user = d.get_option("remote_user")
        if user is None:
            user = self._play_context.remote_user
        extra = d.get_option("docker_extra_args") or getattr(self._play_context, "docker_extra_args", "")
        workdir = d.get_option("working_dir")
        container = {
            "engine": "docker",
            "executable": d.docker_cmd,
            "name": self._warm_host(),
            "engine_args": extra.split(" ") if extra else [],
            "user": user,
            "env": {k: v for k, v in env.items()},
            "workdir": workdir,
            "privileged": bool(d.get_option("privileged")),
            "shell": "/bin/sh",
        }
        return {"via": {"container": container}, "become_user": become_user, "become_key": become_key,
                "audit": bool(self.get_option("warm_audit"))}

    def _warm_result(self, rc, out, err, in_data, became):
        if became is not None and not became.expect_prompt:
            out = to_bytes(became.success) + b"\n" + out
        return rc, out, err

    def _warm_put_path(self, out_path):
        if os.path.normpath(out_path) != out_path:
            raise _Fallback("path is not normalised")
        return out_path

    def _warm_put_fields(self, st):
        return {"mode": None}

    def _warm_put_failed(self, e, out_path):
        raise _Fallback("the agent could not write the file")
