# SPDX-License-Identifier: GPL-3.0-or-later
DOCUMENTATION = """
name: podman
short_description: containers.podman.podman with a persistent agent per container and user
description:
  - Runs tasks through containers.podman.podman and through a persistent agent in the container,
    started with podman exec.
  - Anything the agent cannot do exactly like containers.podman.podman is handed to it.
  - Needs containers.podman 1.18.1 or later for the agent. With an older version the plugin
    behaves exactly like containers.podman.podman.
extends_documentation_fragment:
  - jan_krueger.warm.podman_options
  - jan_krueger.warm.warm_options
"""

import os
import shlex
import stat
import sys

from ansible.errors import AnsibleConnectionFailure
from ansible.module_utils.common.text.converters import to_bytes, to_native, to_text

from ansible_collections.jan_krueger.warm.plugins.plugin_utils.warm import (
    WarmConnection, _Fallback, register_options, upstream_definitions, upstream_version,
)

UPSTREAM = "containers.podman.podman"
MINIMUM = (1, 18, 1)
BECOME_METHODS = ("sudo", "su")
_NOT_FOUND = ("no such container", "does not exist", "container not known")


def podman_option_definitions():
    return upstream_definitions(UPSTREAM)


register_options(__name__, podman_option_definitions())


class _PodmanConversation:
    timeout = None
    waiting = False

    def __init__(self, become):
        self.become = become
        self.output = b""

    def __call__(self, kind, b_chunk):
        self.output += b_chunk
        if self.become.check_success(self.output):
            return {"become": "success"}
        if self.become.check_password_prompt(self.output):
            return {"become": "abandon"}
        return {"become": "wait"}

    def timed_out(self):
        return AnsibleConnectionFailure("timeout waiting for privilege escalation")


class Connection(WarmConnection):
    transport = UPSTREAM
    has_pipelining = True
    _WARM_PLAIN = "podman"
    _WARM_BECOME_METHODS = BECOME_METHODS

    def __init__(self, play_context, *args, **kwargs):
        super().__init__(play_context, *args, **kwargs)
        version = upstream_version(UPSTREAM)
        self._warm_off = None
        if version is None or version < MINIMUM:
            self._warm_off = "containers.podman %s is older than %s" % (
                ".".join(map(str, version)) if version else "of unknown version", ".".join(map(str, MINIMUM)))

    def _warm_delegate_name(self):
        return UPSTREAM

    def _warm_unavailable(self):
        if self._warm_off:
            return self._warm_off
        method = self._warm_delegate.get_option("privilege_escalation_method")
        if method not in ("auto", "none"):
            return "privilege_escalation_method %s" % method
        timeout = self._warm_delegate.get_option("container_timeout")
        if isinstance(timeout, int) and timeout > 0:
            return "container_timeout is set"
        return None

    def _warm_host(self):
        return self._warm_delegate._container_id

    def _warm_timeout(self):
        return int(self._play_context.timeout or 10)

    def _warm_conversation(self, become, timeout):
        return _PodmanConversation(become)

    def _warm_exec_fields(self, bare, in_data):
        return {"session": "exec", "stdin_null": in_data is None}

    def _warm_launch_fields(self, command, target):
        fields = {"argv": shlex.split(to_native(command, errors="surrogate_or_strict"))}
        if self._warm_delegate.get_option("remote_user") and target["become_user"] is None:
            gid = self._warm_default_gid()
            if gid is not None:
                fields["default_gid"] = gid
        return fields

    def _warm_default_gid(self):
        try:
            rc, out, err = self._warm_delegate._run_podman_command(
                ["exec", self._warm_host(), "id", "-g"], include_container=False)
        except Exception:
            return None
        out = to_text(out, errors="surrogate_or_strict").strip()
        return int(out) if rc == 0 and out.isdigit() else None

    def _warm_target(self, client, become_user, become_key=None):
        d = self._warm_delegate
        try:
            executable = d._get_podman_executable()
        except Exception:
            raise _Fallback("podman executable not found")
        extra = d.get_option("podman_extra_args")
        env = {"{0}".format(k): "{0}".format(v) for k, v in (d.get_option("extra_env_vars") or {}).items()}
        container = {
            "engine": "podman",
            "executable": executable,
            "name": self._warm_host(),
            "engine_args": shlex.split(to_native(extra, errors="surrogate_or_strict")) if extra else [],
            "user": d.get_option("remote_user") or None,
            "env": env,
            "workdir": d.get_option("working_directory") or None,
            "privileged": False,
        }
        return {"via": {"container": container}, "become_user": become_user, "become_key": become_key,
                "audit": bool(self.get_option("warm_audit"))}

    def _warm_result(self, rc, out, err, in_data, became):
        if rc != 0 and any(p in to_text(err, errors="surrogate_or_strict").strip().lower() for p in _NOT_FOUND):
            self._warm_delegate._connected = False
            error = sys.modules[type(self._warm_delegate).__module__].PodmanConnectionError
            raise error("Command execution failed: Container '%s' not found" % self._warm_host())
        if became is not None:
            out = to_bytes(became.success) + b"\n" + out
        return rc, out, err

    def _warm_put_path(self, out_path):
        d = self._warm_delegate
        if ":" in (d.get_option("remote_user") or ""):
            raise _Fallback("remote_user names a group")
        if not hasattr(d, "_mount_point") or not hasattr(d, "_setup_mount_point"):
            raise _Fallback("containers.podman has no mount detection the plugin knows")
        if d._mount_point is None and d.get_option("mount_detection"):
            try:
                d._setup_mount_point()
            except Exception:
                raise _Fallback("the container could not be mounted")
        if d._mount_point:
            raise _Fallback("the container is mounted")
        if os.path.normpath(out_path) != out_path:
            raise _Fallback("path is not normalised")
        return out_path

    def _warm_put_fields(self, st):
        mode = stat.S_IMODE(st.st_mode)
        if mode > 0o777:
            raise _Fallback("the file has special mode bits")
        if st.st_mtime_ns < 0:
            raise _Fallback("the file is older than 1970")
        archive = {"mtime": (st.st_mtime_ns + 500000000) // 1000000000}
        if self._warm_delegate.get_option("remote_user"):
            archive["default_group"] = True
        return {"mode": mode, "archive": archive}

    def _warm_put_failed(self, e, out_path):
        raise _Fallback("the agent could not write the file: %s" % e)
