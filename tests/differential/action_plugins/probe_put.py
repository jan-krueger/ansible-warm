# SPDX-License-Identifier: GPL-3.0-or-later
import os
import shlex
import tempfile

from ansible.plugins.action import ActionBase

MTIME = 1577934245.6


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result["changed"] = False
        fd, local = tempfile.mkstemp()
        try:
            os.write(fd, b"probe\n")
            os.close(fd)
            os.chmod(local, 0o751)
            os.utime(local, (MTIME, MTIME))
            remote = self._connection._shell.join_path(self._make_tmp_path(), "probe_put")
            result["first"] = self._put(local, remote)
            os.chmod(local, 0o640)
            result["again"] = self._put(local, remote)
        finally:
            os.unlink(local)
            if self._connection._shell.tmpdir:
                self._remove_tmp_path(self._connection._shell.tmpdir)
        return result

    def _put(self, local, remote):
        self._transfer_file(local, remote)
        quoted = shlex.quote(remote)
        out = self._low_level_execute_command("stat -c '%%a %%U %%G %%Y %%y' %s && cat %s" % (quoted, quoted))
        lines = out["stdout"].splitlines()
        if out["rc"] != 0 or len(lines) != 2:
            return {"rc": out["rc"], "stdout": out["stdout"], "stderr": out["stderr"]}
        mode, owner, group, mtime, stamp = lines[0].split(" ", 4)
        return {
            "mode_owner_group": " ".join((mode, owner, group)),
            "mtime": int(mtime) if int(mtime) < 1600000000 else "recent",
            "whole_second": stamp.split(" ")[1].endswith(".000000000"),
            "content": lines[1],
        }
