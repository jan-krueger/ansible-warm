# SPDX-License-Identifier: GPL-3.0-or-later
DOCUMENTATION = """
name: record
type: notification
short_description: write every task result as one JSON line
description:
  - Writes host, task, status and the full result of every task to the file named by DIFF_RECORD.
"""

import json
import os

from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "record"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._out = open(os.environ["DIFF_RECORD"], "w")

    def _write(self, status, result):
        entry = {
            "host": result._host.get_name(),
            "task": result._task.get_name(),
            "status": status,
            "result": result._result,
        }
        self._out.write(json.dumps(entry, sort_keys=True, default=repr) + "\n")
        self._out.flush()

    def v2_runner_on_ok(self, result):
        self._write("ok", result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._write("failed", result)

    def v2_runner_on_skipped(self, result):
        self._write("skipped", result)

    def v2_runner_on_unreachable(self, result):
        self._write("unreachable", result)
