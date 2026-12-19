#!/usr/bin/python
# SPDX-License-Identifier: GPL-3.0-or-later
import atexit
import json
import os
import signal
import subprocess
import sys
import threading
import time

from ansible.module_utils.basic import AnsibleModule


def late_thread():
    time.sleep(0.2)
    print("from-thread")


def main():
    module = AnsibleModule(argument_spec={"mode": {"type": "str", "required": True}})
    mode = module.params["mode"]
    if mode == "traceback":
        raise RuntimeError("probe failure")
    if mode == "fail":
        module.fail_json(msg="probe fail_json", rc=3, detail=["a", "b"])
    if mode == "exit_code":
        sys.stdout.write("not json\n")
        sys.exit(3)
    if mode == "signal":
        os.kill(os.getpid(), signal.SIGTERM)
    if mode == "abort":
        os.abort()
    if mode == "surrogate":
        print("caf\udce9")
        module.exit_json(changed=False)
    if mode == "non_utf8":
        sys.stdout.flush()
        os.write(1, b"\xff\xfe raw bytes\n")
        module.exit_json(changed=False)
    if mode == "dunder":
        sys.__stdout__.write("via-dunder\n")
        print(json.dumps({"changed": False, "via": "print"}))
        sys.exit(0)
    if mode == "order":
        print("buffered-first")
        os.write(1, b"fd-second\n")
        subprocess.call(["echo", "child-third"])
        sys.stderr.write("err-line\n")
        print(json.dumps({"changed": False}))
        sys.exit(0)
    if mode == "atexit":
        atexit.register(lambda: print("from-atexit"))
        threading.Thread(target=late_thread).start()
        print(json.dumps({"changed": False}))
        return
    if mode == "big":
        module.exit_json(changed=False, blob="x" * 5000000)
    if mode == "stderr":
        sys.stderr.write("warning text on stderr\n")
        module.exit_json(changed=False)
    module.fail_json(msg="unknown mode %s" % mode)


if __name__ == "__main__":
    main()
