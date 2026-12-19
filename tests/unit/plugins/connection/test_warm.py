# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
import unittest

from ansible.errors import AnsibleConnectionFailure

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(HERE, "..", "..", "..", "..", "plugins", "connection", "warm.py")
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
    def __init__(self, behaviour):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "hub.sock")
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(1)
        self.behaviour = behaviour
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.server.accept()
        with conn:
            read_frame(conn)
            conn.sendall(frame(warm.HELLO, 0, json.dumps({"proto": warm.PROTO, "limits": {"data": 65536}}).encode()))
            kind, request, _ = read_frame(conn)
            while True:
                f = read_frame(conn)
                if f is None or f[0] in (warm.STDIN_END, warm.REQUEST):
                    break
            self.behaviour(conn, request)

    def close(self):
        self.server.close()
        self.thread.join(5)
        shutil.rmtree(self.dir, ignore_errors=True)


def hang_up(conn, request):
    conn.sendall(frame(warm.STDOUT, request, b"partial"))


def answer_error(conn, request):
    conn.sendall(frame(warm.ERROR, request, json.dumps({"code": "need_launch", "message": "no agent"}).encode()))


def answer_other_request(conn, request):
    conn.sendall(frame(warm.RESULT, request + 7, b"{}"))


class HubClientTests(unittest.TestCase):
    def call(self, behaviour, header, stdin=b""):
        hub = FakeHub(behaviour)
        try:
            client = warm.HubClient(hub.path)
            try:
                with self.assertRaises(warm.HubError) as caught:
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

    def test_hub_errors_pass_through_and_keep_the_client(self):
        e, client = self.call(answer_error, {"op": "exec", "cmd": "true"})
        self.assertEqual(e.code, "need_launch")
        self.assertFalse(client.broken)

    def test_broken_client_refuses_further_calls(self):
        _, client = self.call(hang_up, {"op": "exec", "cmd": "true"})
        with self.assertRaises(warm.HubError) as caught:
            client.call({"op": "exec", "cmd": "true"}, b"")
        self.assertEqual(caught.exception.code, "unavailable")


class Stub:
    def _warm_host(self):
        return "web1"


class ErrorHandlingTests(unittest.TestCase):
    def test_lost_exec_fails_the_task_instead_of_running_it_again(self):
        with self.assertRaises(AnsibleConnectionFailure):
            warm.Connection._warm_handle_error(Stub(), warm.HubError("lost", "hub went away"))

    def test_unavailable_hub_falls_back_to_plain_ssh(self):
        self.assertIsNone(warm.Connection._warm_handle_error(Stub(), warm.HubError("unavailable", "x")))


if __name__ == "__main__":
    unittest.main()
