# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import hashlib
import importlib.machinery
import io
import json
import os
import re
import select
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import zipfile
import zipimport

PROTO = 1
VERSION = "0.2.1"
CAPABILITIES = ["exec", "put", "dedup", "script"]

HELLO, REQUEST, STDIN, STDIN_END, STDOUT, STDERR, RESULT, ERROR = range(1, 9)
PING, PONG = 10, 11
JSON_TYPES = (HELLO, REQUEST, RESULT, ERROR)
DATA_TYPES = (STDIN, STDOUT, STDERR)
EMPTY_TYPES = (STDIN_END, PING, PONG)
CONNECTION_TYPES = (HELLO, PING, PONG)

ZIP_FILES = 16
VERDICTS = 256
MAX_STDIN = 64 * 1024 * 1024
BLOB_LIMIT = 64 * 1024 * 1024
EXIT_PROTOCOL = 2

SSH_SESSION_KILLED = 255
ZIP_PATTERNS = (
    re.compile(rb"^zip_data='([A-Za-z0-9+/=]+)',$", re.M),
    re.compile(rb'^    ZIPDATA = """([A-Za-z0-9+/=]+)"""$', re.M),
    re.compile(rb"^    ZIPDATA = '([A-Za-z0-9+/=]+)'$", re.M),
)
MODULE_NAME_PATTERNS = (
    re.compile(rb"^ansible_module='([A-Za-z0-9_.]+)',$", re.M),
    re.compile(rb"prefix='ansible_' \+ '([A-Za-z0-9_.]+)' \+ '_payload_'"),
    re.compile(rb"prefix='ansible_([A-Za-z0-9_.]+)_payload_'"),
)


class ProtocolError(Exception):
    pass


class OpError(Exception):
    code = "failed"


class DedupMismatch(OpError):
    code = "dedup_mismatch"


class Stale(OpError):
    code = "stale"


class NotStarted(Exception):
    pass


class Channel:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.json_limit = 64 * 1024
        self.data_limit = 1024 * 1024
        self.pending = []
        self.pending_bytes = 0

    def _read_exact(self, n):
        chunks = []
        while n:
            chunk = self.reader.read(n)
            if not chunk:
                raise EOFError
            chunks.append(chunk)
            n -= len(chunk)
        return b"".join(chunks)

    def recv(self):
        first = self.reader.read(1)
        if not first:
            raise EOFError
        head = first + self._read_exact(8)
        length, kind, request = struct.unpack(">IBI", head)
        if length < 5:
            raise ProtocolError("short frame")
        size = length - 5
        if kind in JSON_TYPES:
            limit = self.json_limit
        elif kind in DATA_TYPES:
            limit = self.data_limit
        elif kind in EMPTY_TYPES:
            limit = 0
        else:
            raise ProtocolError("unknown frame type %d" % kind)
        if size > limit:
            raise ProtocolError("frame too large")
        if (kind in CONNECTION_TYPES) != (request == 0) and kind != ERROR:
            raise ProtocolError("bad request id")
        return kind, request, self._read_exact(size) if size else b""

    def send(self, kind, request, body=b"", flush=True):
        self.pending.append(struct.pack(">IBI", len(body) + 5, kind, request))
        if body:
            self.pending.append(body)
        self.pending_bytes += len(body) + 9
        if flush or self.pending_bytes >= self.data_limit:
            self.flush()

    def flush(self):
        if self.pending:
            self.writer.write(b"".join(self.pending))
            self.pending = []
            self.pending_bytes = 0
        self.writer.flush()

    def send_json(self, kind, request, value, flush=True):
        self.send(kind, request, json.dumps(value, separators=(",", ":")).encode(), flush)

    def send_data(self, kind, request, data):
        view = memoryview(data)
        for start in range(0, len(view), self.data_limit):
            self.send(kind, request, bytes(view[start:start + self.data_limit]), flush=False)


def harden():
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(4, 0, 0, 0, 0) == 0
    except Exception:
        return False


def close_inherited_fds():
    try:
        fds = [int(name) for name in os.listdir("/proc/self/fd")]
    except OSError:
        fds = range(3, 256)
    for fd in fds:
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass


def wait_status(status, executable="/bin/sh", python=None):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status), b""
    if os.WIFSIGNALED(status):
        sig = os.WTERMSIG(status)
        return 128 + sig, shell_signal_note(executable, python or sys.executable, sig, os.WCOREDUMP(status))
    return 255, b""


NO_EXEC = (False, ())


def exec_shape(executable, cmd, python, script=None):
    suffix = " && sleep 0"
    base = cmd[:-len(suffix)] if cmd.endswith(suffix) else cmd
    program = python if script is None else "%s %s" % (python, script)
    if not python or not base.endswith(program):
        return None
    return executable, base[:-len(program)], cmd[len(base):]


def probe_exec(executable, prefix="", suffix=""):
    try:
        proc = subprocess.Popen([executable, "-c", prefix + "cat /proc/self/status" + suffix],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                close_fds=True, preexec_fn=default_exec_signals)
    except Exception:
        return NO_EXEC
    try:
        out, _ = proc.communicate(timeout=5)
    except Exception:
        proc.kill()
        proc.wait()
        return NO_EXEC
    fields = dict(line.split(b":", 1) for line in out.splitlines() if b":" in line)
    try:
        if int(fields[b"Pid"]) != proc.pid:
            return NO_EXEC
        mask = int(fields[b"SigIgn"], 16)
    except (KeyError, ValueError):
        return NO_EXEC
    return True, tuple(n for n in range(1, 65) if mask >> (n - 1) & 1)


OUTER_EXECS = {}


def leads_session(session):
    if session == "exec":
        return True
    if not isinstance(session, dict):
        return False
    shell = session["shell"]
    if shell not in OUTER_EXECS:
        OUTER_EXECS[shell] = probe_exec(shell)[0]
    return OUTER_EXECS[shell]


def ignore_signals(numbers):
    for number in numbers:
        try:
            signal.signal(number, signal.SIG_IGN)
        except (OSError, ValueError):
            pass


SELF_KILL = """import os, resource, signal
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    signal.signal(%d, signal.SIG_DFL)
except Exception:
    pass
os.kill(os.getpid(), %d)
"""


def killed_status(sig, core, session, python=None):
    if session == "exec":
        return 128 + sig, b""
    if isinstance(session, dict):
        return 128 + sig, shell_signal_note(session["shell"], python or sys.executable, sig, core, alone=True)
    return SSH_SESSION_KILLED, b""


def valid_session(session):
    if session in ("ssh", "exec"):
        return True
    return isinstance(session, dict) and list(session) == ["shell"] and isinstance(session["shell"], str) \
        and os.path.isabs(session["shell"]) and "\0" not in session["shell"]


ENV_DUMP = "import os,sys;sys.stdout.buffer.write(b'\\0'.join(k+b'='+v for k,v in os.environb.items()))"


def shell_env_changes(executable, python, env):
    probe = "%s -c %s && sleep 0" % (shlex.quote(python), shlex.quote(ENV_DUMP))
    try:
        proc = subprocess.run([executable, "-c", probe], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=5, close_fds=True, preexec_fn=default_exec_signals)
    except Exception:
        return {}
    if proc.returncode != 0:
        return {}
    seen = {}
    for item in proc.stdout.split(b"\0"):
        name, sep, value = item.partition(b"=")
        if sep and name:
            seen.setdefault(os.fsdecode(name), os.fsdecode(value))
    base = os.environ if env is None else env
    changes = {k: v for k, v in seen.items() if base.get(k) != v}
    changes.update((k, None) for k in base if k not in seen)
    return changes


def hide_sources(prefix):
    import linecache
    update = linecache.updatecache

    def updatecache(filename, module_globals=None):
        if filename.startswith(prefix):
            linecache.cache.pop(filename, None)
            return []
        return update(filename, module_globals)

    linecache.updatecache = updatecache
    for name in [n for n in linecache.cache if n.startswith(prefix)]:
        del linecache.cache[name]


def shell_signal_note(executable, python, sig, core, alone=False):
    try:
        proc = subprocess.run([executable, "-c", python if alone else "%s && sleep 0" % python], input=(SELF_KILL % (sig, sig)).encode(),
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5)
    except Exception:
        return b""
    note = proc.stderr
    if core and note.endswith(b"\n") and b"core dumped" not in note:
        note = note[:-1] + b" (core dumped)\n"
    return note


def drain(fds):
    out = {fd: [] for fd in fds}
    open_fds = list(fds)
    while open_fds:
        ready, _, _ = select.select(open_fds, [], [])
        for fd in ready:
            chunk = os.read(fd, 65536)
            if chunk:
                out[fd].append(chunk)
            else:
                open_fds.remove(fd)
                os.close(fd)
    return [b"".join(out[fd]) for fd in fds]


def sha256(data):
    return hashlib.sha256(data).digest()


def extract_zip(payload):
    hits = [m for pattern in ZIP_PATTERNS for m in pattern.findall(payload)]
    if len(hits) != 1:
        return None
    try:
        raw = base64.b64decode(hits[0], validate=True)
    except Exception:
        return None
    return raw if valid_zip(raw) else None


def valid_zip(raw):
    try:
        zipfile.ZipFile(io.BytesIO(raw)).namelist()
    except Exception:
        return False
    return True


def module_name(payload):
    for pattern in MODULE_NAME_PATTERNS:
        match = pattern.search(payload)
        if match:
            return match.group(1).decode()
    return None


def entry_digests(raw, names=None):
    digests = {}
    view = memoryview(raw)
    for info in zipfile.ZipFile(io.BytesIO(raw)).infolist():
        if names is not None and info.filename not in names:
            continue
        header = raw[info.header_offset:info.header_offset + 30]
        if len(header) != 30 or header[:4] != b"PK\x03\x04":
            raise ValueError("bad local header")
        name_len, extra_len = struct.unpack("<HH", header[26:30])
        start = info.header_offset + 30 + name_len + extra_len
        data = view[start:start + info.compress_size]
        if len(data) != info.compress_size:
            raise ValueError("truncated entry")
        h = hashlib.sha256(struct.pack("<HIQ", info.compress_type, info.CRC, info.file_size))
        h.update(data)
        digests[info.filename] = h.digest()
    return digests


def compile_zip(raw, archive, skip):
    codes = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        if any(n.endswith(".pyc") for n in names):
            return codes
        for name in names:
            if not name.endswith(".py") or name in skip:
                continue
            pathname = archive + "/" + name
            try:
                source = z.read(name).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                codes[name[:-3]] = (compile(source, pathname, "exec", dont_inherit=True), pathname)
            except Exception:
                continue
    return codes


if sys.version_info >= (3, 8):
    class CachedZipImporter(zipimport.zipimporter):
        def __init__(self, path, codes):
            super().__init__(path)
            self.warm_codes = codes

        def warm_entry(self, fullname):
            base = self.prefix + fullname.rpartition(".")[2]
            for key in (base + "/__init__", base):
                if key in self.warm_codes:
                    return self.warm_codes[key]
            return None

        def get_code(self, fullname):
            entry = self.warm_entry(fullname)
            return entry[0] if entry else super().get_code(fullname)

        def get_filename(self, fullname):
            entry = self.warm_entry(fullname)
            return entry[1] if entry else super().get_filename(fullname)
else:
    CachedZipImporter = None


def stat_key(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def account():
    try:
        import pwd
        entry = pwd.getpwuid(os.geteuid())
        return (entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir, entry.pw_shell)
    except Exception:
        return None


def module_dirs():
    dirs = set()
    for module in list(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if isinstance(path, str) and os.path.isabs(path) and ".zip" + os.sep not in path:
            dirs.add(os.path.dirname(path))
    return tuple(sorted(dirs))


def group_list():
    try:
        import pwd
        entry = pwd.getpwuid(os.geteuid())
        return sorted(set(os.getgrouplist(entry.pw_name, entry.pw_gid)))
    except Exception:
        return None


def import_dirs():
    dirs = [p for p in sys.path if p]
    try:
        import site
        if site.ENABLE_USER_SITE:
            dirs.append(site.getusersitepackages())
    except Exception:
        pass
    return tuple(sorted(set(dirs)))


def library_dirs():
    dirs = ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib"]
    try:
        import sysconfig
        arch = sysconfig.get_config_var("MULTIARCH")
        if arch:
            dirs += ["/lib/" + arch, "/usr/lib/" + arch]
    except Exception:
        pass
    return tuple(dirs)


class HostState:
    FILES = (
        "/etc/ld.so.cache",
        "/etc/localtime",
        "/etc/environment",
        "/etc/default/locale",
        "/etc/locale.conf",
        "/etc/security/limits.conf",
        "/etc/security/limits.d",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/login.defs",
        "/etc/security/pam_env.conf",
        "/etc/pam.d",
        "/etc/pam.d/sudo",
        "/etc/pam.d/su",
        "/etc/pam.d/common-session",
        "/etc/pam.d/common-session-noninteractive",
        "~/.pam_environment",
        "~/.ssh/environment",
    )
    IDENTITY = ("/etc/group", "/etc/passwd")
    SHADOW = "/etc/shadow"

    def __init__(self, paths=None):
        if paths is None:
            paths = tuple(os.path.expanduser(p) for p in self.FILES) + library_dirs() + import_dirs()
        self.paths = ()
        self.stats = []
        self.watch(paths)
        self.identity = [stat_key(p) for p in self.IDENTITY]
        self.groups = group_list()
        self.account = account()
        self.shadow_stat = stat_key(self.SHADOW)
        self.shadow = self.shadow_entries()

    def shadow_entries(self):
        users = {os.environ.get("SUDO_USER"), (self.account or (None,))[0]} - {None, ""}
        digest = hashlib.sha256()
        try:
            with open(self.SHADOW, "rb") as f:
                for line in f:
                    if line.split(b":", 1)[0].decode("utf-8", "replace") in users:
                        digest.update(line)
        except OSError:
            return None
        return digest.hexdigest()

    def watch(self, paths):
        new = [p for p in sorted(set(paths), key=paths.index) if p not in self.paths]
        self.paths += tuple(new)
        self.stats += [stat_key(p) for p in new]

    def changed(self):
        for path, key in zip(self.paths, self.stats):
            if stat_key(path) != key:
                return path
        identity = [stat_key(p) for p in self.IDENTITY]
        if identity != self.identity:
            if group_list() != self.groups:
                return "group membership"
            if account() != self.account:
                return "passwd entry"
            self.identity = identity
        shadow_stat = stat_key(self.SHADOW)
        if shadow_stat != self.shadow_stat:
            if self.shadow_entries() != self.shadow:
                return "shadow entry"
            self.shadow_stat = shadow_stat
        return None


class ModuleCache:
    def __init__(self, workdir, keep=ZIP_FILES):
        self.workdir = workdir
        self.prefix = None
        self.digests = {}
        self.preloaded = {}
        self.verdicts = {}
        self.files = []
        self.codes = {}
        self.keep = keep
        self.written = {}
        self.home = (stat_key(workdir) or ())[:2]

    def changed(self):
        if (stat_key(self.workdir) or ())[:2] != self.home:
            return self.workdir
        for path, key in self.written.items():
            if stat_key(path) != key:
                return path
        return None

    def ensure(self, raw):
        if self.prefix is not None:
            return
        path = self.write(os.path.join(self.workdir, "cache.zip"), raw)
        self.digests = entry_digests(raw)
        sys.path.insert(0, path)
        try:
            for name in ("ansible.module_utils.basic", "ansible.module_utils._internal._ansiballz._loader"):
                try:
                    __import__(name)
                except Exception:
                    pass
        finally:
            sys.path.remove(path)
        self.prefix = path + "/"
        self.preloaded = self.loaded_files()

    def loaded_files(self):
        files = {}
        for name, module in list(sys.modules.items()):
            if name == "ansible" or name.startswith("ansible."):
                path = getattr(module, "__file__", None) or ""
                files[name] = path[len(self.prefix):] if path.startswith(self.prefix) else None
        return files

    def matches(self, raw, digest):
        verdict = self.verdicts.get(digest)
        if verdict is None:
            verdict = self.check(raw)
            if len(self.verdicts) >= VERDICTS:
                self.verdicts.clear()
            self.verdicts[digest] = verdict
        return verdict

    def check(self, raw):
        if self.loaded_files() != self.preloaded:
            return False
        rels = dict((n, r) for n, r in self.preloaded.items() if r is not None)
        try:
            current = entry_digests(raw, set(rels.values()))
        except Exception:
            return False
        for rel in rels.values():
            if rel not in current or current[rel] != self.digests.get(rel):
                return False
        verified = set(rels)
        for name in self.preloaded:
            if name not in verified and not any(name.startswith(v + ".") for v in verified):
                return False
        return True

    def write(self, path, raw):
        fd, tmp = tempfile.mkstemp(dir=self.workdir, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            os.rename(tmp, path)
        except BaseException:
            remove_quietly(tmp)
            raise
        self.written[path] = stat_key(path)
        return path

    def zip_path(self, raw, digest):
        path = os.path.join(self.workdir, "%s.zip" % digest.hex())
        if path in self.files:
            self.files.remove(path)
        else:
            self.write(path, raw)
            while len(self.files) >= self.keep:
                old = self.files.pop(0)
                self.codes.pop(old, None)
                self.written.pop(old, None)
                remove_quietly(old)
            skip = set(r for r in self.preloaded.values() if r)
            self.codes[path] = compile_zip(raw, path, skip)
        self.files.append(path)
        return path

    def prepare(self, raw, digest=None):
        self.ensure(raw)
        digest = bytes.fromhex(digest) if digest else sha256(raw)
        if not self.matches(raw, digest):
            return None
        return self.zip_path(raw, digest)

    def prepare_child(self, zip_path):
        loaded = [(n, m) for n, m in sys.modules.items() if n == "ansible" or n.startswith("ansible.")]
        if zip_path is None:
            for name, _ in loaded:
                del sys.modules[name]
            return "cold"
        for name, module in loaded:
            if hasattr(module, "__path__"):
                module.__path__ = [zip_path + "/" + name.replace(".", "/")]
        codes = self.codes.get(zip_path)
        if codes and CachedZipImporter is not None:
            def hook(path, base=zip_path + "/", codes=codes):
                if not path.startswith(base):
                    raise ImportError("not a warm path")
                return CachedZipImporter(path, codes)
            sys.path_hooks.insert(0, hook)
            for key in [k for k in sys.path_importer_cache if k.startswith(zip_path + "/")]:
                del sys.path_importer_cache[key]
        return "warm"


class BlobStore:
    def __init__(self, limit=BLOB_LIMIT):
        self.limit = limit
        self.clear()

    def clear(self):
        self.blobs = {}
        self.size = 0

    def __len__(self):
        return len(self.blobs)

    def __contains__(self, digest):
        return digest in self.blobs

    def get(self, digest):
        return self.blobs.get(digest)

    def add(self, digest, blob):
        if digest not in self.blobs and self.size + len(blob) <= self.limit:
            self.blobs[digest] = blob
            self.size += len(blob)


class Agent:
    def __init__(self, channel, workdir):
        self.ch = channel
        self.workdir = workdir
        self.cache = ModuleCache(workdir)
        self.host = HostState()
        self.watching_modules = False
        self.shell_env = None
        self.shell_changes = {}
        self.exec_probes = {}
        self.blobs = BlobStore()
        self.zips = {}
        self.audit = False
        self.default_gid = None

    def handshake(self, dumpable):
        kind, request, body = self.ch.recv()
        if kind != HELLO:
            raise ProtocolError("expected HELLO")
        hello = json.loads(body.decode())
        if hello.get("proto") != PROTO:
            raise ProtocolError("unsupported protocol")
        limits = hello.get("limits", {})
        self.ch.json_limit = int(limits.get("json", self.ch.json_limit))
        self.ch.data_limit = int(limits.get("data", self.ch.data_limit))
        self.audit = bool(hello.get("audit"))
        default_gid = hello.get("default_gid")
        if isinstance(default_gid, int) and not isinstance(default_gid, bool) and default_gid >= 0:
            self.default_gid = default_gid
        try:
            import pwd
            user = pwd.getpwuid(os.geteuid()).pw_name
        except Exception:
            user = str(os.geteuid())
        self.ch.send_json(HELLO, 0, {
            "proto": PROTO,
            "agent_version": VERSION,
            "python": "%d.%d.%d" % sys.version_info[:3],
            "executable": sys.executable,
            "platform": sys.platform,
            "uid": os.geteuid(),
            "user": user,
            "pid": os.getpid(),
            "dumpable": dumpable,
            "capabilities": CAPABILITIES,
        })
        if self.audit:
            import syslog
            syslog.openlog("ansible-warm", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
            syslog.syslog(syslog.LOG_INFO, "agent started user=%s" % user)

    def log(self, message):
        if self.audit:
            import syslog
            syslog.syslog(syslog.LOG_INFO, message)

    def serve(self):
        while True:
            try:
                kind, request, body = self.ch.recv()
            except EOFError:
                return
            if kind == PING:
                self.ch.send(PONG, 0)
                continue
            if kind != REQUEST:
                raise ProtocolError("unexpected frame type %d" % kind)
            try:
                header = json.loads(body.decode())
            except ValueError:
                raise ProtocolError("request header is not JSON")
            if not isinstance(header, dict):
                raise ProtocolError("request header is not an object")
            op = header.get("op")
            try:
                if op == "exec":
                    started = time.monotonic()
                    stdin = self.collect_stdin(request)
                    self.op_exec(request, header, stdin, started)
                elif op == "put":
                    self.op_put(request, header)
                else:
                    raise OpError("unknown operation %r" % op)
            except OpError as e:
                self.ch.send_json(ERROR, request, {"code": e.code, "message": str(e)})
                if isinstance(e, Stale):
                    return

    def stdin_chunks(self, request):
        total = 0
        while True:
            kind, req, body = self.ch.recv()
            if req != request:
                raise ProtocolError("frame for another request")
            if kind == STDIN_END:
                return
            if kind != STDIN:
                raise ProtocolError("expected STDIN")
            total += len(body)
            if total > MAX_STDIN:
                raise ProtocolError("stdin too large")
            yield body

    def collect_stdin(self, request):
        return b"".join(self.stdin_chunks(request))

    def op_exec(self, request, header, stdin, request_started=None):
        cmd = header.get("cmd")
        if not isinstance(cmd, str):
            raise OpError("exec needs cmd")
        self.retire_if_changed()
        python = header.get("python")
        env = header.get("env")
        if not valid_env(env):
            raise OpError("invalid env")
        tty = header.get("tty") is True
        term = header.get("term")
        if term is not None and not (tty and isinstance(term, str) and term and "\0" not in term):
            raise OpError("invalid term")
        session = header.get("session", "ssh")
        if not valid_session(session):
            raise OpError("invalid session")
        stdin_null = header.get("stdin_null", False)
        if stdin_null not in (True, False) or (stdin_null and (stdin or tty)):
            raise OpError("invalid stdin_null")
        script = header.get("script")
        if script is not None and not (isinstance(script, str) and script.startswith("/") and "\0" not in script
                                       and isinstance(python, str) and not stdin and header.get("dedup") is None):
            raise OpError("invalid script")
        spec = header.get("dedup")
        timing = {}
        if request_started is not None:
            timing["receive"] = elapsed_ms(request_started)
        started = time.monotonic()
        raw = digest = None
        if spec is not None:
            try:
                stdin, raw, digest = self.rebuild(spec, stdin)
            except DedupMismatch:
                self.blobs.clear()
                raise
            timing["rebuild"] = elapsed_ms(started)
        executable = header.get("executable") or "/bin/sh"
        if not isinstance(executable, str) or not os.path.isabs(executable):
            raise OpError("executable must be an absolute path")
        if not runnable(executable):
            raise OpError("cannot run %s" % executable)
        payload = stdin if script is None else read_script(script)
        raw, digest, reason = self.warm_zip(payload, raw, digest, python, env, script)
        if raw is not None:
            try:
                rc, out, err, mode = self.run_payload(payload, raw, timing, executable, python, env, cmd,
                                                      header.get("become") is True, script,
                                                      (term,) if script is not None and tty else None, digest,
                                                      session, stdin_null)
            except NotStarted as e:
                raw, reason = None, "warm setup failed: %s" % e
                self.log("exec %s" % reason)
            else:
                if self.audit:
                    self.log("exec mode=%s module=%s rc=%d" % (mode, module_name(payload) or "?", rc))
        if raw is None:
            started = time.monotonic()
            if tty:
                rc, out, err = run_tty(executable, cmd, term, self.shell_env, session)
            else:
                rc, out, err = run_shell(executable, cmd, None if stdin_null else stdin, self.shell_env, session)
            timing["run"] = elapsed_ms(started)
            mode = "shell"
            self.log("exec mode=shell rc=%d cmd_bytes=%d" % (rc, len(cmd.encode("utf-8", "replace"))))
        self.ch.send_data(STDOUT, request, out)
        self.ch.send_data(STDERR, request, err)
        if request_started is not None:
            timing["agent_total"] = elapsed_ms(request_started)
        result = {"rc": rc, "mode": mode, "timing": timing}
        if reason is not None:
            result["reason"] = reason
        self.ch.send_json(RESULT, request, result)

    def warm_zip(self, payload, raw, digest, python, env, script):
        if not isinstance(python, str):
            return None, None, None
        if not same_interpreter(python, sys.executable):
            return None, None, "interpreter %s, the agent runs %s" % (python, sys.executable)
        if startup_env(env):
            return None, None, "%s needs a fresh interpreter" % startup_env(env)[0]
        if payload is None:
            return None, None, "cannot read %s" % script
        if not payload.startswith(b"#!"):
            return None, None, "not an AnsiballZ payload"
        if raw is None or not self.valid_zip(raw, digest):
            raw = extract_zip(payload)
            return raw, None, None if raw is not None else "not an AnsiballZ payload"
        return raw, digest, None

    def valid_zip(self, raw, digest):
        if digest is None:
            return valid_zip(raw)
        if digest not in self.zips:
            if len(self.zips) >= VERDICTS:
                self.zips.clear()
            self.zips[digest] = valid_zip(raw)
        return self.zips[digest]

    def rebuild(self, spec, data):
        digest = None
        try:
            view = memoryview(data)
            pos = int(spec["prefix"])
            prefix = bytes(view[:pos])
            parts = []
            for part in spec["parts"]:
                kind = part[0]
                if kind == "i":
                    n = int(part[1])
                    parts.append(bytes(view[pos:pos + n]))
                    pos += n
                elif kind == "n":
                    n = int(part[2])
                    blob = bytes(view[pos:pos + n])
                    pos += n
                    if hashlib.sha256(blob).hexdigest() != part[1]:
                        raise DedupMismatch("blob hash mismatch")
                    self.blobs.add(part[1], blob)
                    parts.append(blob)
                elif kind == "r":
                    blob = self.blobs.get(part[1])
                    if blob is None:
                        raise DedupMismatch("unknown blob")
                    parts.append(blob)
                    if len(spec["parts"]) == 1:
                        digest = part[1]
                else:
                    raise DedupMismatch("unknown part")
            suffix = bytes(view[pos:])
            if len(suffix) != int(spec["suffix"]):
                raise DedupMismatch("length mismatch")
        except (KeyError, IndexError, TypeError, ValueError):
            raise DedupMismatch("malformed spec")
        raw = b"".join(parts)
        keep = spec.get("keep")
        if keep is not None and keep not in self.blobs:
            if hashlib.sha256(raw).hexdigest() != keep:
                raise DedupMismatch("zip hash mismatch")
            digest = keep
            self.blobs.add(keep, raw)
        payload = prefix + base64.b64encode(raw) + suffix
        if hashlib.sha256(payload).hexdigest() != spec.get("sha256"):
            raise DedupMismatch("payload hash mismatch")
        return payload, raw, digest

    def run_payload(self, payload, raw, timing, executable="/bin/sh", python=None, env=None, cmd=None, become=False,
                    script=None, tty=None, digest=None, session="ssh", stdin_null=False):
        started = time.monotonic()
        fds = []
        tty_name = None
        try:
            zip_path = self.cache.prepare(raw, digest)
            if not self.watching_modules:
                self.host.watch(module_dirs())
                self.watching_modules = True
            code = compile(payload, script or "<stdin>", "exec")
            timing["setup"] = elapsed_ms(started)
            started = time.monotonic()
            if tty is None:
                for _ in range(2):
                    fds.extend(os.pipe())
            else:
                master, slave = os.openpty()
                fds.extend((master, slave, -1, -1))
                tty_name = os.ttyname(slave)
            fds.extend(os.pipe())
            fds.extend(os.pipe() if tty is not None else (-1, -1))
            changes = {} if become else self.shell_changes_for(executable, python)
            execs, ignored = NO_EXEC if become or cmd is None else self.execs(executable, cmd, python, script, session)
            sys.stdout.flush()
            sys.stderr.flush()
            mask = block_stop_signals()
            try:
                pid = os.fork()
            except BaseException:
                set_signal_mask(mask)
                raise
        except Exception as e:
            for fd in fds:
                if fd >= 0:
                    os.close(fd)
            raise NotStarted("%s: %s" % (type(e).__name__, e))
        if pid == 0:
            self.exec_child(code, zip_path, fds, started, env, script, tty, tty_name, mask, changes, stdin_null,
                            ignored if execs else None)
        set_signal_mask(mask)
        out, err, mode, status = collect_child(pid, fds, tty)
        timing["run"] = elapsed_ms(started)
        mode, _, prepared = mode.decode().partition(" ")
        try:
            timing["child_prepare"] = float(prepared)
        except ValueError:
            pass
        if os.WIFSIGNALED(status) and execs:
            rc, note = killed_status(os.WTERMSIG(status), os.WCOREDUMP(status), session, python)
        else:
            rc, note = wait_status(status, executable, python)
        if tty is not None:
            return rc, out + note.replace(b"\n", b"\r\n"), err, mode or "failed"
        return rc, out, err + note, mode or "failed"

    def execs(self, executable, cmd, python, script, session):
        shape = exec_shape(executable, cmd, python, script)
        if shape is None:
            return NO_EXEC
        if isinstance(session, dict):
            shape += (session["shell"],)
        if shape not in self.exec_probes:
            if len(self.exec_probes) >= 64:
                self.exec_probes.clear()
            execs, ignored = probe_exec(*shape[:3])
            if execs and len(shape) > 3:
                execs = leads_session(session)
            self.exec_probes[shape] = execs, ignored
        return self.exec_probes[shape]

    def shell_changes_for(self, executable, python):
        key = (executable, python)
        if key not in self.shell_changes:
            self.shell_changes[key] = shell_env_changes(executable, python or sys.executable, self.shell_env)
        return self.shell_changes[key]

    def exec_child(self, code, zip_path, fds, started, env, script, tty, tty_name, mask, changes=None,
                   stdin_null=False, exec_ignores=None):
        out_r, out_w, err_r, err_w, mode_r, mode_w, status_r, status_w = fds
        status = 70
        try:
            restore_signals()
            if exec_ignores is not None:
                ignore_signals(exec_ignores)
            set_signal_mask(mask)
            reseed_random()
            for name, value in (changes or {}).items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
            if env:
                os.environ.update(env)
            os.close(out_r)
            os.close(mode_r)
            if tty is None:
                if exec_ignores is not None:
                    os.setsid()
                os.close(err_r)
                if stdin_null:
                    empty = os.open(os.devnull, os.O_RDONLY)
                else:
                    empty, writer = os.pipe()
                    os.close(writer)
                os.dup2(empty, 0)
                os.dup2(out_w, 1)
                os.dup2(err_w, 2)
                os.close(empty)
                os.close(out_w)
                os.close(err_w)
            else:
                if "SSH_CONNECTION" in os.environ:
                    os.environ.setdefault("SSH_TTY", tty_name)
                if tty[0]:
                    os.environ["TERM"] = tty[0]
                os.setsid()
                fd = os.open(tty_name, os.O_RDWR)
                for target in (0, 1, 2):
                    os.dup2(fd, target)
                for extra in set((fd, out_w)) - set((0, 1, 2)):
                    os.close(extra)
                os.close(status_r)
                if os.fork():
                    os.close(mode_w)
                    _, inner = os.waitpid(-1, 0)
                    os.write(status_w, struct.pack("<i", inner))
                    os._exit(0)
                os.close(status_w)
            streams = child_stdio()
            sys.stdin, sys.stdout, sys.stderr = streams
            sys.__stdin__, sys.__stdout__, sys.__stderr__ = streams
            mode = self.cache.prepare_child(zip_path)
            os.write(mode_w, ("%s %.1f" % (mode, elapsed_ms(started))).encode())
            os.close(mode_w)
            sys.argv = [script or ""]
            main = stdin_main() if script is None else script_main(script)
            sys.modules["__main__"] = main
            status = 0
            interrupted = False
            try:
                exec(code, main.__dict__)
            except SystemExit as e:
                if e.code is None:
                    status = 0
                elif isinstance(e.code, int):
                    status = e.code
                else:
                    sys.stderr.write("%s\n" % (e.code,))
                    status = 1
            except BaseException:
                kind, value, tb = sys.exc_info()
                tb = tb.tb_next or tb
                if zip_path is not None:
                    hide_sources(zip_path + "/")
                sys.excepthook(kind, value.with_traceback(tb), tb)
                status = 1
                interrupted = issubclass(kind, KeyboardInterrupt) and sys.version_info >= (3, 8)
            if not finish_child():
                status = 120
            if interrupted:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                os.kill(os.getpid(), signal.SIGINT)
                status = 128 + signal.SIGINT
        except BaseException:
            try:
                import traceback
                os.write(2, traceback.format_exc().encode())
            except BaseException:
                pass
            status = 70
        os._exit(status & 0xFF)

    def retire_if_changed(self, request=None):
        changed = self.host.changed() or self.cache.changed()
        if changed is not None:
            if request is not None:
                self.collect_stdin(request)
            self.log("agent retiring: %s changed" % changed)
            raise Stale("%s changed since the agent started" % changed)

    def op_put(self, request, header):
        self.retire_if_changed(request)
        path = header.get("path")
        if not isinstance(path, str) or not os.path.isabs(path):
            self.collect_stdin(request)
            raise OpError("put needs an absolute path")
        mode = header.get("mode")
        if mode is None:
            mode = 0o666
        if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o777:
            self.collect_stdin(request)
            raise OpError("put needs a mode between 0 and 0o777")
        archive = header.get("archive")
        if archive is not None:
            mtime = archive.get("mtime") if isinstance(archive, dict) else None
            default_group = archive.get("default_group", False) if isinstance(archive, dict) else None
            if (header.get("mode") is None or not set(archive) <= {"mtime", "default_group"}
                    or not isinstance(mtime, int) or isinstance(mtime, bool) or mtime < 0
                    or not isinstance(default_group, bool)):
                self.collect_stdin(request)
                raise OpError("put needs a mode and an archive with a non-negative mtime")
            gid = self.default_gid if default_group else os.getgid()
            if gid is None:
                self.collect_stdin(request)
                raise OpError("the container's default group is unknown")
            if os.geteuid() != 0 and gid != os.getegid() and gid not in os.getgroups():
                self.collect_stdin(request)
                raise OpError("files cannot get group %d" % gid)
            try:
                replaced = os.lstat(path)
            except OSError:
                replaced = None
            if replaced is not None and not stat.S_ISREG(replaced.st_mode):
                self.collect_stdin(request)
                raise OpError("%s is not a regular file" % path)
            if replaced is not None:
                try:
                    os.unlink(path)
                except OSError as e:
                    self.collect_stdin(request)
                    raise OpError("cannot replace %s: %s" % (path, e.strerror))
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | (os.O_EXCL if archive else os.O_TRUNC)
        try:
            fd = os.open(path, flags, mode)
        except OSError as e:
            self.collect_stdin(request)
            raise OpError("cannot create %s: %s" % (path, e.strerror))
        digest = hashlib.sha256()
        size = 0
        timing = {}
        started = time.monotonic()
        chunks = self.stdin_chunks(request)
        try:
            with os.fdopen(fd, "wb") as f:
                for body in chunks:
                    f.write(body)
                    digest.update(body)
                    size += len(body)
                f.flush()
                timing["receive"] = elapsed_ms(started)
                if archive:
                    os.fchmod(f.fileno(), mode)
                    os.fchown(f.fileno(), -1, gid)
                    os.utime(f.fileno(), (archive["mtime"], archive["mtime"]))
        except OSError as e:
            for _ in chunks:
                pass
            if archive:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise OpError("cannot write %s: %s" % (path, e.strerror))
        self.log("put size=%d path=%s" % (size, path))
        self.ch.send_json(RESULT, request, {"size": size, "sha256": digest.hexdigest(), "timing": timing})


def collect_child(pid, fds, tty):
    out_r, out_w, err_r, err_w, mode_r, mode_w, status_r, status_w = fds
    os.close(out_w)
    os.close(mode_w)
    if tty is None:
        os.close(err_w)
        out, err, mode = drain([out_r, err_r, mode_r])
        _, status = os.waitpid(pid, 0)
    else:
        os.close(status_w)
        out, status = drain_tty(out_r, pid)
        err, mode = b"", drain([mode_r])[0]
        inner = drain([status_r])[0]
        if len(inner) == 4:
            status = struct.unpack("<i", inner)[0]
    return out, err, mode, status


def elapsed_ms(started):
    return round((time.monotonic() - started) * 1000, 1)


def venv_config(python):
    bindir = os.path.dirname(os.path.abspath(python))
    for directory in (bindir, os.path.dirname(bindir)):
        path = os.path.join(directory, "pyvenv.cfg")
        if os.path.isfile(path):
            return os.path.realpath(path)
    return None


def reseed_random():
    module = sys.modules.get("random")
    if module is not None and not hasattr(os, "register_at_fork"):
        module.seed()


ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
STARTUP_ENV = frozenset(("HOME", "LANG", "LANGUAGE", "TZ", "TZDIR", "TMPDIR", "TEMP", "TMP", "LOCPATH", "GCONV_PATH",
                         "NLSPATH"))
STARTUP_ENV_PREFIXES = ("PYTHON", "LC_", "LD_", "MALLOC_", "GLIBC_", "OPENSSL_")


def valid_env(env):
    if env is None:
        return True
    return isinstance(env, dict) and all(
        isinstance(k, str) and isinstance(v, str) and ENV_NAME.match(k) and "\0" not in v for k, v in env.items())


def startup_env(env):
    return sorted(k for k in env or () if k in STARTUP_ENV or k.startswith(STARTUP_ENV_PREFIXES))


def same_interpreter(a, b):
    try:
        return os.path.realpath(a) == os.path.realpath(b) and venv_config(a) == venv_config(b)
    except Exception:
        return False


def child_stdio():
    streams = []
    for fd, name, model in ((0, "<stdin>", sys.__stdin__), (1, "<stdout>", sys.__stdout__),
                            (2, "<stderr>", sys.__stderr__)):
        unbuffered = fd and getattr(model, "write_through", False)
        mode = "r" if fd == 0 else "w"
        buffer = io.open(fd, mode + "b", buffering=0 if unbuffered else -1, closefd=False)
        (buffer if unbuffered else buffer.raw).name = name
        line_buffering = os.isatty(fd) or (fd == 2 and sys.version_info >= (3, 9))
        stream = io.TextIOWrapper(buffer, encoding=getattr(model, "encoding", None) or "utf-8",
                                  errors=getattr(model, "errors", None) or "strict", newline="\n",
                                  line_buffering=bool(line_buffering), write_through=bool(unbuffered))
        stream.mode = mode
        streams.append(stream)
    return streams


def stdin_main():
    main = types.ModuleType("__main__")
    agent_main = getattr(sys.modules.get("__main__"), "__dict__", {})
    for name in ("__loader__", "__builtins__"):
        if name in agent_main:
            setattr(main, name, agent_main[name])
    if "__annotations__" in agent_main:
        main.__annotations__ = {}
    main.__file__ = "<stdin>"
    main.__cached__ = None
    return main


def script_main(script):
    main = stdin_main()
    main.__file__ = script
    main.__loader__ = importlib.machinery.SourceFileLoader("__main__", script)
    if sys.path and sys.path[0] == "":
        sys.path[0] = os.path.dirname(os.path.realpath(script))
    return main


def read_script(path):
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_STDIN + 1)
    except (OSError, ValueError):
        return None
    return data if len(data) <= MAX_STDIN else None


def finish_child():
    threading = sys.modules.get("threading")
    if threading is not None:
        try:
            threading._shutdown()
        except BaseException:
            pass
    try:
        import atexit
        atexit._run_exitfuncs()
    except BaseException:
        pass
    ok = True
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is None or stream_closed(stream):
                continue
            stream.flush()
        except BaseException as e:
            ok = False
            if stream is sys.stdout:
                report_flush_failure(stream, e)
    for stream in (sys.__stdout__, sys.__stderr__):
        try:
            if stream is not None:
                stream.flush()
        except BaseException:
            pass
    return ok


def stream_closed(stream):
    try:
        return bool(stream.closed)
    except BaseException:
        return False


def report_flush_failure(stream, e):
    try:
        import traceback
        if sys.version_info >= (3, 13):
            sys.stderr.write("Exception ignored on flushing sys.stdout:\n")
        else:
            sys.stderr.write("Exception ignored in: %r\n" % (stream,))
        tb = e.__traceback__.tb_next if e.__traceback__ is not None else None
        traceback.print_exception(type(e), e, tb, file=sys.stderr)
    except BaseException:
        pass


STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP)
INHERITED_SIGNALS = {}


class Stopped(BaseException):
    pass


def stop_on_signals():
    stopping = []

    def stop(signum, frame):
        if not stopping:
            stopping.append(signum)
            raise Stopped(signum)

    for sig in STOP_SIGNALS:
        INHERITED_SIGNALS[sig] = signal.getsignal(sig)
        if INHERITED_SIGNALS[sig] == signal.SIG_DFL:
            signal.signal(sig, stop)


def block_stop_signals():
    if not hasattr(signal, "pthread_sigmask"):
        return None
    return signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)


def set_signal_mask(mask):
    if mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def restore_signals():
    for sig, handler in INHERITED_SIGNALS.items():
        signal.signal(sig, handler)


def launch_environ():
    try:
        with open("/proc/self/environ", "rb") as f:
            raw = f.read()
    except OSError:
        return None
    env = {}
    for item in raw.split(b"\0"):
        name, sep, value = item.partition(b"=")
        if sep and name:
            env.setdefault(os.fsdecode(name), os.fsdecode(value))
    return env


def runnable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def run_shell(executable, cmd, stdin, env=None, session="ssh"):
    try:
        proc = subprocess.Popen([executable, "-c", cmd], stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, close_fds=True, env=env, preexec_fn=default_exec_signals,
                                start_new_session=leads_session(session))
    except (OSError, ValueError) as e:
        raise OpError("could not start %s: %s" % (executable, e))
    out, err = proc.communicate(stdin)
    if proc.returncode < 0:
        rc, note = killed_status(-proc.returncode, False, session)
        return rc, out, err + note
    return proc.returncode, out, err


def default_exec_signals():
    restore_signals()
    for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), signal.SIG_DFL)


def run_tty(executable, cmd, term, env=None, session="ssh"):
    try:
        master, slave = os.openpty()
    except OSError as e:
        raise OpError("could not open a pty: %s" % e)
    try:
        name = os.ttyname(slave)
        env = dict(os.environ if env is None else env)
        if "SSH_CONNECTION" in env:
            env.setdefault("SSH_TTY", name)
        if term:
            env["TERM"] = term
        mask = block_stop_signals()
        try:
            pid = os.fork()
        except BaseException:
            set_signal_mask(mask)
            raise
    except BaseException as e:
        os.close(master)
        os.close(slave)
        if isinstance(e, OSError):
            raise OpError("could not start %s: %s" % (executable, e))
        raise
    if pid == 0:
        try:
            os.close(master)
            default_exec_signals()
            set_signal_mask(mask)
            os.setsid()
            fd = os.open(name, os.O_RDWR)
            for target in (0, 1, 2):
                os.dup2(fd, target)
            for extra in set((fd, slave)) - set((0, 1, 2)):
                os.close(extra)
            os.execve(executable, [executable, "-c", cmd], env)
        except BaseException:
            pass
        os._exit(127)
    set_signal_mask(mask)
    os.close(slave)
    out, status = drain_tty(master, pid)
    if os.WIFSIGNALED(status):
        rc, note = killed_status(os.WTERMSIG(status), os.WCOREDUMP(status), session)
        return rc, out + note.replace(b"\n", b"\r\n"), b""
    return os.WEXITSTATUS(status), out, b""


def drain_tty(master, pid):
    out = []
    status = None
    try:
        while True:
            if status is None:
                done, st = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = st
            if not select.select([master], [], [], 0 if status is not None else 0.05)[0]:
                if status is not None:
                    break
                continue
            try:
                data = os.read(master, 65536)
            except OSError:
                data = b""
            if not data:
                break
            out.append(data)
    finally:
        os.close(master)
    if status is None:
        _, status = os.waitpid(pid, 0)
    return b"".join(out), status


def remove_quietly(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def main():
    reader = sys.stdin.buffer
    writer = sys.stdout.buffer
    sys.stdout = sys.stderr
    close_inherited_fds()
    stop_on_signals()
    shell_env = launch_environ()
    dumpable = not harden()
    workdir = tempfile.mkdtemp(prefix="ansible-warm-")
    try:
        agent = Agent(Channel(reader, writer), workdir)
        agent.shell_env = shell_env
        agent.handshake(dumpable)
        agent.serve()
    except (EOFError, BrokenPipeError):
        pass
    except ProtocolError as e:
        sys.stderr.write("ansible-warm agent: protocol error: %s\n" % e)
        sys.exit(EXIT_PROTOCOL)
    except Stopped as e:
        shutil.rmtree(workdir, ignore_errors=True)
        restore_signals()
        os.kill(os.getpid(), e.args[0])
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "ansible_warm_agent":
    main()
