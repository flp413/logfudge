"""Run a program and record what it changed on disk.

Two sources are combined:

* inotify (through watchdog) gives a timeline of which paths were touched
  and in what order, including changes made by other processes such as
  syslog or a package manager acting for the program.
* stat() snapshots taken before and after the run give the net result for
  every touched path. Contents are read only once, after the program has
  finished, so they cannot be half written.

Logs (paths matching ``append_globs``) are stored as the bytes that were
appended, so replaying them adds lines instead of overwriting the target
system's own log.
"""

import fnmatch
import grp
import hashlib
import json
import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from . import snapshot, strace, traceformat
from .snapshot import Entry

DEFAULT_WATCH = ["/etc", "/home", "/opt", "/tmp", "/var/log"]
DEFAULT_EXCLUDE = ["/var/log/journal", "__pycache__", "*.pyc", "*.swp"]
DEFAULT_APPEND = ["/var/log/*", "*.log"]
MAX_CONTENT = 16 * 1024 * 1024
# rotated or compressed logs are rewritten, never appended to
COMPRESSED = (".gz", ".xz", ".bz2", ".zst", ".1")


class EventRecorder(FileSystemEventHandler):
    """Keeps an ordered list of filesystem events."""

    IGNORED = {"opened", "closed_no_write"}

    def __init__(self, exclude, t0):
        super().__init__()
        self.exclude = exclude
        self.t0 = t0
        self.events: List[dict] = []
        self.last_event = time.monotonic()
        self._lock = threading.Lock()

    def on_any_event(self, event):
        if event.event_type in self.IGNORED:
            return
        # a directory's own "modified" only means one of its entries changed,
        # which is reported separately
        if event.is_directory and event.event_type == "modified":
            return
        src = os.fsdecode(event.src_path)
        dest = os.fsdecode(getattr(event, "dest_path", "") or "") or None
        if snapshot.is_excluded(src, self.exclude) and (
                dest is None or snapshot.is_excluded(dest, self.exclude)):
            return
        record = {
            "t": round(time.time() - self.t0, 4),
            "type": event.event_type,
            "path": src,
            "is_dir": event.is_directory,
        }
        if dest:
            record["dest"] = dest
        with self._lock:
            self.events.append(record)
            self.last_event = time.monotonic()


class ProcessWatcher(threading.Thread):
    """Polls the process tree of the traced program.

    Short lived children can be missed between two polls, so this is a
    best effort list, good enough to see what a script called.
    """

    def __init__(self, root_pid, t0, interval=0.02):
        super().__init__(daemon=True)
        self.root_pid = root_pid
        self.t0 = t0
        self.interval = interval
        self.seen: Dict[int, dict] = {}
        self._stop_event = threading.Event()

    def _record(self, proc):
        if proc.pid in self.seen:
            return
        try:
            with proc.oneshot():
                info = {
                    "pid": proc.pid,
                    "ppid": proc.ppid(),
                    "cmdline": proc.cmdline(),
                    "user": proc.username(),
                    "started": round(max(0.0, proc.create_time() - self.t0), 3),
                }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return
        self.seen[proc.pid] = info

    def run(self):
        try:
            root = psutil.Process(self.root_pid)
        except psutil.NoSuchProcess:
            return
        while not self._stop_event.is_set():
            try:
                self._record(root)
                for child in root.children(recursive=True):
                    self._record(child)
            except psutil.NoSuchProcess:
                break
            time.sleep(self.interval)

    def stop(self):
        self._stop_event.set()
        self.join(timeout=1)

    def processes(self):
        return sorted(self.seen.values(), key=lambda p: (p["started"], p["pid"]))


def read_journal(since: float, until: float) -> List[dict]:
    """Journal entries written while the program ran (empty if unavailable)."""
    if not shutil.which("journalctl"):
        return []
    cmd = ["journalctl", "--no-pager", "-o", "json",
           f"--since=@{since:.6f}", f"--until=@{until:.6f}"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    entries = []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = e.get("MESSAGE")
        if not isinstance(msg, str):  # binary messages come as byte lists
            continue
        entries.append({
            "time": int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6,
            "identifier": e.get("SYSLOG_IDENTIFIER", ""),
            "priority": int(e.get("PRIORITY", 6)),
            "pid": e.get("_PID"),
            "message": msg,
        })
    return entries


def _names(uid, gid):
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = None
    try:
        group = grp.getgrgid(gid).gr_name
    except KeyError:
        group = None
    return user, group


def _meta(entry: Entry) -> dict:
    user, group = _names(entry.uid, entry.gid)
    return {"mode": entry.mode, "uid": entry.uid, "gid": entry.gid,
            "user": user, "group": group}


def _read(path, offset=0, limit=MAX_CONTENT):
    with open(path, "rb") as f:
        f.seek(offset)
        return f.read(limit + 1)


def diff(before: Dict[str, Entry], touched: List[str], append_globs,
         max_content=MAX_CONTENT) -> List[dict]:
    """Net change for every touched path, as replayable operations."""
    changes = []
    for path in sorted(set(touched)):
        old = before.get(path)
        new = snapshot.stat_entry(path)

        if new is None:
            if old is not None:
                changes.append({"op": "delete", "path": path, "kind": old.kind})
            continue

        # A file that became a directory (or the other way round) is not
        # written as delete + create: replay runs deletions last, which
        # would remove the new entry again. The create op replaces whatever
        # is in the way instead.
        if old is not None and old.kind != new.kind:
            old = None

        if new.kind == "dir":
            if old is None:
                changes.append({"op": "mkdir", "path": path, **_meta(new)})
            elif (old.mode, old.uid, old.gid) != (new.mode, new.uid, new.gid):
                changes.append({"op": "chmod", "path": path, **_meta(new)})

        elif new.kind == "symlink":
            if old is None or old.link != new.link:
                user, group = _names(new.uid, new.gid)
                changes.append({"op": "symlink", "path": path, "target": new.link,
                                "uid": new.uid, "gid": new.gid,
                                "user": user, "group": group})

        elif new.kind == "file":
            content_changed = (old is None or old.size != new.size
                               or old.mtime_ns != new.mtime_ns)
            meta_changed = old is not None and (
                (old.mode, old.uid, old.gid) != (new.mode, new.uid, new.gid))
            if content_changed:
                is_log = (any(fnmatch.fnmatch(path, g) for g in append_globs)
                          and not path.endswith(COMPRESSED))
                # a new log or one that grew is replayed as an append; one that
                # shrank was rotated or truncated, so it is written whole
                append = is_log and (old is None or new.size > old.size)
                offset = old.size if (append and old is not None) else 0
                op = {"op": "append" if append else "write", "path": path,
                      "size": new.size, "mtime_ns": new.mtime_ns, **_meta(new)}
                try:
                    data = _read(path, offset, max_content)
                except OSError as e:
                    op.update(data=None, skipped=f"unreadable: {e.strerror}")
                else:
                    if len(data) > max_content:
                        op.update(data=None, skipped="too large")
                    else:
                        op["data"] = traceformat.encode(data)
                        op["sha256"] = hashlib.sha256(data).hexdigest()
                    if append:
                        op["offset"] = offset
                changes.append(op)
            elif meta_changed:
                changes.append({"op": "chmod", "path": path, **_meta(new)})
        # sockets, fifos and devices are left out on purpose
    return changes


def touched_paths(events, exclude) -> List[str]:
    paths = set()
    for e in events:
        paths.add(e["path"])
        if "dest" in e:
            paths.add(e["dest"])
    # inotify watches on a new directory are added a moment after it is
    # created, so files written into it right away can be missed. Walking
    # the directories that exist now catches them.
    extra = set()
    for p in paths:
        if os.path.isdir(p) and not os.path.islink(p):
            extra.update(snapshot.walk([p], exclude))
    return [p for p in paths | extra if not snapshot.is_excluded(p, exclude)]


def _wait_quiet(recorder, quiet=1.0, limit=10.0):
    """Wait until no new events came in for ``quiet`` seconds.

    watchdog holds inotify events back for half a second (to pair up the
    two halves of a rename), and daemons like rsyslog write a bit after the
    program that asked them to, so we cannot stop right when it exits.
    """
    recorder.last_event = max(recorder.last_event, time.monotonic())
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if time.monotonic() - recorder.last_event >= quiet:
            return
        time.sleep(0.05)


def trace(command: List[str], watch: Optional[List[str]] = None,
          exclude: Optional[List[str]] = None, append_globs=None,
          timeout: Optional[float] = None, output: Optional[str] = None,
          journal: bool = True, max_content: int = MAX_CONTENT,
          processes: str = "auto", echo: bool = True) -> dict:
    """Run ``command`` and return the trace (also saved to ``output``).

    ``processes`` is "strace", "poll" (psutil, misses short lived ones),
    "none", or "auto" to use strace when it is installed.
    """
    if processes == "auto":
        processes = "strace" if strace.available() else "poll"
    watch = [os.path.abspath(p) for p in (watch or DEFAULT_WATCH)]
    watch = [p for p in watch if os.path.isdir(p)]
    exclude = list(DEFAULT_EXCLUDE if exclude is None else exclude)
    if output:
        exclude.append(os.path.abspath(output))
    append_globs = DEFAULT_APPEND if append_globs is None else append_globs

    strace_log = None
    if processes == "strace":
        fd, strace_log = tempfile.mkstemp(prefix="logfudge-", suffix=".strace")
        os.close(fd)
        exclude.append(strace_log)
        command_run = strace.wrap(command, strace_log)
    else:
        command_run = list(command)

    before = snapshot.walk(watch, exclude)

    recorder = EventRecorder(exclude, time.time())
    observer = Observer()
    for path in watch:
        observer.schedule(recorder, path, recursive=True)
    # adding inotify watches to a big tree like /usr takes a while, so the
    # clock starts once they are in place
    observer.start()
    t0 = recorder.t0 = time.time()

    status = {"returncode": None, "timed_out": False, "interrupted": False}
    stdout = stderr = ""
    procs = []
    try:
        proc = subprocess.Popen(command_run, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True,
                                errors="replace")
        watcher = ProcessWatcher(proc.pid, t0) if processes == "poll" else None
        if watcher:
            watcher.start()
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            status["timed_out"] = True
        except KeyboardInterrupt:
            proc.kill()
            stdout, stderr = proc.communicate()
            status["interrupted"] = True
        status["returncode"] = proc.returncode
        if watcher:
            watcher.stop()
            procs = watcher.processes()
        t1 = time.time()
        _wait_quiet(recorder)
    finally:
        observer.stop()
        observer.join()
        if strace_log:
            with open(strace_log, errors="replace") as f:
                procs = strace.parse(f.read(), t0)
            os.unlink(strace_log)

    if echo:
        if stdout:
            print(stdout, end="" if stdout.endswith("\n") else "\n")
        if stderr:
            print(stderr, end="" if stderr.endswith("\n") else "\n")

    events = list(recorder.events)
    changes = diff(before, touched_paths(events, exclude), append_globs,
                   max_content)

    result = {
        "command": command,
        "host": socket.gethostname(),
        "user": pwd.getpwuid(os.geteuid()).pw_name,
        "started": datetime.fromtimestamp(t0, timezone.utc).isoformat(),
        "duration": round(t1 - t0, 3),
        "watched": watch,
        "excluded": exclude,
        **status,
        "stdout": stdout,
        "stderr": stderr,
        "process_source": processes,
        "processes": procs,
        "events": events,
        "changes": changes,
        "journal": read_journal(t0, t1 + 1) if journal else [],
    }
    if output:
        traceformat.save(result, output)
    return result
