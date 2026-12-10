"""Exact list of executed programs from ``strace -f -e trace=execve,...``.

Polling the process table misses anything that runs for a few milliseconds,
which is most of what a shell script calls. strace sees every execve, and the
clone/fork return values tell us who started whom.
"""

import re
import shutil

SYSCALLS = "execve,clone,clone3,fork,vfork"
LINE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
CALL = re.compile(r"^(\w+)\((.*)$")
RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
RESULT = re.compile(r"\)\s+=\s+(-?\d+)(?:\s.*)?$")
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)")
SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "f": "\f",
          '"': '"', "\\": "\\"}


def available():
    return shutil.which("strace") is not None


def wrap(command, log_path):
    return ["strace", "-f", "-qq", "-ttt", "-s", "1024",
            "-e", f"trace={SYSCALLS}", "-e", "signal=none",
            "-o", log_path, "--"] + list(command)


def _unescape(s):
    def sub(m):
        c = m.group(1)
        if c[0] == "x":
            return chr(int(c[1:], 16))
        if c[0].isdigit():
            return chr(int(c, 8))
        return SIMPLE.get(c, c)
    return ESCAPE.sub(sub, s)


def _parse_execve(args):
    """execve("path", ["argv0", "argv1"...], envp) -> path, argv"""
    found = list(STRING.finditer(args))
    if not found:
        return None, []
    exe = _unescape(found[0].group(1))
    argv = []
    end = found[0].end()
    for m in found[1:]:
        if "]" in args[end:m.start()]:   # left the argv list
            break
        argv.append(_unescape(m.group(1)))
        end = m.end()
    return exe, argv


def parse(text, t0):
    """Return processes in start order: pid, ppid, exe, cmdline, started."""
    parent = {}
    pending = {}      # pid -> (syscall, args, ts) of an <unfinished ...> call
    execs = []
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        pid, ts, rest = int(m.group(1)), float(m.group(2)), m.group(3)
        r = RESUMED.match(rest)
        if r:
            if pid not in pending:
                continue
            name, args, ts = pending.pop(pid)
            args += r.group(2)
        else:
            c = CALL.match(rest)
            if not c:
                continue
            name, args = c.group(1), c.group(2)
            if args.endswith("<unfinished ...>"):
                pending[pid] = (name, args[:-len("<unfinished ...>")], ts)
                continue
        res = RESULT.search(args)
        if not res:
            continue
        ret = int(res.group(1))
        if name == "execve":
            if ret == 0:
                exe, argv = _parse_execve(args)
                if exe:
                    execs.append((ts, pid, exe, argv))
        elif ret > 0:
            parent[ret] = pid

    procs = []
    for ts, pid, exe, argv in execs:
        procs.append({"pid": pid, "ppid": parent.get(pid), "exe": exe,
                      "cmdline": argv, "started": round(max(0.0, ts - t0), 4)})
    return procs
