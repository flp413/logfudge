"""Apply the changes from a trace to another system or directory.

Every path from the trace is placed under ``target_root``. ``..`` in a
path can't climb out of it, so a trace can be replayed into a scratch
directory and looked at there. Symlinks are recreated as they were, an
absolute link still points at the real system.
"""

import grp
import os
import pwd
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from . import traceformat

# directories first so files have somewhere to go, deletions last so
# a file that was moved is written to its new place before the old one goes
ORDER = {"mkdir": 0, "write": 1, "append": 1, "symlink": 2, "chmod": 3, "delete": 4}


@dataclass
class Report:
    applied: int = 0
    skipped: int = 0
    failed: int = 0
    messages: List[str] = field(default_factory=list)

    def log(self, msg):
        self.messages.append(msg)
        print(msg)


class Replayer:
    def __init__(self, target_root, dry_run=False, owners=True, journal=False):
        self.root = Path(target_root).resolve()
        self.dry_run = dry_run
        self.owners = owners and os.geteuid() == 0
        self.journal = journal
        self.report = Report()
        self.dir_meta = []

    def target(self, path: str) -> Path:
        rel = os.path.normpath("/" + path).lstrip("/")
        out = (self.root / rel)
        if os.path.commonpath([self.root, out.absolute()]) != str(self.root):
            raise ValueError(f"path escapes target root: {path}")
        return out

    def _owner(self, op):
        """Prefer user/group names, fall back to numeric ids."""
        uid, gid = op.get("uid", -1), op.get("gid", -1)
        try:
            if op.get("user"):
                uid = pwd.getpwnam(op["user"]).pw_uid
        except KeyError:
            pass
        try:
            if op.get("group"):
                gid = grp.getgrnam(op["group"]).gr_gid
        except KeyError:
            pass
        return uid, gid

    def _set_meta(self, dst: Path, op):
        if "mode" in op:
            os.chmod(dst, op["mode"])
        if self.owners and "uid" in op:
            os.chown(dst, *self._owner(op))

    def apply(self, op):
        kind = op["op"]
        dst = self.target(op["path"])
        if self.dry_run:
            extra = f" -> {op['target']}" if kind == "symlink" else ""
            self.report.log(f"[dry-run] {kind:7} {dst}{extra}")
            return True

        if kind == "mkdir":
            if dst.is_symlink() or (dst.exists() and not dst.is_dir()):
                self._remove(dst)
            dst.mkdir(parents=True, exist_ok=True)
            # permissions come at the end, a read-only directory would
            # otherwise block the files that go into it
            self.dir_meta.append((dst, op))
        elif kind in ("write", "append"):
            if op.get("data") is None:
                self.report.log(f"skip    {dst} ({op.get('skipped', 'no data')})")
                return None
            data = traceformat.decode(op["data"])
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink() or dst.is_dir():
                self._remove(dst)
            elif dst.exists() and not os.access(dst, os.W_OK):
                os.chmod(dst, dst.stat().st_mode | 0o200)  # mode is set again below
            with open(dst, "ab" if kind == "append" else "wb") as f:
                f.write(data)
            self._set_meta(dst, op)
            if kind == "write" and "mtime_ns" in op:
                os.utime(dst, ns=(op["mtime_ns"], op["mtime_ns"]))
        elif kind == "symlink":
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists() or dst.is_symlink():
                self._remove(dst)
            os.symlink(op["target"], dst)
            if self.owners and "uid" in op:
                os.lchown(dst, *self._owner(op))
        elif kind == "chmod":
            if not dst.exists():
                self.report.log(f"skip    {dst} (missing, cannot chmod)")
                return None
            self._set_meta(dst, op)
        elif kind == "delete":
            if dst.exists() or dst.is_symlink():
                self._remove(dst)
        else:
            raise ValueError(f"unknown operation {kind!r}")
        self.report.log(f"{kind:7} {dst}")
        return True

    @staticmethod
    def _remove(p: Path):
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()

    def replay_journal(self, entries):
        """Re-emit journal entries with logger(1), keeping identifier and priority."""
        if not shutil.which("logger"):
            self.report.log("logger not found, journal entries not replayed")
            return
        for e in entries:
            if self.dry_run:
                self.report.log(f"[dry-run] logger  {e['identifier']}: {e['message']}")
                continue
            subprocess.run(["logger", "-t", e["identifier"] or "logfudge",
                            "-p", f"user.{e['priority']}", "--", e["message"]],
                           check=False)
            self.report.applied += 1

    def run(self, trace: dict) -> Report:
        ops = sorted(trace["changes"], key=lambda o: (
            ORDER[o["op"]],
            # create parents first, delete children first
            -o["path"].count("/") if o["op"] == "delete" else o["path"].count("/"),
            o["path"]))
        for op in ops:
            try:
                ok = self.apply(op)
            except (OSError, ValueError) as e:
                self.report.log(f"FAILED  {op['op']} {op['path']}: {e}")
                self.report.failed += 1
                continue
            if ok:
                self.report.applied += 1
            else:
                self.report.skipped += 1
        for dst, op in sorted(self.dir_meta, key=lambda d: -len(d[0].parts)):
            try:
                self._set_meta(dst, op)
            except OSError as e:
                self.report.log(f"FAILED  chmod {dst}: {e}")
                self.report.failed += 1
        if self.journal:
            self.replay_journal(trace.get("journal", []))
        return self.report
