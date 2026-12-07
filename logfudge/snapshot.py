"""Metadata snapshots of the watched directory trees.

Only stat() is called here, file contents are never read, so taking a
snapshot of /etc or /home stays cheap. The snapshot taken before the program
runs is what lets us tell a new file from a modified one, and a log that
grew from one that was rewritten.
"""

import fnmatch
import os
import stat
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, Optional


@dataclass
class Entry:
    kind: str            # "file", "dir", "symlink" or "other"
    size: int
    mode: int            # permission bits only (st_mode & 0o7777)
    uid: int
    gid: int
    mtime_ns: int
    link: Optional[str] = None

    def to_dict(self):
        return asdict(self)


def stat_entry(path: str) -> Optional[Entry]:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        kind = "file"
    elif stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISLNK(st.st_mode):
        kind = "symlink"
    else:
        kind = "other"
    link = None
    if kind == "symlink":
        try:
            link = os.readlink(path)
        except OSError:
            pass
    return Entry(kind, st.st_size, st.st_mode & 0o7777, st.st_uid, st.st_gid,
                 st.st_mtime_ns, link)


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    name = os.path.basename(path)
    for pat in patterns:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(name, pat):
            return True
        # a pattern that names a directory excludes everything below it
        if path.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def walk(roots: Iterable[str], exclude: Iterable[str] = ()) -> Dict[str, Entry]:
    """Stat everything under the given roots without following symlinks."""
    exclude = list(exclude)
    result: Dict[str, Entry] = {}
    stack = [os.path.abspath(r) for r in roots]
    while stack:
        path = stack.pop()
        if is_excluded(path, exclude):
            continue
        entry = stat_entry(path)
        if entry is None:
            continue
        result[path] = entry
        if entry.kind == "dir":
            try:
                with os.scandir(path) as it:
                    stack.extend(e.path for e in it)
            except OSError:
                pass
    return result
