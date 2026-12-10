"""journalctl is faked here, so this runs on machines without systemd too."""

import json
import os
import stat

from logfudge import tracer
from logfudge.replay import Replayer


def fake_tool(bin_dir, name, script):
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def test_journal_entries_are_read_and_replayed(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    entries = [
        {"__REALTIME_TIMESTAMP": "1700000000000000", "SYSLOG_IDENTIFIER": "myapp",
         "PRIORITY": "5", "_PID": "42", "MESSAGE": "setup completed"},
        {"MESSAGE": [104, 105]},  # binary message, skipped
    ]
    lines = "\n".join(json.dumps(e) for e in entries)
    fake_tool(bin_dir, "journalctl", f"cat <<'EOF'\n{lines}\nEOF\n")
    log = tmp_path / "logger_args"
    fake_tool(bin_dir, "logger", f'echo "$@" >> {log}\n')
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    got = tracer.read_journal(0, 1)
    assert got == [{"time": 1700000000.0, "identifier": "myapp", "priority": 5,
                    "pid": "42", "message": "setup completed"}]

    r = Replayer(tmp_path / "root", journal=True)
    r.run({"changes": [], "journal": got})
    assert log.read_text().strip() == "-t myapp -p user.5 -- setup completed"
