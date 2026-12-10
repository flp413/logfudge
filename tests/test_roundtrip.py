"""Trace a small shell script inside a temporary directory, replay the trace
into a second directory and check that both trees end up the same."""

import os
import subprocess

import pytest

from logfudge import traceformat, tracer
from logfudge.replay import Replayer


def run_trace(root, script, tmp_path, **kw):
    out = tmp_path / "trace.json"
    t = tracer.trace(["bash", "-c", script], watch=[str(root)],
                     output=str(out), journal=False, echo=False, **kw)
    assert t["returncode"] == 0, t["stderr"]
    return traceformat.load(str(out))


def replay(trace, target):
    report = Replayer(target, owners=False).run(trace)
    assert report.failed == 0, report.messages
    return report


def in_target(target, path):
    return target / str(path).lstrip("/")


@pytest.fixture
def dirs(tmp_path):
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    return src, dst


def test_new_files_dirs_and_permissions(dirs, tmp_path):
    src, dst = dirs
    t = run_trace(src, f"""
        mkdir -p {src}/app/config {src}/app/data
        printf '<html>hi</html>' > {src}/app/index.html
        printf 'a=1\\n' > {src}/staging.ini
        mv {src}/staging.ini {src}/app/config/app.ini
        chmod 600 {src}/app/config/app.ini
        head -c 5000 /dev/urandom > {src}/app/data/blob.bin
        ln -s config/app.ini {src}/app/current
    """, tmp_path)
    replay(t, dst)

    app = in_target(dst, src / "app")
    assert (app / "index.html").read_text() == "<html>hi</html>"
    assert (app / "config/app.ini").read_text() == "a=1\n"
    assert oct((app / "config/app.ini").stat().st_mode & 0o777) == "0o600"
    assert (app / "data/blob.bin").read_bytes() == (src / "app/data/blob.bin").read_bytes()
    assert os.readlink(app / "current") == "config/app.ini"
    # the temporary file was moved away, so it must not appear in the replay
    assert not in_target(dst, src / "staging.ini").exists()


def test_log_is_appended_not_overwritten(dirs, tmp_path):
    src, dst = dirs
    (src / "service.log").write_text("old line on traced machine\n")
    t = run_trace(src, f"echo 'new line' >> {src}/service.log", tmp_path)

    [op] = [c for c in t["changes"] if c["path"].endswith("service.log")]
    assert op["op"] == "append"

    target_log = in_target(dst, src / "service.log")
    target_log.parent.mkdir(parents=True)
    target_log.write_text("target machine has its own history\n")
    replay(t, dst)
    assert target_log.read_text() == ("target machine has its own history\n"
                                      "new line\n")


def test_rewritten_config_is_written_whole(dirs, tmp_path):
    src, dst = dirs
    (src / "app.conf").write_text("port=1\n")
    t = run_trace(src, f"printf 'port=8080\\nhost=x\\n' > {src}/app.conf", tmp_path)
    [op] = [c for c in t["changes"] if c["path"].endswith("app.conf")]
    assert op["op"] == "write"


def test_deletions(dirs, tmp_path):
    src, dst = dirs
    (src / "gone.txt").write_text("x")
    (src / "olddir/sub").mkdir(parents=True)
    (src / "olddir/sub/f").write_text("y")
    t = run_trace(src, f"rm {src}/gone.txt; rm -r {src}/olddir", tmp_path)

    for rel in ("gone.txt", "olddir/sub/f"):
        p = in_target(dst, src / rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("present before replay")
    replay(t, dst)
    assert not in_target(dst, src / "gone.txt").exists()
    assert not in_target(dst, src / "olddir").exists()


def test_unchanged_files_are_not_recorded(dirs, tmp_path):
    src, _ = dirs
    (src / "read_only.txt").write_text("just read")
    t = run_trace(src, f"cat {src}/read_only.txt > /dev/null", tmp_path)
    assert t["changes"] == []


def test_other_processes_are_captured(dirs, tmp_path):
    # the traced program starts a background writer and exits right away,
    # the write still lands while we are waiting for things to settle
    src, dst = dirs
    t = run_trace(src, f"(sleep 0.2; echo late > {src}/late.txt) &", tmp_path)
    replay(t, dst)
    assert in_target(dst, src / "late.txt").read_text() == "late\n"


def test_large_files_are_listed_but_not_stored(dirs, tmp_path):
    src, dst = dirs
    t = run_trace(src, f"head -c 3000 /dev/zero > {src}/big", tmp_path,
                  max_content=1000)
    [op] = t["changes"]
    assert op["data"] is None and op["skipped"] == "too large"
    report = replay(t, dst)
    assert report.skipped == 1


def test_trace_file_itself_is_ignored(tmp_path):
    out = tmp_path / "trace.json"
    t = tracer.trace(["true"], watch=[str(tmp_path)], output=str(out),
                     journal=False, echo=False)
    assert all(c["path"] != str(out) for c in t["changes"])


def test_dry_run_changes_nothing(dirs, tmp_path):
    src, dst = dirs
    t = run_trace(src, f"mkdir {src}/d; echo x > {src}/d/f", tmp_path)
    Replayer(dst, dry_run=True).run(t)
    assert list(dst.iterdir()) == []


def test_paths_cannot_escape_target(tmp_path):
    r = Replayer(tmp_path)
    assert r.target("/../../etc/passwd") == tmp_path.resolve() / "etc/passwd"


def test_cli_roundtrip(dirs, tmp_path):
    src, dst = dirs
    out = tmp_path / "t.json"
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)))
    subprocess.run(["python3", "-m", "logfudge", "trace", "-o", str(out),
                    "-w", str(src), "--no-journal", "--",
                    "sh", "-c", f"echo hi > {src}/a"], check=True, env=env)
    shown = subprocess.run(["python3", "-m", "logfudge", "show", str(out)],
                           check=True, env=env, capture_output=True, text=True)
    assert f"write   {src}/a" in shown.stdout
    subprocess.run(["python3", "-m", "logfudge", "replay", str(out),
                    "-t", str(dst), "--no-owners"], check=True, env=env)
    assert in_target(dst, src / "a").read_text() == "hi\n"


def test_file_replaced_by_directory_and_back(dirs, tmp_path):
    src, dst = dirs
    (src / "was_file").write_text("x")
    (src / "was_dir").mkdir()
    t = run_trace(src, f"""
        rm {src}/was_file; mkdir {src}/was_file; echo in > {src}/was_file/f
        rmdir {src}/was_dir; echo now > {src}/was_dir
    """, tmp_path)
    assert not [c for c in t["changes"] if c["op"] == "delete"]

    in_target(dst, src / "was_file").parent.mkdir(parents=True)
    in_target(dst, src / "was_file").write_text("x")
    in_target(dst, src / "was_dir").mkdir()
    replay(t, dst)
    assert in_target(dst, src / "was_file/f").read_text() == "in\n"
    assert in_target(dst, src / "was_dir").read_text() == "now\n"


def test_moved_directory_and_odd_names(dirs, tmp_path):
    src, dst = dirs
    (src / "old/sub").mkdir(parents=True)
    (src / "old/sub/f").write_text("a")
    t = run_trace(src, f"""
        mv {src}/old {src}/new
        echo č > "{src}/šumnik ž.txt"
        : > "{src}/empty file"
    """, tmp_path)
    p = in_target(dst, src / "old/sub/f")
    p.parent.mkdir(parents=True)
    p.write_text("a")
    replay(t, dst)
    assert not in_target(dst, src / "old").exists()
    assert in_target(dst, src / "new/sub/f").read_text() == "a"
    assert in_target(dst, src / "šumnik ž.txt").read_text() == "č\n"
    assert in_target(dst, src / "empty file").read_bytes() == b""


def test_read_only_directory_gets_its_files(dirs, tmp_path):
    src, dst = dirs
    t = run_trace(src, f"mkdir {src}/ro; echo r > {src}/ro/f; chmod 555 {src}/ro", tmp_path)
    replay(t, dst)
    ro = in_target(dst, src / "ro")
    assert (ro / "f").read_text() == "r\n"
    assert oct(ro.stat().st_mode & 0o777) == "0o555"
    ro.chmod(0o755)  # so pytest can clean up
