import pytest

from logfudge import strace, tracer

SAMPLE = """\
100  10.000100 execve("/usr/bin/bash", ["bash", "run.sh"], 0x7ffd /* 20 vars */) = 0
100  10.002000 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>
101  10.002500 execve("/usr/bin/echo", ["echo", "a \\"quoted\\"]", "x"], 0x55 /* 20 vars */) = 0
100  10.003000 <... clone resumed>, child_tidptr=0x7f) = 101
100  10.004000 clone(child_stack=NULL, flags=SIGCHLD) = 102
102  10.004500 execve("/nope", ["nope"], 0x55 /* 20 vars */) = -1 ENOENT (No such file or directory)
102  10.004600 execve("/usr/bin/tab\\tname", ["tab\\tname"], 0x55 /* 20 vars */) = 0
"""


def test_parse_handles_unfinished_calls_and_escapes():
    procs = strace.parse(SAMPLE, t0=10.0)
    assert [p["exe"] for p in procs] == ["/usr/bin/bash", "/usr/bin/echo",
                                         "/usr/bin/tab\tname"]
    echo = procs[1]
    assert echo["cmdline"] == ["echo", 'a "quoted"]', "x"]
    assert echo["ppid"] == 100
    assert procs[2]["ppid"] == 100
    assert procs[0]["started"] == pytest.approx(0.0001)


@pytest.mark.skipif(not strace.available(), reason="strace not installed")
def test_short_lived_children_are_listed(tmp_path):
    t = tracer.trace(["bash", "-c", f"true; date >/dev/null; touch {tmp_path}/f"],
                     watch=[str(tmp_path)], journal=False, echo=False,
                     processes="strace")
    names = [p["cmdline"][0] for p in t["processes"]]
    assert "date" in names and "touch" in names


def test_polling_fallback(tmp_path):
    t = tracer.trace(["sh", "-c", f"sleep 0.3; touch {tmp_path}/f"],
                     watch=[str(tmp_path)], journal=False, echo=False,
                     processes="poll")
    assert t["process_source"] == "poll"
    assert any(p["cmdline"][:1] == ["sh"] for p in t["processes"])
