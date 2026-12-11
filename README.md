# logfudge

logfudge runs a program on Linux and records what it changed on disk. It can
then replay those changes on another machine or into a scratch directory.
That program does not run a second time.

A program rarely makes all of its changes alone. `apt-get install` hands
work to dpkg. `logger` asks syslog to write a line. A setup script calls
`mkdir`, `mv` and `chmod`. logfudge records all of it, not only files that
one process opened. A trace shows a program's whole footprint on a system.

```
sudo logfudge trace -o myapp.json -w /opt -w /tmp -w /var/log -- bash examples/setup_myapp.sh
logfudge show myapp.json
sudo logfudge replay myapp.json --target-root /srv/copy    # or / on a second machine
```

## How it works

A trace comes from three sources.

1. **Snapshot before a run.** logfudge calls `lstat` on everything under
   watched directories. It reads no contents. Even `/usr` takes little time.
2. **inotify during a run** (via [watchdog](https://github.com/gorakhargosh/watchdog)).
   This gives an ordered list of created, modified, moved and deleted paths.
   inotify does not care which process made a change. That is why changes
   from daemons show up too.
3. **strace for processes.** `strace -f -e trace=execve,clone,...` lists each
   started program and its parent. Without strace, logfudge polls processes
   with psutil. Most short commands slip through.

After a program exits, logfudge waits until a second passes with no change.
Daemons often write a moment later. Then it compares every touched path with
its snapshot. Each difference becomes one operation:

| op | when |
|---|---|
| `mkdir` | directory did not exist before |
| `write` | new or modified file, content stored as base64 |
| `append` | log that grew, only new bytes stored |
| `symlink` | new or changed link |
| `chmod` | only mode or owner changed |
| `delete` | path existed before and is gone now |

logfudge reads contents once, after a program has finished. A file can't be
captured half written. A file written to `/tmp` and moved into place becomes
one `write` at its final path. Owners are saved as ids and as names. On
replay, names win if those users exist.

Logs work differently. A copy of `/var/log/dpkg.log` from one machine would
wipe history on another. Files that match `/var/log/*` or `*.log` are stored
as appended bytes and replayed in append mode. logfudge also reads journal
entries from a run with `journalctl`. `replay --journal` sends them again
through `logger`, with their identifier and priority.

## Install

Python 3.9+ on Linux. strace is optional, but I recommend it.

```
sudo apt install strace
python3 -m venv .venv && .venv/bin/pip install .
sudo .venv/bin/logfudge --help
```

A trace usually needs root. Programs worth a trace tend to write to system
directories. Without root, unreadable files appear in a trace with no content.

## Usage

```
logfudge trace  -o TRACE [-w DIR ...] [-x PATTERN ...] [--timeout S] -- program [args]
logfudge show   TRACE [--events]
logfudge replay TRACE --target-root DIR [--dry-run] [--journal] [--no-owners]
```

* `-w` sets watched directories. Default is `/etc /home /opt /tmp /var/log`.
  Each directory costs inotify watches. Pick only what you need.
* `-x` excludes paths or globs. A trace file is always excluded.
* `--target-root` is required on purpose. A replay into a directory is a safe
  way to look at a trace. With `/`, logfudge asks before it changes anything.
  A `..` in a path can't climb out of a target root.
* `--dry-run` prints operations and changes nothing.

## Example: package install

`examples/install_package.sh` installs `tree` with apt-get. I traced it with
`-w /usr/bin -w /usr/share/doc -w /var/lib/dpkg -w /var/log` on Ubuntu 24.04.

| | |
|---|---:|
| run time | 6.1 s |
| inotify events | 194 |
| processes started | 85 (apt, dpkg, gzip, maintainer scripts...) |
| net changes | 16 |
| trace size | 2.5 MB |

Those 16 changes are one binary, its docs, dpkg database files and four
logs. `dpkg.log`, `apt/history.log` and `apt/term.log` are appends.
`apt/eipp.log.xz` is compressed and gets written whole. After a replay into
an empty directory, `<dir>/usr/bin/tree --version` works.

`examples/setup_myapp.sh` is a smaller script that acts like an installer.
It creates `/opt/myapp`, moves a config into place, sets permissions, makes a
link, writes a log line and calls `logger`. Here is `logfudge show` for it:

```
processes:
    0.007s     5552  bash examples/setup_myapp.sh
    0.018s     5553  id -un
    0.028s     5554  mkdir -p /opt/myapp/data /opt/myapp/config
    0.052s     5557  mv /tmp/myapp_config.ini /opt/myapp/config/app.ini
    0.061s     5558  chown -R root: /opt/myapp
    ...
    0.106s     5564  logger -t myapp setup completed

changes:
  mkdir   /opt/myapp  0755 root:root
  mkdir   /opt/myapp/config  0755 root:root
  write   /opt/myapp/config/app.ini  151 bytes  0640 root:root
  symlink /opt/myapp/current.ini  -> /opt/myapp/config/app.ini
  mkdir   /opt/myapp/data  0755 root:root
  write   /opt/myapp/data/sample.txt  23 bytes  0644 root:root
  append  /var/log/myapp_setup.log  50 bytes at offset 0  0644 root:root
```

## Limitations

* inotify can't tell who made a change. Other programs that write to watched
  directories during a run end up in a trace too. A quiet machine or VM helps.
* Only watched directories are covered. Network, kernel state and services
  are out of scope.
* System files should only be replayed on a similar machine (same distro and
  package versions). `/var/lib/dpkg/status` from a very different machine
  will break its package database.
* Logs are recognised by path. logfudge catches a rotated log only if it
  shrank or is compressed.
* Extended attributes, ACLs, hard links and file capabilities are not kept.
* Large trees can hit `fs.inotify.max_user_watches`.
* Files over 16 MB (`--max-size`) are listed without content.

## What changed since my first version

My first version saved raw watchdog events. It read file contents
as each event arrived. A few test scripts were enough to break it:

* A config written to `/tmp` and then moved came back empty. It was already
  gone when its event got handled.
* Binary files and any text that started with `<` (HTML, XML) became
  placeholders and came back empty.
* Permissions were read too early. A `chmod` right after a write got lost.
* Logs were copied whole. A replay overwrote logs on a target machine.
* Short commands from a script never showed up in a process list.

A snapshot plus a final diff fixed four of these. strace fixed short
commands. Each case has a test now.

## Tests

```
pip install -e .[test]
pytest
```

Tests trace small shell scripts in temporary directories. They replay each
trace into a second directory and compare both trees. No root needed.
GitHub Actions runs them on Python 3.10 and 3.13.

## Background

This started as an assignment for Digital Forensics at Faculty of Computer
and Information Science, University of Ljubljana (2024/25). I rewrote most
of it later.
