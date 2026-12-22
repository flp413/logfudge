# logfudge

logfudge runs a program and records what it changed on a system. It can
then replay those changes on another machine or into a scratch directory.
That program does not run a second time.

There are two parts. On Linux it is a Python tool for files and logs. On
Windows it is written in C++ and covers files, registry and child processes.
Windows code lives in [`windows/`](windows).

A program rarely makes all of its changes alone. `apt-get install` hands
work to dpkg. `logger` asks syslog to write a line. A setup script calls
`mkdir`, `mv` and `chmod`. logfudge records all of it, not only files that
one process opened. A trace shows a program's whole footprint on a system.

On Linux:

```
sudo logfudge trace -o myapp.json -w /opt -w /tmp -w /var/log -- bash examples/setup_myapp.sh
logfudge show myapp.json
sudo logfudge replay myapp.json --target-root /srv/copy    # or / on a second machine
```

## Linux

### How it works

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

### Install

Python 3.9+ on Linux. strace is optional, but I recommend it.

```
sudo apt install strace
python3 -m venv .venv && .venv/bin/pip install .
sudo .venv/bin/logfudge --help
```

A trace usually needs root. Programs worth a trace tend to write to system
directories. Without root, unreadable files appear in a trace with no content.

### Usage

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

### Example: package install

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

### Limitations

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

## Windows

### How it works

`logfudge.exe` starts a program in a suspended state. It injects
`logfudge_hook.dll` with [Detours](https://github.com/microsoft/Detours)
(`DetourCreateProcessWithDllEx`). That DLL hooks Win32 functions that change
things:

* files: `CreateFile` (with write access), `DeleteFile`, `MoveFileEx`,
  `CopyFileEx`, `CreateDirectory`, `RemoveDirectory`
* registry: `RegSetValueEx`, `RegSetKeyValue`, `RegDeleteValue`,
  `RegCreateKeyEx`, `RegDeleteKey(Ex)`, `RegDeleteTree`
* processes: `CreateProcess`. Each child also starts through Detours. That
  way logfudge follows a whole process tree.

Hooks sit on `kernelbase.dll` exports. kernel32 and advapi32 only forward
there. A lot of Windows (`reg.exe`, for example) calls kernelbase directly.

Every hook appends one JSON line to a shared event log. That log is opened
with `FILE_APPEND_DATA`. Lines from different processes can't overwrite each
other. `NtQueryKey` turns registry handles into readable paths.
`\REGISTRY\USER\S-1-5-21-...\Software\X` becomes `HKCU\Software\X`.

A job object holds a program and all of its children. logfudge waits until
every process in it has exited. Then it reads final state of each reported
file, value and key. Net changes go into a trace: file contents (base64),
registry types and data, and deletions. A file that a program created and
removed again is left out. A file opened with write access and never changed
is left out too.

### Build

You need Visual Studio 2022 (or Build Tools) and CMake 3.20+. CMake
downloads Detours and nlohmann/json by itself.

```
cmake -S windows -B build -A x64
cmake --build build --config Release
```

`logfudge.exe` and `logfudge_hook.dll` end up in `build\bin\Release`. Keep
them in one folder. MinGW cross builds from Linux work too
(`-DCMAKE_TOOLCHAIN_FILE=windows/mingw-toolchain.cmake`).

### Usage

```
logfudge capture -o trace.json [--timeout SEC] -- program [args...]
logfudge show    trace.json
logfudge replay  trace.json [--target-root DIR] [--reg-root KEY] [--dry-run] [-y]
```

With `--target-root C:\copy`, `C:\Users\x\file.txt` goes to
`C:\copy\C\Users\x\file.txt`. With `--reg-root HKCU\Software\Replay`,
`HKCU\Software\App` goes to `HKCU\Software\Replay\HKCU\Software\App`.
With both, a replay leaves a real system alone. Without them, logfudge asks
before it changes real files or keys.

`windows\tests\run_test.ps1` captures `sample_program.exe`. That program
writes text and binary files, moves a file into place and deletes one. It
also sets and deletes registry values, deletes a key and starts `cmd.exe`,
which writes a file. Then a script checks that trace and replays it into a
sandbox. After that it undoes everything and replays it for real.
`windows\tests\smoke.ps1` traces real tools: cmd built-ins, `copy`, `move`,
`reg.exe` and PowerShell. GitHub Actions runs both after every push.

### Limitations

* 64-bit programs only. A 32-bit child still starts, but untraced, because
  a 64-bit DLL can't load into it.
* Only calls through hooked Win32 functions are seen. Programs that call
  `NtCreateFile` and friends directly are missed. Same for `CreateFile2`,
  `CopyFile2` and renames or deletes done with `SetFileInformationByHandle`
  (MSVC `std::filesystem::remove` does that).
* Work from processes a program didn't start is not captured. Windows
  Installer is a big example. `msiexec` hands real install work to a service.
* Windows event log is not captured.
* ACLs, alternate data streams and timestamps of replayed files are not kept.
* Some antivirus software blocks DLL injection.

## What changed since my first version

Both versions started as course assignments. Both had problems that showed
up only once I tested them properly.

On Linux, my first version saved raw watchdog events. It read file contents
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

On Windows, my first version put its Detours hooks in its own process, not
in a traced one. It only ever recorded itself. Registry key paths and file
paths stayed empty, and a log loader for replay never got written. Now its
DLL goes into a program and every child. logfudge reads results back once
all of them have exited.

## Tests

```
pip install -e .[test]
pytest
```

Linux tests trace small shell scripts in temporary directories. They replay
each trace into a second directory and compare both trees. No root needed.
GitHub Actions runs them on Python 3.10 and 3.13. It also builds Windows
code with MSVC and MinGW and runs both PowerShell tests.

## Background

This started as two assignments for Digital Forensics at Faculty of Computer
and Information Science, University of Ljubljana (2024/25). I rewrote most
of both later.
