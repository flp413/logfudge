import argparse
import base64
import os
import sys

from . import __version__, traceformat, tracer
from .replay import Replayer


def cmd_trace(args):
    if not args.command:
        sys.exit("logfudge trace: give a command to run after --")
    if os.geteuid() != 0:
        print("note: not running as root, files you cannot read will be "
              "listed but their content left out", file=sys.stderr)
    t = tracer.trace(args.command, watch=args.watch, exclude=args.exclude,
                     append_globs=args.append, timeout=args.timeout,
                     output=args.output, journal=not args.no_journal,
                     max_content=args.max_size * 1024 * 1024,
                     processes=args.processes)
    if os.environ.get("SUDO_UID") and os.geteuid() == 0:
        # so the trace can be read and deleted without sudo afterwards
        try:
            os.chown(args.output, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        except (OSError, KeyError, ValueError):
            pass
    print(f"\n{len(t['events'])} events, {len(t['changes'])} changes, "
          f"{len(t['processes'])} processes, {len(t['journal'])} journal "
          f"entries -> {args.output}", file=sys.stderr)
    return 0 if t["returncode"] == 0 else 1


def cmd_replay(args):
    trace = traceformat.load(args.trace)
    if os.path.realpath(args.target_root) == "/" and not (args.dry_run or args.yes):
        answer = input(f"Replay {len(trace['changes'])} changes onto this "
                       f"system's root? [y/N] ")
        if answer.strip().lower() != "y":
            return 1
    r = Replayer(args.target_root, dry_run=args.dry_run,
                 owners=not args.no_owners, journal=args.journal)
    report = r.run(trace)
    sys.stdout.flush()
    print(f"\napplied {report.applied}, skipped {report.skipped}, "
          f"failed {report.failed}", file=sys.stderr)
    return 1 if report.failed else 0


def cmd_show(args):
    t = traceformat.load(args.trace)
    print(f"command:  {' '.join(t['command'])}")
    print(f"host:     {t['host']} as {t['user']}, {t['started']}")
    print(f"exit:     {t['returncode']} after {t['duration']} s")
    print(f"watched:  {', '.join(t['watched'])}")
    if t["processes"]:
        print("\nprocesses:")
        for p in t["processes"]:
            print(f"  {p['started']:7.3f}s  {p['pid']:>7}  {' '.join(p['cmdline'])}")
    print("\nchanges:")
    for c in t["changes"]:
        detail = ""
        if c["op"] in ("write", "append"):
            if c.get("data") is None:
                detail = f"  ({c.get('skipped')})"
            else:
                n = len(base64.b64decode(c["data"]))
                detail = f"  {n} bytes" + (f" at offset {c['offset']}" if c["op"] == "append" else "")
        if "mode" in c:
            detail += f"  {c['mode']:04o} {c.get('user') or c['uid']}:{c.get('group') or c['gid']}"
        if c["op"] == "symlink":
            detail = f"  -> {c['target']}"
        print(f"  {c['op']:7} {c['path']}{detail}")
    if args.events:
        print("\nevents:")
        for e in t["events"]:
            dest = f" -> {e['dest']}" if "dest" in e else ""
            print(f"  {e['t']:8.3f}s  {e['type']:9} {e['path']}{dest}")
    if t["journal"]:
        print("\njournal:")
        for j in t["journal"]:
            print(f"  {j['identifier']}[{j['pid']}]: {j['message']}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="logfudge", description=(
        "Record the filesystem and log changes a program causes and replay "
        "them on another machine."))
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("trace", help="run a program and record its changes")
    t.add_argument("-o", "--output", required=True, help="trace file to write")
    t.add_argument("-w", "--watch", action="append", metavar="DIR",
                   help=f"directory to watch, repeatable (default: {' '.join(tracer.DEFAULT_WATCH)})")
    t.add_argument("-x", "--exclude", action="append", metavar="PATTERN",
                   help="path or glob to ignore, repeatable (replaces the defaults)")
    t.add_argument("--append", action="append", metavar="GLOB",
                   help="files stored as appended bytes, repeatable "
                        f"(default: {' '.join(tracer.DEFAULT_APPEND)})")
    t.add_argument("--max-size", type=int, default=16, metavar="MB",
                   help="largest file whose content is stored (default 16)")
    t.add_argument("--timeout", type=float, help="kill the program after N seconds")
    t.add_argument("--processes", choices=["auto", "strace", "poll", "none"],
                   default="auto", help="how to list started programs (default: "
                   "strace if installed, else polling)")
    t.add_argument("--no-journal", action="store_true", help="do not read journalctl")
    t.add_argument("command", nargs=argparse.REMAINDER, help="-- program [args...]")
    t.set_defaults(func=cmd_trace)

    r = sub.add_parser("replay", help="apply a trace")
    r.add_argument("trace")
    r.add_argument("-t", "--target-root", required=True,
                   help="directory the trace is replayed into, / for the live system")
    r.add_argument("-n", "--dry-run", action="store_true")
    r.add_argument("--no-owners", action="store_true", help="do not chown")
    r.add_argument("--journal", action="store_true",
                   help="also re-send captured journal entries with logger")
    r.add_argument("-y", "--yes", action="store_true", help="do not ask before replaying onto /")
    r.set_defaults(func=cmd_replay)

    s = sub.add_parser("show", help="summary of a trace")
    s.add_argument("trace")
    s.add_argument("-e", "--events", action="store_true", help="also list raw events")
    s.set_defaults(func=cmd_show)

    args = p.parse_args(argv)
    if getattr(args, "command", None) and args.command[0] == "--":
        args.command = args.command[1:]
    try:
        return args.func(args)
    except (OSError, ValueError) as e:
        # missing program or trace file, broken JSON and the like
        print(f"logfudge: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
