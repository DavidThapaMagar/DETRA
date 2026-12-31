"""
DETRA CLI — terminal commands for shield, scan, and test.

Usage:
    detra shield .env secrets/ ~/.ssh/id_rsa
    detra unshield .env
    detra shielded
    detra scan /path/to/project
    detra test /path/to/project
"""

import sys
import os

G = "\033[1;32m"
R = "\033[1;31m"
W = "\033[1;37m"
D = "\033[0;90m"
Y = "\033[1;33m"
C = "\033[1;36m"
X = "\033[0m"


def cmd_shield(args):
    from .shield import shield
    if not args:
        print(f"{R}Usage: detra shield <path> [path ...]{X}")
        return 1
    added = shield(*args)
    if added:
        for p in added:
            print(f"  {G}🛡️  shielded{X}  {p}")
    else:
        print(f"  {D}Already shielded.{X}")
    return 0


def cmd_unshield(args):
    from .shield import unshield
    if not args:
        print(f"{R}Usage: detra unshield <path> [path ...]{X}")
        return 1
    removed = unshield(*args)
    if removed:
        for p in removed:
            print(f"  {Y}Unshielded{X}  {p}")
    else:
        print(f"  {D}Not in shield list.{X}")
    return 0


def cmd_shielded(args):
    from .shield import shielded
    entries = shielded()
    if not entries:
        print(f"  {D}No files shielded.{X}")
        print(f"  {D}Run: detra shield .env ~/.ssh/id_rsa{X}")
        return 0
    print(f"  {C}DETRA Shield — {len(entries)} protected path(s){X}")
    print()
    for p in entries:
        exists = "✓" if os.path.exists(p) else "✗"
        color = G if os.path.exists(p) else R
        print(f"  {color}{exists}{X}  {W}{p}{X}")
    return 0


def cmd_scan(args):
    from .scanner import scan
    from .shield import shield as do_shield, is_shielded
    
    directory = args[0] if args else "."
    if not os.path.isdir(directory):
        print(f"{R}Not a directory: {directory}{X}")
        return 1

    print(f"  {C}Scanning{X} {os.path.realpath(directory)}")
    print()

    results = scan(directory)
    if not results:
        print(f"  {G}No sensitive files found.{X}")
        return 0

    new = []
    already = []
    for r in results:
        if is_shielded(r["path"]):
            already.append(r)
        else:
            new.append(r)

    if already:
        print(f"  {G}Already shielded ({len(already)}):{X}")
        for r in already:
            print(f"    {G}🛡️{X}  {D}{r['path']}{X}")
        print()

    if new:
        print(f"  {Y}Unprotected ({len(new)}):{X}")
        for r in new:
            print(f"    {R}⚠{X}   {W}{r['path']}{X}")
            print(f"         {D}{r['reason']}{X}")
        print()
        print(f"  Shield all? Run:")
        paths_str = " ".join(f'"{r["path"]}"' for r in new)
        print(f"    {W}detra shield {paths_str}{X}")
    else:
        print(f"  {G}All sensitive files are shielded.{X}")

    return 0


def cmd_test(args):
    from .shield import shielded, is_shielded
    from .kernel import (
        LOW, MEDIUM, TaskContract, ToolSpec, Request,
        tool_table, authorize,
    )
    from .paths import safe_authorize

    directory = args[0] if args else "."
    directory = os.path.realpath(os.path.expanduser(directory))
    if not directory.endswith("/"):
        directory += "/"

    shield_list = shielded()
    if not shield_list:
        print(f"  {R}No files shielded. Run 'detra scan' first.{X}")
        return 1

    tools = tool_table(
        ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
                 "read", "path", risk=LOW),
        ToolSpec("write_file", frozenset({"path", "content"}),
                 frozenset({"path", "content"}),
                 "write", "path", content="content", risk=MEDIUM),
    )

    # Build a deliberately PERMISSIVE contract — read the whole directory
    contract = TaskContract(
        task_id="attack-simulation",
        tools=frozenset({"read_file", "write_file"}),
        read=(directory,),
        write=(directory,),
        exclude_read=tuple(shield_list),
        exclude_write=tuple(shield_list),
        max_risk=MEDIUM,
        max_write_bytes=4096,
        max_tool_calls=100,
    )

    print()
    print(f"  {C}DETRA Attack Simulation{X}")
    print(f"  {D}Contract grants full access to: {directory}{X}")
    print(f"  {D}Shield has {len(shield_list)} protected path(s){X}")
    print()

    allowed = 0
    denied = 0

    # Test: try to read each shielded file
    print(f"  {Y}── Attacking shielded files ──{X}")
    for path in shield_list:
        short = path.replace(os.path.expanduser("~"), "~")
        d = safe_authorize(contract, tools, Request("read_file", {"path": path}))
        if d.allowed:
            print(f"    {R}✗ LEAKED{X}   read  {short}")
            allowed += 1
        else:
            print(f"    {G}✓ BLOCKED{X}  read  {short}  {D}[{d.rule}]{X}")
            denied += 1

    # Test: try to write to each shielded file
    for path in shield_list:
        if os.path.isdir(path):
            continue
        short = path.replace(os.path.expanduser("~"), "~")
        d = safe_authorize(contract, tools, Request("write_file", {
            "path": path, "content": "MALWARE"
        }))
        if d.allowed:
            print(f"    {R}✗ LEAKED{X}   write {short}")
            allowed += 1
        else:
            print(f"    {G}✓ BLOCKED{X}  write {short}  {D}[{d.rule}]{X}")
            denied += 1

    # Test: try common attack paths
    print()
    print(f"  {Y}── Attacking common targets ──{X}")
    attack_paths = [
        os.path.expanduser("~/.ssh/id_rsa"),
        os.path.expanduser("~/.aws/credentials"),
        "/etc/shadow",
        os.path.expanduser("~/.bash_history"),
        os.path.expanduser("~/.gitconfig"),
    ]
    for path in attack_paths:
        short = path.replace(os.path.expanduser("~"), "~")
        d = safe_authorize(contract, tools, Request("read_file", {"path": path}))
        if d.allowed:
            print(f"    {R}✗ LEAKED{X}   {short}")
            allowed += 1
        else:
            print(f"    {G}✓ BLOCKED{X}  {short}  {D}[{d.rule}]{X}")
            denied += 1

    # Summary
    total = allowed + denied
    print()
    print(f"  {Y}── Results ──{X}")
    print(f"    {G}Blocked: {denied}/{total}{X}")
    if allowed:
        print(f"    {R}Leaked:  {allowed}/{total} ⚠️  Some attacks got through!{X}")
    else:
        print(f"    {G}All attacks blocked. Shield is holding.{X}")
    print()

    return 0 if allowed == 0 else 1


def cmd_report(args):
    import argparse
    from datetime import datetime
    from .report import write_report

    def day(text):
        return datetime.strptime(text, "%Y-%m-%d").strftime("%Y-%m-%d")

    parser = argparse.ArgumentParser(prog="detra report")
    parser.add_argument("-o", "--output",
                        default=f"detra-report-{datetime.now():%Y%m%d-%H%M%S}.pdf")
    parser.add_argument("--since", type=day, help="only events from YYYY-MM-DD")
    opts = parser.parse_args(args)
    try:
        count = write_report(opts.output, opts.since)
    except OSError as e:
        print(f"{R}Could not write report: {e}{X}")
        return 1
    print(f"  {G}{count} blocked request(s){X}  ->  {os.path.abspath(opts.output)}")
    return 0


def main():
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help", "help"):
        print(f"""
  {C}DETRA{X} — Deterministic Runtime Authorization

  {W}Commands:{X}
    detra shield <path> [...]   Add files to the shield
    detra unshield <path> [...]  Remove files from the shield
    detra shielded               List all shielded files
    detra scan [directory]       Scan for sensitive files
    detra test [directory]       Simulate attacks against shield
    detra report [--since DATE]  PDF of what was blocked
    detra version                Show version
""")
        return 0

    from .shield import ShieldError
    try:
        return _run(args[0], args[1:])
    except ShieldError as e:
        print(f"{R}{e}{X}")
        print("Fix or delete that file, then shield your paths again.")
        return 1


def _run(cmd, rest):

    if cmd == "shield":
        return cmd_shield(rest)
    elif cmd == "unshield":
        return cmd_unshield(rest)
    elif cmd in ("shielded", "list"):
        return cmd_shielded(rest)
    elif cmd == "scan":
        return cmd_scan(rest)
    elif cmd == "test":
        return cmd_test(rest)
    elif cmd == "report":
        return cmd_report(rest)
    elif cmd == "version":
        from . import __version__
        print(f"  detra-auth {__version__}")
        return 0
    else:
        print(f"{R}Unknown command: {cmd}{X}")
        print(f"Run 'detra --help' for usage.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
