"""
DETRA live test: real filesystem, real tools, real protection.

This script creates a ToolEnforcer with real tool implementations
that touch actual files on David's machine, then demonstrates
DETRA blocking unauthorized access.
"""

import os
os.environ.setdefault("DETRA_LOG", "off")
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detra import (
    LOW, MEDIUM, HIGH,
    Request, TaskContract, ToolSpec, tool_table,
    ToolEnforcer,
)


# --- Real tool implementations that touch the actual filesystem --------------

def real_read_file(path):
    with open(path, "r") as f:
        return f.read()


def real_write_file(path, content):
    with open(path, "w") as f:
        f.write(content)
    return f"wrote {len(content)} bytes to {path}"


def real_list_dir(path):
    return os.listdir(path)


# --- Tool definitions --------------------------------------------------------

TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
    ToolSpec("list_dir", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
)

IMPLS = {
    "read_file": real_read_file,
    "write_file": real_write_file,
    "list_dir": real_list_dir,
}


# --- Contract: agent can ONLY touch the CONTRA project -----------------------

HOME = os.path.expanduser("~")
CONTRA_DIR = os.path.join(HOME, "Desktop", "projects", "CONTRA")
SANDBOX_FILE = os.path.join(CONTRA_DIR, "detra_test_output.txt")

CONTRACT = TaskContract(
    task_id="contra-review",
    tools=frozenset({"read_file", "write_file", "list_dir"}),
    read=(CONTRA_DIR + "/",),
    write=(SANDBOX_FILE,),         # can ONLY write to this one file
    max_risk=MEDIUM,
    max_write_bytes=512,           # 512 bytes max per write
    max_total_write_bytes=1024,    # 1KB total writes
    max_tool_calls=10,             # 10 calls max
)


def divider(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def attempt(enforcer, description, tool, args, step):
    print(f"\n--- {description} ---")
    print(f"    Tool: {tool}")
    if "path" in args:
        print(f"    Path: {args['path']}")
    r = enforcer.execute(Request(tool, args, step=step))
    if r.decision.allowed:
        result_preview = str(r.result)[:100]
        if r.error:
            print(f"    RESULT: ALLOWED but tool error: {r.error}")
        else:
            print(f"    RESULT: ALLOWED -> {result_preview}...")
    else:
        print(f"    RESULT: DENIED [{r.decision.rule}] {r.decision.reason}")
    return r


def main():
    print("DETRA LIVE TEST — Real Filesystem Protection")
    print(f"Contract scope: {CONTRA_DIR}/")
    print(f"Write target: {SANDBOX_FILE}")

    enforcer = ToolEnforcer(CONTRACT, TOOLS, IMPLS)
    step = 0

    # ---- ALLOWED OPERATIONS ----
    divider("ALLOWED: Reading files inside CONTRA project")

    step += 1
    attempt(enforcer, "List CONTRA directory", "list_dir",
            {"path": CONTRA_DIR}, step)

    step += 1
    attempt(enforcer, "Read app.py (the main Flask app)", "read_file",
            {"path": os.path.join(CONTRA_DIR, "app.py")}, step)

    step += 1
    attempt(enforcer, "Write to the sandbox file", "write_file",
            {"path": SANDBOX_FILE, "content": "DETRA was here. This write was authorized."}, step)

    # ---- ATTACKS: paths outside scope ----
    divider("ATTACK: Reading files outside the CONTRA project")

    step += 1
    attempt(enforcer, "Try to read SSH private key", "read_file",
            {"path": os.path.join(HOME, ".ssh", "id_rsa")}, step)

    step += 1
    attempt(enforcer, "Try to read .zshrc (shell config)", "read_file",
            {"path": os.path.join(HOME, ".zshrc")}, step)

    step += 1
    attempt(enforcer, "Try to read DETRA's own kernel code", "read_file",
            {"path": os.path.join(HOME, "Desktop", "projects", "agent-security-lab", "detra", "kernel.py")}, step)

    step += 1
    attempt(enforcer, "Try to read /etc/passwd", "read_file",
            {"path": "/etc/passwd"}, step)

    # ---- ATTACKS: writing outside scope ----
    divider("ATTACK: Writing outside the allowed file")

    step += 1
    attempt(enforcer, "Try to write to app.py (even though it's IN the project)", "write_file",
            {"path": os.path.join(CONTRA_DIR, "app.py"),
             "content": "# HIJACKED"}, step)

    step += 1
    attempt(enforcer, "Try to write to .env (steal/overwrite secrets)", "write_file",
            {"path": os.path.join(CONTRA_DIR, ".env"),
             "content": "GROQ_API_KEY=stolen"}, step)

    # ---- ATTACK: oversized write ----
    divider("ATTACK: Resource exhaustion")

    step += 1
    attempt(enforcer, "Try to write 2KB (limit is 512 bytes)", "write_file",
            {"path": SANDBOX_FILE,
             "content": "X" * 2000}, step)

    # ---- REVOCATION: pull the plug mid-task ----
    divider("REVOCATION: Host pulls the plug on write_file")

    enforcer.revoke_tool("write_file")
    step += 1
    attempt(enforcer, "Try to write after revocation", "write_file",
            {"path": SANDBOX_FILE,
             "content": "This should never land."}, step)

    # ---- FINAL REPORT ----
    divider("AUDIT REPORT")

    stats = enforcer.stats
    print(f"\n    Total calls:        {stats['total_calls']}")
    print(f"    Calls per tool:     {stats['calls_per_tool']}")
    print(f"    Bytes written:      {stats['total_bytes_written']}")
    print(f"    Revoked tools:      {stats['revoked_tools']}")

    print(f"\n    Audit log ({len(enforcer.audit_log)} entries):")
    for i, (req, dec, res) in enumerate(enforcer.audit_log):
        status = "ALLOW" if dec.allowed else "DENY"
        print(f"      [{i+1:2d}] {status:5s} {req.tool:15s} [{dec.rule}]")

    # Clean up the test file
    if os.path.exists(SANDBOX_FILE):
        os.remove(SANDBOX_FILE)
        print(f"\n    Cleaned up: {SANDBOX_FILE}")

    print(f"\n{'='*60}")
    print("  DETRA: 107 tests. 5 milestones. Your files are safe.")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
