# DETRA — Deterministic Runtime Authorization

A firewall for AI agents. One pure function decides what an agent can do — no AI in the loop, no prompt can override it.

## Install

```bash
pip install detra-auth
```

## Quick Start

```bash
# Scan your project for sensitive files
detra scan ~/my-project

# Shield the ones that matter
detra shield .env ~/.ssh/id_rsa secrets/

# Simulate an attack to prove it works
detra test ~/my-project

# See what's protected
detra shielded
```

## The Problem

AI agents read files, run commands, browse the web, and make API calls. A single prompt injection — hidden in a file, an email, a cloned repo — can hijack all of that access. The agent can't tell the difference between your instructions and an attacker's.

Telling the AI "be careful" doesn't work. The same system that got tricked is supposed to catch the trick.

## The Solution

DETRA sits between the agent and every tool it touches. Before any action executes, DETRA checks it against a **contract** — a frozen, immutable set of rules that says exactly what this task is allowed to do.

```python
from detra import (
    LOW, MEDIUM, TaskContract, ToolSpec, Request,
    tool_table, ToolEnforcer,
)

# Define what tools exist
tools = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
)

# Define what this task is allowed to do
contract = TaskContract(
    task_id="summarize-notes",
    tools=frozenset({"read_file"}),
    read=("/work/projects/myapp/",),
    exclude_read=("/work/projects/myapp/.env",),
    max_risk=LOW,
    max_tool_calls=10,
)

# Wire up real tool functions
enforcer = ToolEnforcer(contract, tools, {
    "read_file": my_read_function,
    "write_file": my_write_function,
})

# Agent's request goes through the enforcer
result = enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/notes.md"}))
# -> allowed

result = enforcer.execute(Request("read_file", {"path": "/home/user/.ssh/id_rsa"}))
# -> DENIED: read not granted

result = enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/.env"}))
# -> DENIED: excluded from read
```

## Features

- **Pure Kernel** — `authorize()` is a pure function. No globals, no I/O, no model output. Same inputs = same decision.
- **Scope Enforcement** — Read/write access by exact path or directory. Everything not granted is denied.
- **Path Exclusions** — Grant `/work/` but block `/work/.env`. The agent reads everything except your secrets.
- **Symlink Protection** — Paths resolved through the real filesystem. Symlinks pointing outside scope are caught.
- **Write Size Limits** — Cap single writes or cumulative total. Counted in bytes, not characters.
- **Call Budgets** — Limit total calls or per-tool. Budget exhausted = denied.
- **Network Scope** — Hosts granted explicitly. Nothing else.
- **Runtime Revocation** — Kill any tool or path instantly. Immediate effect.
- **Risk Levels** — Tools carry LOW/MEDIUM/HIGH risk. Contract sets the ceiling.
- **Grant Expiry** — After N calls, the contract is dead.
- **Audit Trail** — Every call logged with full history and live stats.
- **Shield** — Persistent file protection. `detra shield .env` — always blocked, regardless of contract.
- **Scanner** — Auto-detect sensitive files. Finds `.env`, `.pem`, `.ssh/`, credentials, tokens.
- **Contract Templates** — Pre-built: `contracts.read_only()`, `contracts.sandbox()`, `contracts.web_only()`.
- **CLI** — Terminal commands: `detra shield`, `detra scan`, `detra test`, `detra shielded`.
- **Attack Simulation** — `detra test .` simulates an AI agent attacking your shielded files.

## What It Blocks

- **Scope violations** — reading/writing files outside granted paths
- **Credential theft** — SSH keys, .env files, API tokens
- **Path traversal** — `../` tricks to escape scope
- **Symlink attacks** — symlinks pointing allowed paths to forbidden files
- **Resource exhaustion** — oversized writes, too many calls
- **Network exfiltration** — requests to unauthorized hosts
- **Privilege escalation** — agent can't modify its own contract
- **Path exclusions** — grant a directory, deny specific sensitive files

## 146 Tests

Every branch, every attack vector, every edge case.

```bash
git clone https://github.com/DavidThapaMagar/DETRA.git
cd DETRA
python -m pytest tests/test_detra_*.py -v
```

## License

MIT

## Author

David Thapa — Indiana State University
GitHub: [DavidThapaMagar](https://github.com/DavidThapaMagar)

## New in 0.2.2

- **Protection report:** `detra report` (optionally `--since YYYY-MM-DD` or `-o file.pdf`) writes a timestamped PDF of everything `ToolEnforcer` blocked. Events are stored in `~/.detra/events.jsonl`; set `DETRA_LOG=off` to disable.
- **Security fix:** `ToolEnforcer` now enforces the shield for hand-built contracts too. In 0.2.1 and earlier only contracts built with `detra.contracts` applied it. Upgrade if you use the shield.

## 0.2.3

- **Security fix:** a damaged shield file is now an error and `ToolEnforcer` refuses file access. Before, it was read as an empty list, silently removing all protection.

## 0.3.0: recipient rules

Control who an agent can send things to. Mark the arguments that name recipients, then list who is approved, exactly or by domain.

```python
from detra import LOW, Request, TaskContract, ToolEnforcer, ToolSpec, tool_table

tools = tool_table(ToolSpec(
    "send_email", frozenset({"to", "cc", "body"}), frozenset({"to"}),
    risk=LOW, destinations=frozenset({"to", "cc"})))

contract = TaskContract(
    "mail", tools=frozenset({"send_email"}),
    recipients=frozenset({"prof@isu.edu", "@ycdm.com"}))

def ask_me(request, unknown):
    return input(f"Send to {unknown}? [y/N] ") == "y"

enforcer = ToolEnforcer(contract, tools,
                        {"send_email": lambda **kw: print("sent", kw)},
                        approve=ask_me)
enforcer.execute(Request("send_email", {"to": "stranger@example.com"}))
```

- Unlisted recipients are blocked, or put to `approve`. Only `True` allows it, for that one request.
- `approve` must ask a person, never the agent.
- Only arguments named in `destinations` are checked, so list every one (including `bcc`).
