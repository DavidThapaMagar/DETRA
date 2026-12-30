# DETRA — Deterministic Runtime Authorization

A firewall for AI agents. One pure function decides what an agent can do — no AI in the loop, no prompt can override it.

## Install

```bash
pip install detra-auth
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

## What It Blocks

- **Scope violations** — reading/writing files outside granted paths
- **Credential theft** — SSH keys, .env files, API tokens
- **Path traversal** — `../` tricks to escape scope
- **Symlink attacks** — symlinks pointing allowed paths to forbidden files
- **Resource exhaustion** — oversized writes, too many calls
- **Network exfiltration** — requests to unauthorized hosts
- **Privilege escalation** — agent can't modify its own contract
- **Path exclusions** — grant a directory, deny specific sensitive files

## Architecture

```
Agent Request
     |
     v
[Revocation Check] -- tool/path killed at runtime?
     |
     v
[Budget Check] ------- calls/bytes exhausted?
     |
     v
[Symlink Resolution] - does this path go somewhere else?
     |
     v
[Pure Kernel] -------- scope, risk, size, exclusions, expiry
     |
     v
[Execute Tool] ------- run the actual function
     |
     v
[Record & Log] ------- update budget, audit trail
```

The kernel is a **pure function**: no globals, no I/O, no model output as input. Same inputs always produce the same decision. No prompt can reach it.

## 116 Tests

Every branch, every attack vector, every edge case.

```bash
git clone https://github.com/DavidThapaMagar/LLM-403.git
cd LLM-403
python -m pytest tests/test_detra_*.py -v
```

## License

MIT

## Author

David Thapa — Indiana State University
GitHub: [DavidThapaMagar](https://github.com/DavidThapaMagar)
