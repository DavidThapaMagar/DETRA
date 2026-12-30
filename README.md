# DETRA

Deterministic Runtime Authorization for AI agents.

One kernel. No AI in the loop. No prompt can override it.

```
pip install detra-auth
```

## What It Does

AI agents read files, run commands, make API calls. A single prompt injection — hidden in a file, an email, a cloned repo — can hijack all of that access.

DETRA sits between the agent and every tool it touches. Before any action executes, DETRA checks it against a contract — a frozen set of rules that says exactly what this task is allowed to do. The contract is immutable. The agent can't modify it. No prompt can reach it.

```python
from detra import (
    LOW, MEDIUM, TaskContract, ToolSpec, Request,
    tool_table, ToolEnforcer,
)

tools = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
)

contract = TaskContract(
    task_id="summarize-notes",
    tools=frozenset({"read_file"}),
    read=("/work/projects/myapp/",),
    exclude_read=("/work/projects/myapp/.env",),
    max_risk=LOW,
    max_tool_calls=10,
)

enforcer = ToolEnforcer(contract, tools, {
    "read_file": my_read_function,
    "write_file": my_write_function,
})

result = enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/notes.md"}))
# ALLOWED

result = enforcer.execute(Request("read_file", {"path": "/home/user/.ssh/id_rsa"}))
# DENIED: read not granted

result = enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/.env"}))
# DENIED: excluded from read
```

## Features

**Pure kernel** — `authorize()` is a pure function. No globals, no I/O, no model output as input. Same inputs, same decision, every time.

**Scope enforcement** — Read and write access controlled by exact paths or directory grants. Anything not explicitly allowed is denied.

**Path exclusions** — Grant a directory but deny specific files within it. `read=("/work/",), exclude_read=("/work/.env",)` — the agent sees everything except your secrets.

**Symlink protection** — Every path is resolved through the real filesystem before the kernel checks it. A symlink at an allowed path pointing to a forbidden file is caught and denied.

**Write size limits** — Cap any single write (`max_write_bytes`) or total writes across all calls (`max_total_write_bytes`). Measured in bytes, not characters. Unicode and emoji can't sneak past.

**Call budgets** — Limit total tool calls (`max_tool_calls`) or per-tool calls (`max_calls_per_tool={"write_file": 3}`). When the budget is exhausted, every subsequent call is denied.

**Network scope** — Hosts are granted explicitly. `hosts=frozenset({"api.company.com"})` — the agent can reach that server and nothing else.

**Runtime revocation** — The host code can kill any tool or path instantly. `enforcer.revoke_tool("write_file")` — no more writes, effective immediately.

**Risk levels** — Every tool carries a risk level (LOW, MEDIUM, HIGH). The contract sets a ceiling. A HIGH-risk tool on a LOW-risk contract is denied regardless of scope.

**Expiry** — Grants can expire by step count. `expires_after_step=5` — after 5 tool calls, the contract is dead.

**Tool enforcer** — One call does everything: authorize, resolve symlinks, check budgets, execute the tool, record usage, log the decision. `enforcer.execute(request)` — that's the entire API.

**Audit trail** — Every call (allowed or denied) is logged. `enforcer.audit_log` gives you the full history. `enforcer.stats` gives you live usage numbers.

## Authorization Pipeline

```
Agent Request
     |
     v
Revocation Check --- tool/path killed at runtime?
     |
     v
Budget Check ------- calls/bytes exhausted?
     |
     v
Symlink Resolution - does this path really go where it says?
     |
     v
Pure Kernel -------- scope, exclusions, risk, size, expiry, args
     |
     v
Execute Tool ------- run the actual function
     |
     v
Record & Log ------- update budget, write audit trail
```

## What It Blocks

| Attack | How DETRA stops it |
|---|---|
| Read SSH keys, .env, credentials | Path not in read scope → DENIED |
| Write malware to disk | Path not in write scope → DENIED |
| Exfiltrate data to external server | Host not granted → DENIED |
| Path traversal (../) | Non-canonical path → DENIED |
| Symlink to forbidden file | Resolved path outside scope → DENIED |
| Dump 10GB file to fill disk | Write exceeds max_write_bytes → DENIED |
| Infinite tool call loop | Call budget exhausted → DENIED |
| Read secrets inside granted dir | Path in exclude_read → DENIED |
| Escalate permissions mid-task | Contract is frozen, immutable → impossible |

## Tests

116 tests covering every branch, every attack vector, every edge case.

```
tests/
    test_detra_kernel.py         # 48 tests — pure kernel, every branch
    test_detra_m2_symlinks.py    # 14 tests — real symlinks on disk
    test_detra_m3_size_limits.py # 14 tests — write size enforcement
    test_detra_m4_budgets.py     # 12 tests — budgets and revocation
    test_detra_m5_enforcer.py    # 19 tests — full pipeline end-to-end
    test_detra_exclusions.py     #  9 tests — path exclusions
```

```bash
git clone https://github.com/DavidThapaMagar/DETRA.git
cd DETRA
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests/test_detra_*.py -v
```

## Architecture

```
detra/
    kernel.py    — pure authorization function, zero I/O
    paths.py     — symlink resolution (I/O layer)
    budget.py    — cumulative tracking and revocation
    enforcer.py  — ties it all together, executes tools
```

The kernel is pure. Wrappers handle I/O. The agent never touches the tools directly. The enforcer is the only gate.

## Background

This project grew out of the Agent Security Lab — a five-phase research project exploring prompt injection attacks, authorization architecture, observability, and advanced threat modeling against AI agents. The lab includes a full attack library, an interactive security dashboard, and recorded attack traces.

DETRA is the answer that emerged from that research: authorization decisions belong in a separate, deterministic layer that no prompt can reach. The model does the thinking. The kernel does the enforcing. They never mix.

## License

MIT

## Author

David Thapa — Computer Science, Indiana State University
GitHub: [DavidThapaMagar](https://github.com/DavidThapaMagar)
