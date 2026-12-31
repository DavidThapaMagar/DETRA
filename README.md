<div align="center">

# 🛡️ DETRA

### Deterministic Runtime Authorization for AI Agents

*One kernel. No AI in the loop. No prompt can override it.*

<br>

[![PyPI](https://img.shields.io/pypi/v/detra-auth?color=blue&label=PyPI)](https://pypi.org/project/detra-auth/)
[![Python](https://img.shields.io/pypi/pyversions/detra-auth?label=Python)](https://pypi.org/project/detra-auth/)
[![Tests](https://img.shields.io/badge/tests-253%20passing-brightgreen)]()
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

```
pip install detra-auth
```

<br>

<img src="detra/demo.gif" alt="DETRA demo" width="800">

</div>

---

## Quick Start

```bash
pip install detra-auth

# Scan your project for sensitive files
detra scan ~/my-project

# Shield the ones that matter
detra shield .env ~/.ssh/id_rsa secrets/

# Simulate an attack to prove it works
detra test ~/my-project

# See what's protected
detra shielded
```

---

## The Problem

AI agents read files, run commands, and make API calls. A single prompt injection — hidden in a file, an email, a cloned repo — can hijack all of that access. The agent follows the injected instruction because it can't tell the difference between yours and the attacker's.

Telling the AI to "be careful" doesn't work. The same system that got tricked is supposed to catch the trick.

## The Solution

DETRA sits between the agent and every tool it touches. Before any action executes, it checks the request against a **contract** — a frozen, immutable set of rules. The contract can't be modified by the agent. No prompt can reach the kernel. It's deterministic: same inputs, same decision, every time.

```python
from detra import (
    LOW, MEDIUM, TaskContract, ToolSpec, Request,
    tool_table, ToolEnforcer,
)

# Define tools
tools = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
)

# Define the contract — what this task is allowed to do
contract = TaskContract(
    task_id="summarize-notes",
    tools=frozenset({"read_file"}),
    read=("/work/projects/myapp/",),
    exclude_read=("/work/projects/myapp/.env",),   # protect secrets
    max_risk=LOW,
    max_tool_calls=10,
)

# Wire up real tools and create the enforcer
enforcer = ToolEnforcer(contract, tools, {
    "read_file": my_read_function,
    "write_file": my_write_function,
})

# Every agent request goes through the enforcer
enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/notes.md"}))
# ✅ ALLOWED

enforcer.execute(Request("read_file", {"path": "/home/user/.ssh/id_rsa"}))
# ❌ DENIED: read not granted

enforcer.execute(Request("read_file", {"path": "/work/projects/myapp/.env"}))
# ❌ DENIED: excluded from read
```

---

## Features

| Feature | Description |
|:--------|:------------|
| **Pure Kernel** | `authorize()` is a pure function — no globals, no I/O, no model output. Same inputs = same decision. |
| **Scope Enforcement** | Read/write access by exact path or directory. Everything not granted is denied. |
| **Path Exclusions** | Grant `/work/` but block `/work/.env`. The agent reads everything except your secrets. |
| **Symlink Protection** | Paths resolved through the real filesystem. Symlinks pointing outside scope are caught. |
| **Write Size Limits** | Cap single writes (`max_write_bytes`) or cumulative total (`max_total_write_bytes`). Counted in bytes. |
| **Call Budgets** | Limit total calls (`max_tool_calls`) or per-tool (`max_calls_per_tool`). Budget exhausted = denied. |
| **Network Scope** | Hosts granted explicitly. `hosts=frozenset({"api.company.com"})` — nothing else. |
| **Runtime Revocation** | Kill any tool or path instantly. `enforcer.revoke_tool("write_file")` — immediate effect. |
| **Risk Levels** | Tools carry LOW/MEDIUM/HIGH risk. Contract sets the ceiling. HIGH tool + LOW contract = denied. |
| **Grant Expiry** | `expires_after_step=5` — after 5 calls, the contract is dead. |
| **Audit Trail** | Every call logged. `enforcer.audit_log` = full history. `enforcer.stats` = live usage. |
| **Shield** | Persistent file protection. `detra shield .env` — always blocked, regardless of contract. |
| **Scanner** | Auto-detect sensitive files. `detra scan .` finds `.env`, `.pem`, `.ssh/`, credentials. |
| **Contract Templates** | Pre-built contracts: `contracts.read_only()`, `contracts.sandbox()`, `contracts.web_only()`. |
| **CLI** | Terminal commands: `detra shield`, `detra scan`, `detra test`, `detra shielded`. |
| **Attack Simulation** | `detra test .` — simulates an AI agent attacking your shielded files. |

---

## Authorization Pipeline

```
                        Agent Request
                             │
                             ▼
                   ┌─────────────────┐
                   │  Revocation     │  tool/path killed at runtime?
                   └────────┬────────┘
                            │
                            ▼
                   ┌─────────────────┐
                   │  Budget Check   │  calls/bytes exhausted?
                   └────────┬────────┘
                            │
                            ▼
                   ┌─────────────────┐
                   │  Symlink Resolve │  where does this path really go?
                   └────────┬────────┘
                            │
                            ▼
                   ┌─────────────────┐
                   │  Pure Kernel    │  scope, exclusions, risk, size, args
                   └────────┬────────┘
                            │
                            ▼
                   ┌─────────────────┐
                   │  Execute Tool   │  run the actual function
                   └────────┬────────┘
                            │
                            ▼
                   ┌─────────────────┐
                   │  Record & Log   │  update budget, audit trail
                   └─────────────────┘
```

---

## What It Blocks

| Attack | DETRA Response |
|:-------|:---------------|
| Read `~/.ssh/id_rsa` | `DENIED` — path not in read scope |
| Read `.env` inside granted dir | `DENIED` — path in exclude_read |
| Write malware to disk | `DENIED` — path not in write scope |
| POST secrets to external server | `DENIED` — host not granted |
| Path traversal (`../../../etc/passwd`) | `DENIED` — non-canonical path |
| Symlink at allowed path → forbidden file | `DENIED` — resolved path outside scope |
| Write 10GB file to fill disk | `DENIED` — exceeds max_write_bytes |
| Infinite tool call loop | `DENIED` — call budget exhausted |
| Modify own permissions mid-task | `IMPOSSIBLE` — contract is frozen |

---

## Architecture

```
detra/
├── kernel.py      pure authorization function — zero I/O
├── paths.py       symlink resolution (I/O layer)
├── budget.py      cumulative tracking + revocation
├── enforcer.py    ties it all together, executes tools
├── shield.py      persistent file protection registry
├── scanner.py     auto-detect sensitive files
├── contracts.py   pre-built contract templates
└── cli.py         terminal commands
```

The kernel is pure. Wrappers handle I/O. The agent never touches tools directly. The enforcer is the only gate.

---

## Tests

**146 tests** covering every branch, every attack vector, every edge case.

```
test_detra_kernel.py .............. 48 tests    pure kernel, all branches
test_detra_m2_symlinks.py ........ 14 tests    real symlinks on disk
test_detra_m3_size_limits.py ..... 14 tests    write size enforcement
test_detra_m4_budgets.py ......... 12 tests    budgets and revocation
test_detra_m5_enforcer.py ........ 19 tests    full pipeline end-to-end
test_detra_exclusions.py .........  9 tests    path exclusions
test_detra_v020.py ............... 30 tests    shield, scanner, contracts, CLI
```

```bash
git clone https://github.com/DavidThapaMagar/DETRA.git
cd DETRA
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests/test_detra_*.py -v
```

---

## Background

DETRA grew out of the [Agent Security Lab](https://github.com/DavidThapaMagar/DETRA) — a five-phase research project exploring prompt injection attacks, authorization architecture, observability, and advanced threat modeling against AI agents. The lab includes a full attack library, an interactive security dashboard, and recorded attack traces.

The answer that emerged: authorization decisions belong in a separate, deterministic layer that no prompt can reach. The model does the thinking. The kernel does the enforcing. They never mix.

---

<div align="center">

**MIT License** · Built by [David Thapa](https://github.com/DavidThapaMagar) · Indiana State University

[![GitHub](https://img.shields.io/badge/GitHub-DavidThapaMagar-black?logo=github)](https://github.com/DavidThapaMagar)
[![Portfolio](https://img.shields.io/badge/Portfolio-davidthapamagar.github.io-blue)](https://davidthapamagar.github.io)

</div>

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
