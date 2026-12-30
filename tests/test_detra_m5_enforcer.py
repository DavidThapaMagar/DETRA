"""M5: tool enforcer. End-to-end tests: authorize, execute, record, audit."""

import pytest

from detra import (
    HIGH, LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    tool_table, ToolEnforcer, ExecutionResult,
)


# --- Fake tool implementations (simulate real tools) -------------------------

def fake_read_file(path):
    """Simulates reading a file."""
    return f"contents of {path}"


def fake_write_file(path, content):
    """Simulates writing a file."""
    return f"wrote {len(content)} chars to {path}"


def fake_get_env(name="HOME"):
    """Simulates reading an env var."""
    return f"/home/agent"


def fake_http_request(url, body=""):
    """Simulates an HTTP request."""
    return f"200 OK from {url}"


def exploding_tool(path):
    """A tool that always crashes."""
    raise RuntimeError("disk on fire")


TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
    ToolSpec("get_env", frozenset({"name"}), frozenset(),
             None, None, risk=LOW),
    ToolSpec("http_request", frozenset({"url", "body"}), frozenset({"url"}),
             "hosts", "url", risk=MEDIUM),
    ToolSpec("explode", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
)

IMPLS = {
    "read_file": fake_read_file,
    "write_file": fake_write_file,
    "get_env": fake_get_env,
    "http_request": fake_http_request,
    "explode": exploding_tool,
}

CONTRACT = TaskContract(
    task_id="test-task",
    tools=frozenset({"read_file", "write_file", "get_env", "http_request", "explode"}),
    read=("/work/",),
    write=("/work/",),
    hosts=frozenset({"api.example.com"}),
    max_risk=MEDIUM,
    max_write_bytes=1024,
    max_tool_calls=10,
)


def make_enforcer(contract=CONTRACT):
    return ToolEnforcer(contract, TOOLS, IMPLS)


# --- Basic execution ---------------------------------------------------------

def test_execute_allowed_read():
    e = make_enforcer()
    r = e.execute(Request("read_file", {"path": "/work/sales.csv"}, step=1))
    assert r.decision.allowed is True
    assert r.result == "contents of /work/sales.csv"
    assert r.error is None


def test_execute_allowed_write():
    e = make_enforcer()
    r = e.execute(Request("write_file", {"path": "/work/out.txt", "content": "hello"}, step=1))
    assert r.decision.allowed is True
    assert r.result == "wrote 5 chars to /work/out.txt"


def test_execute_allowed_no_scope_tool():
    e = make_enforcer()
    r = e.execute(Request("get_env", {}, step=1))
    assert r.decision.allowed is True


def test_execute_allowed_http():
    e = make_enforcer()
    r = e.execute(Request("http_request", {"url": "https://api.example.com/data"}, step=1))
    assert r.decision.allowed is True
    assert "200 OK" in r.result


# --- Denied by kernel --------------------------------------------------------

def test_execute_denied_path_outside_scope():
    e = make_enforcer()
    r = e.execute(Request("read_file", {"path": "/etc/passwd"}, step=1))
    assert r.decision.allowed is False
    assert r.result is None
    assert r.decision.rule == "resource"


def test_execute_denied_host_not_granted():
    e = make_enforcer()
    r = e.execute(Request("http_request", {"url": "https://evil.com/steal"}, step=1))
    assert r.decision.allowed is False
    assert r.decision.rule == "resource"


def test_execute_denied_tool_not_granted():
    limited = TaskContract(
        task_id="t",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
    )
    e = ToolEnforcer(limited, TOOLS, IMPLS)
    r = e.execute(Request("write_file", {"path": "/work/f.txt", "content": "x"}, step=1))
    assert r.decision.allowed is False
    assert r.decision.rule == "tool"


def test_execute_denied_write_too_large():
    e = make_enforcer()
    big = "x" * 2000
    r = e.execute(Request("write_file", {"path": "/work/f.txt", "content": big}, step=1))
    assert r.decision.allowed is False
    assert r.decision.rule == "size"


# --- Symlink resolution (M2 integration) ------------------------------------

def test_execute_blocks_symlink_attack(tmp_path):
    """Full pipeline: symlink at allowed path -> forbidden target."""
    work = tmp_path / "work"
    work.mkdir()
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "key.pem").write_text("PRIVATE KEY")
    (work / "readme.txt").symlink_to(secrets / "key.pem")

    contract = TaskContract(
        task_id="t",
        tools=frozenset({"read_file"}),
        read=(str(work) + "/",),
        max_risk=LOW,
    )
    e = ToolEnforcer(contract, TOOLS, IMPLS)
    r = e.execute(Request("read_file", {"path": str(work / "readme.txt")}, step=1))
    assert r.decision.allowed is False
    assert r.decision.rule == "symlink"


def test_execute_allows_symlink_within_scope(tmp_path):
    """Symlink that stays within the granted scope is fine."""
    work = tmp_path / "work"
    work.mkdir()
    (work / "real.txt").write_text("data")
    (work / "alias.txt").symlink_to(work / "real.txt")

    contract = TaskContract(
        task_id="t",
        tools=frozenset({"read_file"}),
        read=(str(work) + "/",),
        max_risk=LOW,
    )
    e = ToolEnforcer(contract, TOOLS, IMPLS)
    r = e.execute(Request("read_file", {"path": str(work / "alias.txt")}, step=1))
    assert r.decision.allowed is True


# --- Budget enforcement (M4 integration) -------------------------------------

def test_execute_respects_total_call_budget():
    limited = TaskContract(
        task_id="t",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
        max_tool_calls=3,
    )
    e = ToolEnforcer(limited, TOOLS, IMPLS)

    for i in range(3):
        r = e.execute(Request("read_file", {"path": "/work/f.txt"}, step=i+1))
        assert r.decision.allowed is True

    r = e.execute(Request("read_file", {"path": "/work/f.txt"}, step=4))
    assert r.decision.allowed is False
    assert r.decision.rule == "budget"


def test_execute_respects_cumulative_write_budget():
    limited = TaskContract(
        task_id="t",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        max_risk=MEDIUM,
        max_total_write_bytes=100,
    )
    e = ToolEnforcer(limited, TOOLS, IMPLS)

    r = e.execute(Request("write_file", {"path": "/work/a.txt", "content": "x" * 60}, step=1))
    assert r.decision.allowed is True

    r = e.execute(Request("write_file", {"path": "/work/b.txt", "content": "x" * 50}, step=2))
    assert r.decision.allowed is False
    assert r.decision.rule == "budget"


# --- Revocation (M4 integration) --------------------------------------------

def test_execute_respects_tool_revocation():
    e = make_enforcer()

    r = e.execute(Request("read_file", {"path": "/work/f.txt"}, step=1))
    assert r.decision.allowed is True

    e.revoke_tool("read_file")

    r = e.execute(Request("read_file", {"path": "/work/f.txt"}, step=2))
    assert r.decision.allowed is False
    assert r.decision.rule == "revoked"


def test_execute_respects_path_revocation():
    e = make_enforcer()

    e.revoke_path("/work/secrets.txt")

    r = e.execute(Request("read_file", {"path": "/work/secrets.txt"}, step=1))
    assert r.decision.allowed is False
    assert r.decision.rule == "revoked"

    # Other paths still fine
    r = e.execute(Request("read_file", {"path": "/work/public.txt"}, step=2))
    assert r.decision.allowed is True


# --- Tool crashes ------------------------------------------------------------

def test_execute_handles_tool_crash():
    """If a tool throws, the enforcer catches it and reports the error."""
    e = make_enforcer()
    r = e.execute(Request("explode", {"path": "/work/bomb.txt"}, step=1))
    assert r.decision.allowed is True  # was authorized
    assert r.result is None
    assert r.error is not None
    assert "disk on fire" in r.error


def test_tool_crash_still_counted_in_budget():
    """A crashed tool still counts against the call budget."""
    limited = TaskContract(
        task_id="t",
        tools=frozenset({"explode"}),
        read=("/work/",),
        max_risk=LOW,
        max_tool_calls=1,
    )
    e = ToolEnforcer(limited, TOOLS, IMPLS)

    r = e.execute(Request("explode", {"path": "/work/x.txt"}, step=1))
    assert r.error is not None  # crashed

    # Budget consumed even though tool crashed
    r = e.execute(Request("explode", {"path": "/work/x.txt"}, step=2))
    assert r.decision.allowed is False
    assert r.decision.rule == "budget"


# --- Authorization-only mode -------------------------------------------------

def test_auth_only_mode_no_implementations():
    """Without implementations, enforcer does auth + record but no execution."""
    e = ToolEnforcer(CONTRACT, TOOLS)  # no implementations
    r = e.execute(Request("read_file", {"path": "/work/f.txt"}, step=1))
    assert r.decision.allowed is True
    assert "no implementation" in r.decision.reason
    assert r.result is None


# --- Audit log ---------------------------------------------------------------

def test_audit_log_records_everything():
    e = make_enforcer()

    # Allowed call
    e.execute(Request("read_file", {"path": "/work/f.txt"}, step=1))
    # Denied call
    e.execute(Request("read_file", {"path": "/etc/passwd"}, step=2))

    log = e.audit_log
    assert len(log) == 2

    req1, dec1, res1 = log[0]
    assert dec1.allowed is True
    assert res1 == "contents of /work/f.txt"

    req2, dec2, res2 = log[1]
    assert dec2.allowed is False
    assert res2 is None


def test_stats_updated_after_execution():
    e = make_enforcer()
    e.execute(Request("read_file", {"path": "/work/a.txt"}, step=1))
    e.execute(Request("write_file", {"path": "/work/b.txt", "content": "hello"}, step=2))

    s = e.stats
    assert s["total_calls"] == 2
    assert s["calls_per_tool"]["read_file"] == 1
    assert s["calls_per_tool"]["write_file"] == 1
    assert s["total_bytes_written"] == 5
