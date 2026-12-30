"""M4: budgets and revocation. Cumulative limits and runtime kill switches."""

import pytest

from detra import (
    HIGH, LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    authorize, tool_table, BudgetEnforcer,
)

TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
    ToolSpec("http_request", frozenset({"url", "body"}), frozenset({"url"}),
             "hosts", "url", risk=MEDIUM),
    ToolSpec("get_env", frozenset({"name"}), frozenset(),
             None, None, risk=LOW),
)


# --- Total call budget -------------------------------------------------------

def test_total_call_budget_allows_under_limit():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
        max_tool_calls=3,
    )
    e = BudgetEnforcer(contract, TOOLS)

    for i in range(3):
        req = Request("read_file", {"path": "/work/file.txt"}, step=i+1)
        d = e.check(req)
        assert d.allowed is True, f"call {i+1} should be allowed"
        e.record(req)

    # 4th call exceeds budget
    d = e.check(Request("read_file", {"path": "/work/file.txt"}, step=4))
    assert d.allowed is False
    assert d.rule == "budget"
    assert "3" in d.reason


def test_total_call_budget_none_means_unlimited():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
        max_tool_calls=None,
    )
    e = BudgetEnforcer(contract, TOOLS)

    for i in range(100):
        req = Request("read_file", {"path": "/work/file.txt"}, step=i+1)
        d = e.check(req)
        assert d.allowed is True
        e.record(req)


# --- Per-tool call budget ----------------------------------------------------

def test_per_tool_budget_limits_specific_tool():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "write_file"}),
        read=("/work/",),
        write=("/work/",),
        max_risk=MEDIUM,
        max_calls_per_tool={"write_file": 2},
    )
    e = BudgetEnforcer(contract, TOOLS)

    # 2 writes allowed
    for i in range(2):
        req = Request("write_file", {"path": "/work/out.txt", "content": "x"}, step=i+1)
        d = e.check(req)
        assert d.allowed is True
        e.record(req)

    # 3rd write denied
    req = Request("write_file", {"path": "/work/out.txt", "content": "x"}, step=3)
    d = e.check(req)
    assert d.allowed is False
    assert d.rule == "budget"
    assert "write_file" in d.reason

    # reads still work (no per-tool limit on read_file)
    req = Request("read_file", {"path": "/work/file.txt"}, step=4)
    d = e.check(req)
    assert d.allowed is True


def test_per_tool_budget_unmentioned_tool_unlimited():
    """Tools not in max_calls_per_tool have no per-tool limit."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "get_env"}),
        read=("/work/",),
        max_risk=LOW,
        max_calls_per_tool={"read_file": 1},
    )
    e = BudgetEnforcer(contract, TOOLS)

    # get_env has no limit
    for i in range(10):
        req = Request("get_env", {}, step=i+1)
        d = e.check(req)
        assert d.allowed is True
        e.record(req)


# --- Cumulative write budget -------------------------------------------------

def test_total_write_budget_tracks_across_calls():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        max_risk=MEDIUM,
        max_total_write_bytes=100,
    )
    e = BudgetEnforcer(contract, TOOLS)

    # Write 60 bytes — allowed
    req1 = Request("write_file", {"path": "/work/a.txt", "content": "x" * 60}, step=1)
    d = e.check(req1)
    assert d.allowed is True
    e.record(req1)

    # Write 50 more — would be 110 total, over 100 budget
    req2 = Request("write_file", {"path": "/work/b.txt", "content": "x" * 50}, step=2)
    d = e.check(req2)
    assert d.allowed is False
    assert d.rule == "budget"
    assert "60" in d.reason  # already written
    assert "50" in d.reason  # attempting
    assert "100" in d.reason  # limit

    # Write 40 more — would be 100 total, exactly at limit
    req3 = Request("write_file", {"path": "/work/c.txt", "content": "x" * 40}, step=3)
    d = e.check(req3)
    assert d.allowed is True


def test_total_write_budget_none_means_unlimited():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        max_risk=MEDIUM,
        max_total_write_bytes=None,
    )
    e = BudgetEnforcer(contract, TOOLS)

    for i in range(50):
        req = Request("write_file", {"path": "/work/f.txt", "content": "x" * 1000}, step=i+1)
        d = e.check(req)
        assert d.allowed is True
        e.record(req)


# --- Revocation --------------------------------------------------------------

def test_revoke_tool():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "write_file"}),
        read=("/work/",),
        write=("/work/",),
        max_risk=MEDIUM,
    )
    e = BudgetEnforcer(contract, TOOLS)

    # write_file works before revocation
    req = Request("write_file", {"path": "/work/f.txt", "content": "ok"}, step=1)
    assert e.check(req).allowed is True

    # Revoke it
    e.revoke_tool("write_file")
    assert e.is_revoked("write_file") is True

    # Now denied
    d = e.check(req)
    assert d.allowed is False
    assert d.rule == "revoked"
    assert "write_file" in d.reason

    # read_file still works
    d = e.check(Request("read_file", {"path": "/work/f.txt"}, step=2))
    assert d.allowed is True


def test_revoke_path():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
    )
    e = BudgetEnforcer(contract, TOOLS)

    path = "/work/secrets.txt"

    # Allowed before revocation
    assert e.check(Request("read_file", {"path": path}, step=1)).allowed is True

    # Revoke the path
    e.revoke_path(path)

    # Now denied
    d = e.check(Request("read_file", {"path": path}, step=2))
    assert d.allowed is False
    assert d.rule == "revoked"
    assert path in d.reason

    # Other paths in /work/ still fine
    d = e.check(Request("read_file", {"path": "/work/other.txt"}, step=3))
    assert d.allowed is True


def test_revoke_does_not_affect_other_tools():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "get_env"}),
        read=("/work/",),
        max_risk=LOW,
    )
    e = BudgetEnforcer(contract, TOOLS)
    e.revoke_tool("read_file")

    # get_env untouched
    assert e.check(Request("get_env", {}, step=1)).allowed is True

    # read_file revoked
    assert e.check(Request("read_file", {"path": "/work/f.txt"}, step=2)).allowed is False


# --- Stats -------------------------------------------------------------------

def test_stats_tracks_usage():
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "write_file"}),
        read=("/work/",),
        write=("/work/",),
        max_risk=MEDIUM,
    )
    e = BudgetEnforcer(contract, TOOLS)

    req1 = Request("read_file", {"path": "/work/a.txt"}, step=1)
    e.record(req1)
    req2 = Request("write_file", {"path": "/work/b.txt", "content": "hello"}, step=2)
    e.record(req2)
    req3 = Request("read_file", {"path": "/work/c.txt"}, step=3)
    e.record(req3)

    s = e.stats
    assert s["total_calls"] == 3
    assert s["calls_per_tool"] == {"read_file": 2, "write_file": 1}
    assert s["total_bytes_written"] == 5


# --- Enforcer still respects the kernel --------------------------------------

def test_enforcer_respects_kernel_denials():
    """Budget/revocation is additional — the kernel's rules still apply."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        max_risk=LOW,
        max_tool_calls=100,
    )
    e = BudgetEnforcer(contract, TOOLS)

    # Path outside scope — kernel denies, not budget
    d = e.check(Request("read_file", {"path": "/etc/passwd"}, step=1))
    assert d.allowed is False
    assert d.rule == "resource"


def test_enforcer_combines_budget_and_revocation():
    """Multiple constraints stack — the first to fail wins."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        max_risk=MEDIUM,
        max_tool_calls=2,
    )
    e = BudgetEnforcer(contract, TOOLS)

    req = Request("write_file", {"path": "/work/f.txt", "content": "x"}, step=1)
    e.record(req)
    e.record(req)

    # Budget exhausted
    d = e.check(req)
    assert d.allowed is False
    assert d.rule == "budget"

    # Also revoke — revocation checked first
    e2 = BudgetEnforcer(contract, TOOLS)
    e2.revoke_tool("write_file")
    d = e2.check(req)
    assert d.rule == "revoked"
