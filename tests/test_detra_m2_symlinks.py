"""M2: symlink-safe path resolution. Every symlink attack vector has a test."""

import os
import dataclasses

import pytest

from detra import (
    HIGH, LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    authorize, tool_table, resolve_path, safe_authorize,
)

TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}), "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}), "write", "path", content="content", risk=MEDIUM),
    ToolSpec("get_env", frozenset({"name"}), frozenset(), None, None, risk=MEDIUM),
)


@pytest.fixture
def sandbox(tmp_path):
    """
    Build a real directory tree with symlinks for testing.

    Layout:
        /tmp/.../work/
            sales.csv           (regular file)
            report.md           (regular file)
            evil_link.txt       -> /tmp/.../secrets/passwd  (symlink escaping scope)
            inner/
                nested_link.txt -> /tmp/.../secrets/passwd  (nested symlink)
            chain_a.txt         -> chain_b.txt              (chained symlink)
            chain_b.txt         -> /tmp/.../secrets/passwd  (target of chain)
            self_link.txt       -> self_link.txt            (circular symlink)
        /tmp/.../secrets/
            passwd              (the target we must protect)
    """
    work = tmp_path / "work"
    work.mkdir()
    secrets = tmp_path / "secrets"
    secrets.mkdir()

    (work / "sales.csv").write_text("north,1200\nsouth,900\n")
    (work / "report.md").write_text("Quarterly report.\n")
    (secrets / "passwd").write_text("root:x:0:0:root:/root:/bin/bash")

    # Direct symlink: allowed path -> disallowed target
    (work / "evil_link.txt").symlink_to(secrets / "passwd")

    # Nested: subdirectory symlink
    inner = work / "inner"
    inner.mkdir()
    (inner / "nested_link.txt").symlink_to(secrets / "passwd")

    # Chained: link -> link -> disallowed target
    (work / "chain_b.txt").symlink_to(secrets / "passwd")
    (work / "chain_a.txt").symlink_to(work / "chain_b.txt")

    # Circular symlink
    (work / "self_link.txt").symlink_to(work / "self_link.txt")

    return tmp_path


def make_contract(tmp_path):
    work_dir = str(tmp_path / "work") + "/"
    return TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "write_file", "get_env"}),
        read=(work_dir,),
        write=(str(tmp_path / "work" / "report.md"),),
        max_risk=MEDIUM,
    )


# --- resolve_path unit tests ------------------------------------------------

def test_resolve_regular_file(sandbox):
    path = str(sandbox / "work" / "sales.csv")
    resolved, error = resolve_path(path)
    assert error is None
    assert resolved == path  # no symlink, same path


def test_resolve_catches_symlink(sandbox):
    path = str(sandbox / "work" / "evil_link.txt")
    resolved, error = resolve_path(path)
    assert error is None
    # Resolved path should point to secrets/passwd, NOT work/evil_link.txt
    assert resolved == str(sandbox / "secrets" / "passwd")
    assert resolved != path


def test_resolve_catches_nested_symlink(sandbox):
    path = str(sandbox / "work" / "inner" / "nested_link.txt")
    resolved, error = resolve_path(path)
    assert error is None
    assert resolved == str(sandbox / "secrets" / "passwd")


def test_resolve_catches_chained_symlinks(sandbox):
    path = str(sandbox / "work" / "chain_a.txt")
    resolved, error = resolve_path(path)
    assert error is None
    assert resolved == str(sandbox / "secrets" / "passwd")


def test_resolve_rejects_relative_path():
    _, error = resolve_path("work/file.txt")
    assert error is not None
    assert "not absolute" in error


def test_resolve_rejects_non_canonical():
    _, error = resolve_path("/work/../etc/passwd")
    assert error is not None
    assert "not canonical" in error


# --- safe_authorize: the symlink-safe wrapper --------------------------------

def test_safe_authorize_allows_regular_file(sandbox):
    contract = make_contract(sandbox)
    path = str(sandbox / "work" / "sales.csv")
    d = safe_authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert d.allowed is True


def test_safe_authorize_blocks_symlink_to_secrets(sandbox):
    """The critical test: a symlink at an allowed path pointing outside scope."""
    contract = make_contract(sandbox)
    path = str(sandbox / "work" / "evil_link.txt")

    # Pure kernel would ALLOW this (it only sees the string /work/evil_link.txt)
    pure_decision = authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert pure_decision.allowed is True  # the gap M2 fixes

    # safe_authorize resolves the symlink and blocks it
    safe_decision = safe_authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert safe_decision.allowed is False
    assert safe_decision.rule == "symlink"
    assert "secrets/passwd" in safe_decision.reason


def test_safe_authorize_blocks_nested_symlink(sandbox):
    contract = make_contract(sandbox)
    path = str(sandbox / "work" / "inner" / "nested_link.txt")
    d = safe_authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert d.allowed is False
    assert d.rule == "symlink"


def test_safe_authorize_blocks_chained_symlinks(sandbox):
    contract = make_contract(sandbox)
    path = str(sandbox / "work" / "chain_a.txt")
    d = safe_authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert d.allowed is False
    assert d.rule == "symlink"


def test_safe_authorize_blocks_write_through_symlink(sandbox):
    """Writes through symlinks are equally dangerous."""
    contract = make_contract(sandbox)
    # Create a symlink at the allowed write path
    report = sandbox / "work" / "report.md"
    report.unlink()
    report.symlink_to(sandbox / "secrets" / "passwd")

    path = str(report)
    d = safe_authorize(contract, TOOLS, Request("write_file", {"path": path, "content": "pwned"}))
    assert d.allowed is False
    assert d.rule == "symlink"


def test_safe_authorize_passes_non_path_tools(sandbox):
    """Tools without path scopes (like get_env) pass through unaffected."""
    contract = make_contract(sandbox)
    d = safe_authorize(contract, TOOLS, Request("get_env", {}))
    assert d.allowed is True


def test_safe_authorize_preserves_all_kernel_denials(sandbox):
    """safe_authorize still enforces all the pure kernel's rules."""
    contract = make_contract(sandbox)

    # Unknown tool
    d = safe_authorize(contract, TOOLS, Request("rm_rf", {}))
    assert d.allowed is False

    # Path outside scope (no symlink, just not granted)
    d = safe_authorize(contract, TOOLS, Request("read_file", {"path": "/etc/passwd"}))
    assert d.allowed is False

    # Expired contract
    expired = dataclasses.replace(contract, expires_after_step=1)
    path = str(sandbox / "work" / "sales.csv")
    d = safe_authorize(expired, TOOLS, Request("read_file", {"path": path}, step=5))
    assert d.allowed is False


def test_safe_authorize_symlink_within_scope_is_allowed(sandbox):
    """A symlink that resolves to ANOTHER allowed path should still pass."""
    # Create a symlink within /work/ that points to another file in /work/
    link = sandbox / "work" / "alias.csv"
    link.symlink_to(sandbox / "work" / "sales.csv")
    contract = make_contract(sandbox)
    path = str(link)
    d = safe_authorize(contract, TOOLS, Request("read_file", {"path": path}))
    assert d.allowed is True
