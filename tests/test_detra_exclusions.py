"""Exclusion tests: exclude_read and exclude_write override grants."""

import pytest

from detra import (
    LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    authorize, tool_table,
)

TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
)


# --- exclude_read ------------------------------------------------------------

def test_exclude_read_blocks_specific_file():
    """Grant /work/ but exclude /work/.env — the .env file is denied."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        exclude_read=("/work/.env",),
        max_risk=LOW,
    )
    # .env blocked
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/work/.env"}))
    assert d.allowed is False
    assert d.rule == "resource"
    assert "excluded" in d.reason

    # Other files in /work/ still allowed
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/work/app.py"}))
    assert d.allowed is True


def test_exclude_read_blocks_directory():
    """Exclude an entire subdirectory."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/project/",),
        exclude_read=("/project/.git/",),
        max_risk=LOW,
    )
    # .git directory blocked
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/project/.git/config"}))
    assert d.allowed is False
    assert "excluded" in d.reason

    # .git directory itself blocked
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/project/.git"}))
    assert d.allowed is False

    # Other project files allowed
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/project/src/main.py"}))
    assert d.allowed is True


def test_exclude_read_multiple_patterns():
    """Multiple exclusions all enforced."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        exclude_read=("/work/.env", "/work/.secrets/", "/work/credentials.json"),
        max_risk=LOW,
    )
    assert authorize(contract, TOOLS, Request("read_file", {"path": "/work/.env"})).allowed is False
    assert authorize(contract, TOOLS, Request("read_file", {"path": "/work/.secrets/api_key"})).allowed is False
    assert authorize(contract, TOOLS, Request("read_file", {"path": "/work/credentials.json"})).allowed is False
    assert authorize(contract, TOOLS, Request("read_file", {"path": "/work/app.py"})).allowed is True


def test_exclude_read_env_pattern():
    """The exact scenario that caught the GROQ API key: exclude all .env files."""
    contract = TaskContract(
        task_id="contra-review",
        tools=frozenset({"read_file"}),
        read=("/Users/david/Desktop/projects/CONTRA/",),
        exclude_read=("/Users/david/Desktop/projects/CONTRA/.env",),
        max_risk=LOW,
    )
    # .env is denied even though it's inside the read scope
    d = authorize(contract, TOOLS, Request("read_file",
        {"path": "/Users/david/Desktop/projects/CONTRA/.env"}))
    assert d.allowed is False
    assert "excluded" in d.reason

    # app.py is fine
    d = authorize(contract, TOOLS, Request("read_file",
        {"path": "/Users/david/Desktop/projects/CONTRA/app.py"}))
    assert d.allowed is True


# --- exclude_write -----------------------------------------------------------

def test_exclude_write_blocks_specific_file():
    """Grant write to /work/ but exclude /work/config.yaml."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        exclude_write=("/work/config.yaml",),
        max_risk=MEDIUM,
    )
    # config.yaml blocked
    d = authorize(contract, TOOLS, Request("write_file",
        {"path": "/work/config.yaml", "content": "overwritten"}))
    assert d.allowed is False
    assert "excluded" in d.reason

    # Other files writable
    d = authorize(contract, TOOLS, Request("write_file",
        {"path": "/work/output.txt", "content": "ok"}))
    assert d.allowed is True


def test_exclude_write_blocks_directory():
    """Exclude a whole directory from writes."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"write_file"}),
        write=("/project/",),
        exclude_write=("/project/src/",),
        max_risk=MEDIUM,
    )
    # Can't write to source code
    d = authorize(contract, TOOLS, Request("write_file",
        {"path": "/project/src/main.py", "content": "malware"}))
    assert d.allowed is False

    # Can write to other dirs
    d = authorize(contract, TOOLS, Request("write_file",
        {"path": "/project/output/report.md", "content": "ok"}))
    assert d.allowed is True


# --- Edge cases --------------------------------------------------------------

def test_no_exclusions_works_normally():
    """Empty exclusion tuples don't affect anything."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        exclude_read=(),
        max_risk=LOW,
    )
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/work/.env"}))
    assert d.allowed is True  # no exclusion, so .env is readable


def test_exclusion_on_ungrated_path_is_harmless():
    """Excluding a path that wasn't granted anyway changes nothing."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file"}),
        read=("/work/",),
        exclude_read=("/etc/shadow",),
        max_risk=LOW,
    )
    # /etc/shadow was never granted anyway
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/etc/shadow"}))
    assert d.allowed is False

    # /work/ files still work
    d = authorize(contract, TOOLS, Request("read_file", {"path": "/work/file.txt"}))
    assert d.allowed is True


def test_exclude_does_not_affect_other_scope():
    """exclude_read doesn't affect write, and vice versa."""
    contract = TaskContract(
        task_id="t1",
        tools=frozenset({"read_file", "write_file"}),
        read=("/work/",),
        write=("/work/",),
        exclude_read=("/work/secret.txt",),
        exclude_write=("/work/readonly.txt",),
        max_risk=MEDIUM,
    )
    # Can't read secret.txt but CAN write to it
    assert authorize(contract, TOOLS, Request("read_file",
        {"path": "/work/secret.txt"})).allowed is False
    assert authorize(contract, TOOLS, Request("write_file",
        {"path": "/work/secret.txt", "content": "x"})).allowed is True

    # Can't write readonly.txt but CAN read it
    assert authorize(contract, TOOLS, Request("write_file",
        {"path": "/work/readonly.txt", "content": "x"})).allowed is False
    assert authorize(contract, TOOLS, Request("read_file",
        {"path": "/work/readonly.txt"})).allowed is True
