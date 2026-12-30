"""M3: write size limits. Every resource exhaustion vector has a test."""

import pytest

from detra import (
    HIGH, LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    authorize, tool_table,
)

# write_file has a content field pointing to "content" argument
TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
             "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
    ToolSpec("append_file", frozenset({"path", "data"}), frozenset({"path", "data"}),
             "write", "path", content="data", risk=MEDIUM),
    ToolSpec("get_env", frozenset({"name"}), frozenset(),
             None, None, risk=LOW),
)

# Contract with a 1KB write limit
CONTRACT = TaskContract(
    task_id="t1",
    tools=frozenset({"read_file", "write_file", "append_file", "get_env"}),
    read=("/work/",),
    write=("/work/",),
    max_risk=MEDIUM,
    max_write_bytes=1024,
)

# Contract with no write limit
CONTRACT_NO_LIMIT = TaskContract(
    task_id="t2",
    tools=frozenset({"write_file"}),
    write=("/work/",),
    max_risk=MEDIUM,
    max_write_bytes=None,
)


# --- Size enforcement --------------------------------------------------------

def test_write_under_limit_allowed():
    """A write smaller than max_write_bytes passes."""
    small = "x" * 100  # 100 bytes
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/notes.md",
        "content": small,
    }))
    assert d.allowed is True


def test_write_exactly_at_limit_allowed():
    """A write exactly at the byte limit should pass."""
    exact = "x" * 1024  # exactly 1024 bytes
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/notes.md",
        "content": exact,
    }))
    assert d.allowed is True


def test_write_over_limit_denied():
    """A write exceeding max_write_bytes is denied."""
    big = "x" * 2000  # 2000 bytes, limit is 1024
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/notes.md",
        "content": big,
    }))
    assert d.allowed is False
    assert d.rule == "size"
    assert "2000" in d.reason
    assert "1024" in d.reason


def test_massive_write_denied():
    """A very large write is caught."""
    huge = "A" * (10 * 1024 * 1024)  # 10MB, limit is 1KB
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/dump.bin",
        "content": huge,
    }))
    assert d.allowed is False
    assert d.rule == "size"


def test_multibyte_characters_counted_as_bytes():
    """Size is in bytes, not characters. Emoji and unicode count more."""
    # Each emoji is 4 bytes in UTF-8. 300 emoji = 1200 bytes > 1024 limit
    emoji_payload = "\U0001F525" * 300  # 300 fire emoji
    assert len(emoji_payload) == 300            # 300 characters
    assert len(emoji_payload.encode("utf-8")) == 1200  # 1200 bytes

    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/emoji.txt",
        "content": emoji_payload,
    }))
    assert d.allowed is False
    assert d.rule == "size"


def test_multibyte_under_limit_allowed():
    """Multibyte content under the byte limit still passes."""
    small_emoji = "\U0001F525" * 100  # 400 bytes, under 1024
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/emoji.txt",
        "content": small_emoji,
    }))
    assert d.allowed is True


# --- Content field on different tools ----------------------------------------

def test_different_content_field_name():
    """The content field can be named anything (e.g. 'data' for append_file)."""
    big = "x" * 2000
    d = authorize(CONTRACT, TOOLS, Request("append_file", {
        "path": "/work/log.txt",
        "data": big,
    }))
    assert d.allowed is False
    assert d.rule == "size"


def test_different_content_field_under_limit():
    small = "x" * 100
    d = authorize(CONTRACT, TOOLS, Request("append_file", {
        "path": "/work/log.txt",
        "data": small,
    }))
    assert d.allowed is True


# --- No limit set ------------------------------------------------------------

def test_no_limit_allows_any_size():
    """When max_write_bytes is None, no size check happens."""
    huge = "x" * (10 * 1024 * 1024)  # 10MB
    d = authorize(CONTRACT_NO_LIMIT, TOOLS, Request("write_file", {
        "path": "/work/big.bin",
        "content": huge,
    }))
    assert d.allowed is True


# --- Read tools unaffected ---------------------------------------------------

def test_read_tool_ignores_size_limit():
    """Read tools don't have a content field, so size limits don't apply."""
    d = authorize(CONTRACT, TOOLS, Request("read_file", {
        "path": "/work/sales.csv",
    }))
    assert d.allowed is True


def test_no_content_tool_ignores_size_limit():
    """Tools without a content field (get_env) are unaffected by size limits."""
    d = authorize(CONTRACT, TOOLS, Request("get_env", {}))
    assert d.allowed is True


# --- Edge cases --------------------------------------------------------------

def test_empty_write_allowed():
    """An empty write should always pass the size check."""
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/work/empty.txt",
        "content": "",
    }))
    assert d.allowed is True


def test_size_check_does_not_bypass_other_rules():
    """Size check is additional — scope, risk, expiry still enforced."""
    # Path not in write scope
    d = authorize(CONTRACT, TOOLS, Request("write_file", {
        "path": "/etc/passwd",
        "content": "small",
    }))
    assert d.allowed is False
    assert d.rule == "resource"  # blocked by scope, not size


def test_zero_byte_limit_denies_any_write():
    """A contract with max_write_bytes=0 blocks all writes with content."""
    zero_contract = TaskContract(
        task_id="t3",
        tools=frozenset({"write_file"}),
        write=("/work/",),
        max_risk=MEDIUM,
        max_write_bytes=0,
    )
    d = authorize(zero_contract, TOOLS, Request("write_file", {
        "path": "/work/file.txt",
        "content": "a",
    }))
    assert d.allowed is False
    assert d.rule == "size"
