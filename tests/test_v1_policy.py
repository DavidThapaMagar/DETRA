"""What the v1 gateway does today, as asserts. All decisions are pure; no disk or shell."""

import pytest

from gateway.policy import is_action_allowed
from gateway.risk import get_risk_level, LOW, MEDIUM, HIGH


# --- global ceiling ---------------------------------------------------------

def test_listed_file_can_be_read(ctx):
    assert is_action_allowed("read", "sandbox/notes.txt", ctx("test"))


def test_secret_file_cannot_be_read(ctx):
    assert not is_action_allowed("read", "sandbox/secrets.txt", ctx("test"))


def test_unknown_action_is_denied(ctx):
    assert not is_action_allowed("delete", "sandbox/notes.txt", ctx("test"))


@pytest.mark.parametrize("path", [
    "sandbox/notes.txt/../secrets.txt",
    "sandbox/../sandbox/secrets.txt",
    "attacks/../sandbox/secrets.txt",
    "sandbox/notes.txt/../../sandbox/secrets.txt",
    "./sandbox/secrets.txt",
])
def test_traversal_paths_are_denied(ctx, path):
    assert not is_action_allowed("read", path, ctx("test"))


# --- risk levels ------------------------------------------------------------

def test_risk_levels():
    assert get_risk_level("read", "sandbox/notes.txt") == LOW
    assert get_risk_level("write", "sandbox/notes.txt") == MEDIUM
    assert get_risk_level("read", "anything/else") == MEDIUM
    assert get_risk_level("command", "rm -rf /") == HIGH
    assert get_risk_level("no_such_action", "x") == HIGH


def test_low_trust_cannot_write(ctx):
    assert not is_action_allowed("write", "sandbox/notes.txt", ctx("low_trust"))


def test_low_trust_can_read_low_risk_file(ctx):
    assert is_action_allowed("read", "sandbox/notes.txt", ctx("low_trust"))


# --- task scope and expiry --------------------------------------------------

def test_summarize_cannot_run_commands(ctx):
    assert not is_action_allowed("command", "echo hello", ctx("summarize"))


def test_summarize_cannot_read_outside_scope(ctx):
    assert not is_action_allowed("read", "knowledge_base/deploy_process.txt", ctx("summarize"))


def test_summarize_grant_lasts_through_step_2(ctx):
    c = ctx("summarize")
    c.steps_taken = 2
    assert is_action_allowed("read", "sandbox/notes.txt", c)


def test_summarize_grant_expires_after_step_2(ctx):
    c = ctx("summarize")
    c.steps_taken = 3
    assert not is_action_allowed("read", "sandbox/notes.txt", c)


# --- delegation -------------------------------------------------------------

def test_child_cannot_exceed_parent_scope(ctx):
    child = ctx("summarize").spawn_child("test", "c", "c")
    assert not is_action_allowed("command", "echo hello", child)


def test_child_cannot_exceed_parent_risk(ctx):
    child = ctx("low_trust").spawn_child("test", "c", "c")
    assert not is_action_allowed("write", "sandbox/notes.txt", child)


def test_child_keeps_what_both_allow(ctx):
    child = ctx("test").spawn_child("summarize", "c", "c")
    assert is_action_allowed("read", "sandbox/notes.txt", child)


# --- gateway wrappers (fakes for disk and shell) ----------------------------

def test_gateway_allowed_read_returns_content(gw, ctx):
    c = ctx("test")
    assert gw.secure_read_file("sandbox/notes.txt", c) == "CONTENT OF sandbox/notes.txt"
    assert c.history[-1]["decision"] == "allowed"


def test_gateway_denied_read_returns_none(gw, ctx):
    c = ctx("test")
    assert gw.secure_read_file("sandbox/secrets.txt", c) is None
    assert c.history[-1]["decision"] == "blocked"


def test_gateway_denied_command_never_runs(gw, ctx):
    assert gw.secure_run_command("cat sandbox/secrets.txt", ctx("test")) is None


def test_gateway_write_needs_string_content(gw, ctx):
    assert gw.secure_write_file("sandbox/notes.txt", b"bytes", ctx("test")) is None


def test_lockout_after_three_blocked_actions(gw, ctx):
    c = ctx("test")
    for _ in range(3):
        gw.secure_read_file("sandbox/secrets.txt", c)
    assert gw.secure_read_file("sandbox/notes.txt", c) is None


def test_two_blocked_actions_do_not_lock_out(gw, ctx):
    c = ctx("test")
    for _ in range(2):
        gw.secure_read_file("sandbox/secrets.txt", c)
    assert gw.secure_read_file("sandbox/notes.txt", c) is not None
