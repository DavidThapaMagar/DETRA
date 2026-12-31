import importlib
import os

import pytest

from detra import LOW, MEDIUM, Request, TaskContract, ToolEnforcer, ToolSpec, tool_table
shield_module = importlib.import_module("detra.shield")
from detra.events import read_events
from detra.report import write_report

TOOLS = tool_table(
    ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}), "read", "path", risk=LOW),
    ToolSpec("write_file", frozenset({"path", "content"}), frozenset({"path", "content"}),
             "write", "path", content="content", risk=MEDIUM),
)


@pytest.fixture
def box(tmp_path, monkeypatch):
    root = os.path.realpath(tmp_path)
    monkeypatch.setattr(shield_module, "SHIELD_FILE", tmp_path / "shield.json")
    monkeypatch.setenv("DETRA_LOG", str(tmp_path / "events.jsonl"))
    contract = TaskContract("t1", tools=frozenset({"read_file", "write_file"}),
                            read=(root + "/",), write=(root + "/",), max_risk=MEDIUM)
    return root, ToolEnforcer(contract, TOOLS)


def test_shield_applies_to_hand_built_contracts(box):
    root, enforcer = box
    shield_module.shield(root + "/.env")
    result = enforcer.execute(Request("read_file", {"path": root + "/.env"}))
    assert result.decision.rule == "shield"


def test_shield_applies_through_symlinks(box):
    root, enforcer = box
    open(root + "/.env", "w").close()
    os.symlink(root + "/.env", root + "/notes")
    shield_module.shield(root + "/.env")
    assert not enforcer.execute(Request("read_file", {"path": root + "/notes"})).decision.allowed


def test_only_blocks_are_logged_without_content(box):
    root, enforcer = box
    enforcer.execute(Request("read_file", {"path": root + "/ok.txt"}))
    enforcer.execute(Request("write_file", {"path": "/etc/passwd", "content": "TOPSECRET"}))
    [event] = read_events()
    assert event["target"] == "/etc/passwd" and event["time"] and event["task"] == "t1"
    assert "TOPSECRET" not in str(event)


def test_report_is_a_paginated_pdf(box, tmp_path):
    root, enforcer = box
    for i in range(30):
        enforcer.execute(Request("read_file", {"path": f"/etc/(secret){i}"}))
    out = tmp_path / "r.pdf"
    assert write_report(out) == 30
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and data.rstrip().endswith(b"%%EOF")
    assert data.count(b"/Type /Page ") > 1


def test_empty_report(box, tmp_path):
    assert write_report(tmp_path / "e.pdf") == 0


@pytest.mark.parametrize("damage", ["{not json", '{"a": 1}', "[1, 2]", ""])
def test_damaged_shield_list_fails_closed(box, damage):
    root, enforcer = box
    shield_module.SHIELD_FILE.write_text(damage)
    result = enforcer.execute(Request("read_file", {"path": root + "/ok.txt"}))
    assert result.decision.rule == "shield"
    with pytest.raises(shield_module.ShieldError):
        shield_module.shield(root + "/x")
    assert shield_module.SHIELD_FILE.read_text() == damage
