import pytest

from detra import LOW, Request, TaskContract, ToolEnforcer, ToolSpec, authorize, tool_table
from detra.events import read_events

TOOLS = tool_table(ToolSpec("send", frozenset({"to", "cc", "body"}), frozenset({"to"}),
                            risk=LOW, destinations=frozenset({"to", "cc"})))
CONTRACT = TaskContract("mail", tools=frozenset({"send"}),
                        recipients=frozenset({"prof@isu.edu", "@ycdm.com"}), max_tool_calls=2)


def make(approve=None):
    sent = []
    enforcer = ToolEnforcer(CONTRACT, TOOLS, {"send": lambda **kw: sent.append(kw)}, approve)
    return enforcer, sent


@pytest.mark.parametrize("to", ["prof@isu.edu", "PROF@isu.edu", "a@ycdm.com", ["a@ycdm.com"]])
def test_approved(to):
    assert authorize(CONTRACT, TOOLS, Request("send", {"to": to})).allowed


@pytest.mark.parametrize("to", [
    "evil@x.com", "a@ycdm.com.evil.com", "evil@x.com,a@ycdm.com", "evil@x.com a@ycdm.com",
    "Bob <a@ycdm.com>", "@ycdm.com.x", "a@b@ycdm.com", ["prof@isu.edu", "evil@x.com"]])
def test_unapproved(to):
    assert authorize(CONTRACT, TOOLS, Request("send", {"to": to})).rule == "recipient"


def test_cc_is_checked_and_block_is_logged(tmp_path, monkeypatch):
    monkeypatch.setenv("DETRA_LOG", str(tmp_path / "e.jsonl"))
    enforcer, sent = make()
    enforcer.execute(Request("send", {"to": "prof@isu.edu", "cc": ["evil@x.com"], "body": "S"}))
    assert not sent
    [event] = read_events()
    assert event["action"] == "send" and "evil@x.com" in event["target"]
    assert "S" not in event.values()


def test_approval_covers_one_request_only():
    asked = []
    enforcer, sent = make(lambda request, unknown: asked.append(unknown) or len(asked) == 1)
    request = Request("send", {"to": ["new@x.com"]})
    assert enforcer.execute(request).decision.allowed
    assert sent == [{"to": ["new@x.com"]}]
    assert not enforcer.execute(request).decision.allowed
    assert asked == [("new@x.com",)] * 2


@pytest.mark.parametrize("answer", [False, None, "yes", 1])
def test_only_true_approves(answer):
    enforcer, sent = make(lambda *_: answer)
    assert not enforcer.execute(Request("send", {"to": "new@x.com"})).decision.allowed
    assert not sent


def test_crashing_approver_denies():
    enforcer, sent = make(lambda *_: 1 / 0)
    assert not enforcer.execute(Request("send", {"to": "new@x.com"})).decision.allowed


def test_revocation_during_approval_wins():
    enforcer, sent = make(lambda *_: enforcer.revoke_tool("send") or True)
    assert enforcer.execute(Request("send", {"to": "new@x.com"})).decision.rule == "revoked"
    assert not sent


def test_lists_only_allowed_for_recipients():
    assert not authorize(CONTRACT, TOOLS, Request("send", {"to": "prof@isu.edu", "body": ["x"]})).allowed


@pytest.mark.parametrize("allowed,to", [
    ("a@strasse.de", "a@stra\u00dfe.de"), ("@ycdm.com", "evil%x.com@ycdm.com"),
    ("@ycdm.com", "evil\x00@ycdm.com"), ("@ycdm.com", "evil\x0c@ycdm.com"),
    ("@ycdm.com", "@ycdm.com"), ("AcctX9", "acctx9"), ("@ycdm.com", "a@ycdm.com\n"),
])
def test_lookalikes_and_tricks_are_blocked(allowed, to):
    contract = TaskContract("x", tools=frozenset({"send"}), recipients=frozenset({allowed}))
    assert authorize(contract, TOOLS, Request("send", {"to": to})).rule == "recipient"


def test_misspelled_destination_is_an_error():
    with pytest.raises(ValueError):
        ToolSpec("send", frozenset({"to", "bcc"}), destinations=frozenset({"to", "bbc"}))
