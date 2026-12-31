import socket
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Every test runs with no network and no API key."""
    def refuse(*args, **kwargs):
        raise RuntimeError("tests must not use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


@pytest.fixture
def gw(monkeypatch):
    """The v1 gateway with its disk, shell and log writes swapped for fakes."""
    import gateway.gateway as g

    monkeypatch.setattr(g, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(g, "read_file", lambda path: f"CONTENT OF {path}")
    monkeypatch.setattr(g, "write_file", lambda path, content: f"WROTE {path}")
    monkeypatch.setattr(g, "run_command", lambda command: f"RAN {command}")
    return g


@pytest.fixture
def ctx():
    """Factory for a fresh v1 TaskContext."""
    from gateway.context import TaskContext

    def make(work_type="test"):
        return TaskContext(agent_id=991002, title="t", work_type=work_type, description="t")

    return make


@pytest.fixture(autouse=True)
def _no_real_event_log(monkeypatch):
    """Tests must never write to the user's real DETRA log."""
    monkeypatch.setenv("DETRA_LOG", "off")
