"""
DETRA event log: one timestamped JSON line per blocked request.

The log lives at ~/.detra/events.jsonl (readable by you only). Set
DETRA_LOG to another file to move it, or to "off" to disable it.
File contents and tool results are never logged.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from .kernel import destination_values

DEFAULT_LOG = Path.home() / ".detra" / "events.jsonl"


def log_path():
    """The active log file, or None when logging is off."""
    value = os.environ.get("DETRA_LOG")
    if value == "off":
        return None
    return Path(value).expanduser() if value else DEFAULT_LOG


def _safe_target(value):
    """Drop passwords and query strings from URLs; cap the length."""
    text = str(value)
    if "://" in text:
        try:
            parts = urlsplit(text)
            text = f"{parts.scheme}://{parts.hostname or ''}{parts.path}"
        except ValueError:
            text = "(unreadable URL)"
    return text[:500]


def record_block(request, decision, spec=None, task_id=""):
    """Append one blocked request. Never raises: logging must not break the gate."""
    try:
        path = log_path()
        if path is None:
            return
        target = None
        if spec is not None and spec.resource is not None:
            target = request.args.get(spec.resource)
        action = getattr(spec, "scope", None)
        if decision.rule == "recipient":
            action = "send"
            target = ", ".join(destination_values(spec, request))
        event = {
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "task": str(task_id),
            "tool": str(getattr(request, "tool", "?"))[:100],
            "action": action,
            "target": None if target is None else _safe_target(target),
            "rule": decision.rule,
            "reason": "request refused" if "://" in decision.reason else decision.reason[:500],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass


def read_events(since=None):
    """Return logged events, oldest first. `since` is a date: YYYY-MM-DD."""
    path = log_path()
    if path is None or not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            event = json.loads(line)
            if since is None or event["time"][:10] >= since:
                events.append(event)
        except (ValueError, KeyError, TypeError):
            continue
    return events
