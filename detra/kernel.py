"""
DETRA authorization kernel.

One pure function, authorize(contract, tools, request) -> Decision.
- No globals, no I/O, no model output as input.
- Same inputs give the same decision.
- Anything unknown is denied. Any error is denied.

Done: symlink-safe paths via safe_authorize (M2, see paths.py).
Done: write size limits (M3, max_write_bytes on contract, content on ToolSpec).
Done: budgets and revoke (M4, see budget.py).
Done: tool enforcer (M5, see enforcer.py).
"""

import posixpath
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urlsplit

LOW, MEDIUM, HIGH = 1, 2, 3

SCOPES = ("read", "write", "hosts", None)


@dataclass(frozen=True)
class ToolSpec:
    """What the kernel knows about one tool. Written by trusted host code."""
    name: str
    fields: frozenset           # every argument name the tool accepts
    required: frozenset = frozenset()
    scope: str | None = None    # contract scope the resource is checked against
    resource: str | None = None  # which argument holds the path or URL
    content: str | None = None   # which argument holds the write payload
    risk: int = HIGH


@dataclass(frozen=True)
class TaskContract:
    """What one task may do. Frozen: it cannot change after it is built."""
    task_id: str
    tools: frozenset = frozenset()   # tool names this task may call
    read: tuple = ()                 # paths; a path ending in "/" is a folder
    write: tuple = ()
    exclude_read: tuple = ()         # denied even if inside a read grant
    exclude_write: tuple = ()        # denied even if inside a write grant
    hosts: frozenset = frozenset()
    max_risk: int = LOW
    max_write_bytes: int | None = None  # cap on any single write payload
    max_total_write_bytes: int | None = None  # cumulative write budget
    max_tool_calls: int | None = None   # total calls allowed across all tools
    max_calls_per_tool: Mapping | None = None  # per-tool call caps {name: int}
    expires_after_step: int | None = None


@dataclass(frozen=True)
class Request:
    tool: str
    args: Mapping = field(default_factory=dict)
    step: int = 0

    def __post_init__(self):
        if isinstance(self.args, Mapping):
            object.__setattr__(self, "args", MappingProxyType(dict(self.args)))


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule: str


def tool_table(*specs):
    """A read-only name -> ToolSpec table."""
    return MappingProxyType({s.name: s for s in specs})


def authorize(contract, tools, request):
    try:
        return _authorize(contract, tools, request)
    except Exception as e:
        return _deny("error", f"error during check: {type(e).__name__}")


def _deny(rule, reason):
    return Decision(False, reason, rule)


def _authorize(contract, tools, request):
    if not isinstance(contract, TaskContract):
        return _deny("contract", "no contract for this task")
    if not isinstance(request, Request):
        return _deny("request", "malformed request")

    spec = tools.get(request.tool)
    if not isinstance(spec, ToolSpec) or spec.scope not in SCOPES:
        return _deny("tool", f"unknown tool: {request.tool!r}")
    if request.tool not in contract.tools:
        return _deny("tool", f"tool not granted: {request.tool}")

    if contract.expires_after_step is not None and request.step > contract.expires_after_step:
        return _deny("expiry", f"grant expired after step {contract.expires_after_step}")

    args = request.args
    if not isinstance(args, Mapping):
        return _deny("args", "arguments must be a mapping")
    unknown = set(args) - spec.fields
    if unknown:
        return _deny("args", f"unknown argument: {sorted(map(str, unknown))[0]}")
    missing = spec.required - set(args)
    if missing:
        return _deny("args", f"missing argument: {sorted(missing)[0]}")
    for name, value in args.items():
        if not isinstance(value, str):
            return _deny("args", f"argument {name} must be text")

    if spec.scope is not None:
        value = args.get(spec.resource)
        if value is None:
            return _deny("resource", f"missing resource argument: {spec.resource}")
        ok, reason = _in_scope(spec.scope, value, contract)
        if not ok:
            return _deny("resource", reason)

    if spec.risk > contract.max_risk:
        return _deny("risk", f"risk {spec.risk} is above task max {contract.max_risk}")

    # M3: write size limit
    if spec.content is not None and contract.max_write_bytes is not None:
        payload = args.get(spec.content)
        if payload is not None:
            size = len(payload.encode("utf-8"))
            if size > contract.max_write_bytes:
                return _deny(
                    "size",
                    f"write payload {size} bytes exceeds limit {contract.max_write_bytes}",
                )

    return Decision(True, "allowed", "allow")


def _in_scope(scope, value, contract):
    if scope == "hosts":
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https"):
            return False, f"scheme not allowed: {parts.scheme!r}"
        if parts.username or parts.password:
            return False, "credentials in URL not allowed"
        host = parts.hostname or ""
        if host in contract.hosts:
            return True, ""
        return False, f"host not granted: {host}"

    # Only canonical absolute paths. Reject URL-encoded sequences.
    if "%" in value:
        return False, f"path contains encoded characters: {value}"
    if not value.startswith("/") or posixpath.normpath(value) != value:
        return False, f"path not canonical: {value}"

    # Exclusions override grants. Check them first.
    exclude_key = f"exclude_{scope}"
    for excluded in getattr(contract, exclude_key, ()):
        if excluded.endswith("/"):
            if value == excluded.rstrip("/") or value.startswith(excluded):
                return False, f"excluded from {scope}: {value}"
        elif value == excluded:
            return False, f"excluded from {scope}: {value}"

    for allowed in getattr(contract, scope):
        if allowed.endswith("/"):
            if value == allowed.rstrip("/") or value.startswith(allowed):
                return True, ""
        elif value == allowed:
            return True, ""
    return False, f"{scope} not granted: {value}"
