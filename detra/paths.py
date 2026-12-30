"""
DETRA M2: symlink-safe path resolution.

resolve_path() turns a raw path into the real, symlink-free canonical path.
safe_authorize() wraps the pure kernel, resolving paths before they are
checked against the contract.

This module does I/O (os.path.realpath). The kernel stays pure.
"""

import os
import posixpath
from .kernel import (
    Decision, Request, ToolSpec, TaskContract,
    authorize as _pure_authorize, _deny,
)


def resolve_path(raw_path):
    """
    Resolve a path to its real, symlink-free canonical form.

    Returns (resolved_path, error_or_none).
    - On success: (canonical_absolute_path, None)
    - On failure: (raw_path, reason_string)
    """
    # Must start absolute and be canonical before we touch the filesystem
    if not raw_path.startswith("/"):
        return raw_path, f"path not absolute: {raw_path}"

    normed = posixpath.normpath(raw_path)
    if normed != raw_path:
        return raw_path, f"path not canonical: {raw_path}"

    # Resolve every symlink in the chain
    try:
        resolved = os.path.realpath(raw_path)
    except (OSError, ValueError) as e:
        return raw_path, f"cannot resolve path: {e}"

    # realpath always returns an absolute path, but re-check canonical form
    if posixpath.normpath(resolved) != resolved:
        return raw_path, f"resolved path not canonical: {resolved}"

    return resolved, None


def safe_authorize(contract, tools, request):
    """
    Like authorize(), but resolves symlinks in path arguments first.

    If a tool has a path-based scope (read/write), the resource argument
    is resolved through the real filesystem. The kernel then checks the
    REAL destination, not the symlink. This closes the TOCTOU gap where
    a symlink at an allowed path points to a disallowed file.

    The pure kernel is called with the resolved path, so all its existing
    rules (canonical check, scope matching, risk, expiry) apply to the
    real target.
    """
    if not isinstance(request, Request):
        return _deny("request", "malformed request")
    if not isinstance(contract, TaskContract):
        return _deny("contract", "no contract for this task")

    spec = tools.get(request.tool) if tools else None
    if not isinstance(spec, ToolSpec):
        # Let the pure kernel produce its standard denial
        return _pure_authorize(contract, tools, request)

    # Only resolve for path-based scopes (read, write). Hosts stay as-is.
    if spec.scope in ("read", "write") and spec.resource is not None:
        raw_value = request.args.get(spec.resource) if request.args else None
        if raw_value is not None:
            resolved, error = resolve_path(raw_value)
            if error is not None:
                return _deny("symlink", error)

            if resolved != raw_value:
                # The path went somewhere else after resolution.
                # Build a new request with the resolved path and check THAT.
                new_args = dict(request.args)
                new_args[spec.resource] = resolved
                resolved_request = Request(request.tool, new_args, request.step)
                decision = _pure_authorize(contract, tools, resolved_request)
                if not decision.allowed:
                    return Decision(
                        False,
                        f"symlink target denied: {raw_value} -> {resolved} ({decision.reason})",
                        "symlink",
                    )
                return decision

    # No path resolution needed; pass through to pure kernel
    return _pure_authorize(contract, tools, request)
