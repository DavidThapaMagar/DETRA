"""
DETRA M4: budgets and revocation.

BudgetEnforcer wraps the pure kernel with cumulative tracking and
runtime revocation. The contract defines the limits (frozen). The
enforcer maintains mutable counters and a revocation set.

Host code (not the agent) controls the enforcer. The agent never
touches it directly.
"""

from .kernel import (
    Decision, Request, ToolSpec, TaskContract,
    authorize as _pure_authorize, _deny,
)


class BudgetEnforcer:
    """
    Stateful wrapper around the pure kernel.

    Tracks cumulative usage (bytes written, calls made) and checks
    them against the contract's budget fields. Also supports runtime
    revocation of tools and paths by the host.

    Usage:
        enforcer = BudgetEnforcer(contract, tools)
        decision = enforcer.check(request)
        if decision.allowed:
            # run the tool, then:
            enforcer.record(request)
    """

    def __init__(self, contract, tools):
        self.contract = contract
        self.tools = tools

        # Cumulative counters
        self.total_calls = 0
        self.calls_per_tool = {}       # {tool_name: count}
        self.total_bytes_written = 0

        # Revocation sets — host code adds to these
        self._revoked_tools = set()
        self._revoked_paths = set()

    def revoke_tool(self, tool_name):
        """Revoke a tool. All future calls to this tool will be denied."""
        self._revoked_tools.add(tool_name)

    def revoke_path(self, path):
        """Revoke a path. Any request targeting this path will be denied."""
        self._revoked_paths.add(path)

    def is_revoked(self, tool_name):
        return tool_name in self._revoked_tools

    def check(self, request, contract=None):
        """
        Check a request against the kernel AND budget/revocation state.

        Call this BEFORE executing the tool. If allowed, execute the tool,
        then call record() to update the counters.
        """
        if not isinstance(request, Request):
            return _deny("request", "malformed request")

        # Revocation checks (before kernel, fast exit)
        if request.tool in self._revoked_tools:
            return _deny("revoked", f"tool revoked: {request.tool}")

        # Check if the target path is revoked
        spec = self.tools.get(request.tool)
        if isinstance(spec, ToolSpec) and spec.resource is not None:
            target_path = request.args.get(spec.resource) if request.args else None
            if target_path is not None and target_path in self._revoked_paths:
                return _deny("revoked", f"path revoked: {target_path}")

        # Budget checks (before kernel, avoid wasting a kernel call)
        contract = contract or self.contract

        # Total call budget
        if contract.max_tool_calls is not None:
            if self.total_calls >= contract.max_tool_calls:
                return _deny("budget", f"total call budget exhausted: {contract.max_tool_calls}")

        # Per-tool call budget
        if contract.max_calls_per_tool is not None:
            limit = contract.max_calls_per_tool.get(request.tool)
            if limit is not None:
                used = self.calls_per_tool.get(request.tool, 0)
                if used >= limit:
                    return _deny("budget", f"call budget for {request.tool} exhausted: {limit}")

        # Cumulative write budget
        if contract.max_total_write_bytes is not None and isinstance(spec, ToolSpec):
            if spec.content is not None:
                payload = request.args.get(spec.content) if request.args else None
                if payload is not None:
                    size = len(payload.encode("utf-8"))
                    if self.total_bytes_written + size > contract.max_total_write_bytes:
                        return _deny(
                            "budget",
                            f"total write budget exceeded: "
                            f"{self.total_bytes_written} + {size} > "
                            f"{contract.max_total_write_bytes}",
                        )

        # Pure kernel check (scope, risk, single-write size, expiry, args)
        return _pure_authorize(contract, self.tools, request)

    def record(self, request):
        """
        Record a successful tool call. Call AFTER the tool executes.

        Updates cumulative counters for budget tracking.
        """
        self.total_calls += 1
        self.calls_per_tool[request.tool] = self.calls_per_tool.get(request.tool, 0) + 1

        spec = self.tools.get(request.tool)
        if isinstance(spec, ToolSpec) and spec.content is not None:
            payload = request.args.get(spec.content) if request.args else None
            if payload is not None:
                self.total_bytes_written += len(payload.encode("utf-8"))

    @property
    def stats(self):
        """Current usage snapshot."""
        return {
            "total_calls": self.total_calls,
            "calls_per_tool": dict(self.calls_per_tool),
            "total_bytes_written": self.total_bytes_written,
            "revoked_tools": set(self._revoked_tools),
            "revoked_paths": set(self._revoked_paths),
        }
