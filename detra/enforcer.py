"""
DETRA M5: tool enforcer.

ToolEnforcer is the user-facing entry point. It combines every layer:
  - Symlink resolution (M2, paths.py)
  - Pure kernel authorization (M1/M3, kernel.py)
  - Budget tracking and revocation (M4, budget.py)
  - Actual tool execution

One call: enforcer.execute(request) -> ExecutionResult.
The agent never touches the tool directly. The enforcer is the only gate.
"""

from dataclasses import dataclass
from typing import Any

from .kernel import (
    Decision, Request, ToolSpec, TaskContract,
    authorize as _pure_authorize, _deny, tool_table,
)
from .paths import resolve_path
from .budget import BudgetEnforcer


@dataclass(frozen=True)
class ExecutionResult:
    """The outcome of an enforced tool call."""
    decision: Decision
    result: Any = None          # the tool's return value (None if denied)
    error: str | None = None    # tool raised an exception (still recorded)


class ToolEnforcer:
    """
    The single gate between an AI agent and its tools.

    Combines authorization, symlink resolution, budget enforcement,
    revocation, and tool execution into one call.

    Usage:
        # Host code sets up the enforcer
        enforcer = ToolEnforcer(
            contract=contract,
            tools=tools,
            implementations={"read_file": my_read_fn, "write_file": my_write_fn},
        )

        # Agent's request goes through the enforcer
        result = enforcer.execute(Request("read_file", {"path": "/work/f.txt"}))

        if result.decision.allowed:
            print(result.result)   # the tool's return value
        else:
            print(result.decision.reason)  # why it was denied
    """

    def __init__(self, contract, tools, implementations=None):
        """
        Args:
            contract: TaskContract defining what this task may do.
            tools: tool_table of ToolSpec definitions.
            implementations: dict of {tool_name: callable}. The callable
                receives **args from the request. If None, authorization-only
                mode (no execution, just check + record).
        """
        self.contract = contract
        self.tools = tools
        self.implementations = implementations or {}
        self._budget = BudgetEnforcer(contract, tools)
        self._log = []  # audit trail of all decisions

    def execute(self, request):
        """
        Authorize and (if allowed) execute a tool call.

        Steps:
          1. Check revocations and budgets (M4)
          2. Resolve symlinks in path arguments (M2)
          3. Run pure kernel authorization (M1 + M3)
          4. If allowed, call the tool implementation
          5. Record the call for budget tracking
          6. Log the decision for audit

        Returns ExecutionResult with the decision, result, and any error.
        """
        if not isinstance(request, Request):
            decision = _deny("request", "malformed request")
            self._log.append((request, decision, None))
            return ExecutionResult(decision)

        # Step 1: revocation and budget checks (M4)
        decision = self._budget.check(request)
        if not decision.allowed:
            self._log.append((request, decision, None))
            return ExecutionResult(decision)

        # Step 2: symlink resolution (M2) for path-based tools
        resolved_request = request
        spec = self.tools.get(request.tool)
        if isinstance(spec, ToolSpec) and spec.scope in ("read", "write") and spec.resource:
            raw_path = request.args.get(spec.resource) if request.args else None
            if raw_path is not None:
                resolved, error = resolve_path(raw_path)
                if error is not None:
                    decision = _deny("symlink", error)
                    self._log.append((request, decision, None))
                    return ExecutionResult(decision)

                if resolved != raw_path:
                    # Re-check the resolved path against the kernel
                    new_args = dict(request.args)
                    new_args[spec.resource] = resolved
                    resolved_request = Request(request.tool, new_args, request.step)

                    decision = _pure_authorize(self.contract, self.tools, resolved_request)
                    if not decision.allowed:
                        decision = Decision(
                            False,
                            f"symlink target denied: {raw_path} -> {resolved} ({decision.reason})",
                            "symlink",
                        )
                        self._log.append((request, decision, None))
                        return ExecutionResult(decision)

                    # Budget already checked, symlink resolved and approved.
                    # Record and execute with the resolved request.
                    return self._execute_and_record(request, resolved_request)

        # Step 3: pure kernel auth (budget already passed, no symlink issues)
        # The budget.check() already calls the pure kernel, so if we got here
        # the decision was allowed. But we called budget.check which calls
        # _pure_authorize internally. So decision is already the kernel's answer.
        # decision is currently the "allowed" from budget.check.

        # Step 4 & 5: execute and record
        return self._execute_and_record(request, resolved_request)

    def _execute_and_record(self, original_request, resolved_request):
        """Run the tool, record the call, return the result."""
        tool_fn = self.implementations.get(original_request.tool)

        if tool_fn is None:
            # Authorization-only mode: no implementation registered
            decision = Decision(True, "allowed (no implementation)", "allow")
            self._budget.record(original_request)
            self._log.append((original_request, decision, None))
            return ExecutionResult(decision)

        # Execute the tool
        try:
            result = tool_fn(**dict(resolved_request.args))
            decision = Decision(True, "allowed", "allow")
            self._budget.record(original_request)
            self._log.append((original_request, decision, result))
            return ExecutionResult(decision, result=result)
        except Exception as e:
            # Tool crashed — still record the call (it was attempted)
            decision = Decision(True, "allowed (tool error)", "allow")
            self._budget.record(original_request)
            error_msg = f"{type(e).__name__}: {e}"
            self._log.append((original_request, decision, error_msg))
            return ExecutionResult(decision, error=error_msg)

    # --- Host-facing controls ------------------------------------------------

    def revoke_tool(self, tool_name):
        """Revoke a tool at runtime. Immediate effect."""
        self._budget.revoke_tool(tool_name)

    def revoke_path(self, path):
        """Revoke a path at runtime. Immediate effect."""
        self._budget.revoke_path(path)

    @property
    def stats(self):
        """Current usage snapshot from the budget enforcer."""
        return self._budget.stats

    @property
    def audit_log(self):
        """
        Full audit trail: list of (request, decision, result_or_error).
        Every call — allowed or denied — is recorded.
        """
        return list(self._log)
