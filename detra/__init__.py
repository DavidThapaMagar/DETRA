"""DETRA: Deterministic Runtime Authorization."""

__version__ = "0.2.2"

from .kernel import (
    HIGH, LOW, MEDIUM,
    Decision, Request, TaskContract, ToolSpec,
    authorize, tool_table,
)
from .paths import resolve_path, safe_authorize
from .budget import BudgetEnforcer
from .enforcer import ToolEnforcer, ExecutionResult
from .shield import shield, unshield, shielded, is_shielded, clear_shield
from .scanner import scan
from . import contracts

__all__ = [
    "__version__",
    "HIGH", "LOW", "MEDIUM",
    "Decision", "Request", "TaskContract", "ToolSpec",
    "authorize", "tool_table",
    "resolve_path", "safe_authorize",
    "BudgetEnforcer",
    "ToolEnforcer", "ExecutionResult",
    "shield", "unshield", "shielded", "is_shielded", "clear_shield",
    "scan",
    "contracts",
]
