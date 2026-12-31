"""
DETRA Contracts — pre-built contract templates for common scenarios.

Usage:
    from detra import contracts
    contract = contracts.sandbox("/work/myproject/")
    contract = contracts.read_only("/work/myproject/")
    contract = contracts.web_only("api.company.com")
"""

import os
from .kernel import TaskContract, LOW, MEDIUM
from .shield import shielded


def _apply_shield(read=(), write=(), exclude_read=(), exclude_write=()):
    """Merge shielded paths into exclusions automatically."""
    shield_list = shielded()
    # For directories, add trailing slash so kernel's _in_scope catches children
    extra = []
    for p in shield_list:
        extra.append(p)
        if os.path.isdir(p) and not p.endswith("/"):
            extra.append(p + "/")
    extra_exclude = tuple(extra)
    return (
        tuple(exclude_read) + extra_exclude,
        tuple(exclude_write) + extra_exclude,
    )


def read_only(directory, task_id="read-only", max_calls=50):
    """Agent can read a directory, write nothing.

    Usage:
        contract = contracts.read_only("/work/myproject/")
    """
    directory = os.path.realpath(os.path.expanduser(directory))
    if not directory.endswith("/"):
        directory += "/"

    ex_read, ex_write = _apply_shield(read=(directory,))

    return TaskContract(
        task_id=task_id,
        tools=frozenset({"read_file"}),
        read=(directory,),
        exclude_read=ex_read,
        max_risk=LOW,
        max_tool_calls=max_calls,
    )


def sandbox(directory, task_id="sandbox", max_calls=100, max_write_bytes=4096):
    """Agent can read and write inside one folder only.

    Usage:
        contract = contracts.sandbox("/work/myproject/")
    """
    directory = os.path.realpath(os.path.expanduser(directory))
    if not directory.endswith("/"):
        directory += "/"

    ex_read, ex_write = _apply_shield(read=(directory,), write=(directory,))

    return TaskContract(
        task_id=task_id,
        tools=frozenset({"read_file", "write_file"}),
        read=(directory,),
        write=(directory,),
        exclude_read=ex_read,
        exclude_write=ex_write,
        max_risk=MEDIUM,
        max_write_bytes=max_write_bytes,
        max_tool_calls=max_calls,
    )


def web_only(*hosts, task_id="web-only", max_calls=20):
    """Agent can make network requests to specific hosts only. No filesystem.

    Usage:
        contract = contracts.web_only("api.openai.com", "api.company.com")
    """
    ex_read, ex_write = _apply_shield()

    return TaskContract(
        task_id=task_id,
        tools=frozenset({"http_request"}),
        hosts=frozenset(hosts),
        max_risk=MEDIUM,
        max_tool_calls=max_calls,
    )


def custom(task_id, tools, read=(), write=(), hosts=(),
           exclude_read=(), exclude_write=(),
           max_risk=LOW, max_write_bytes=None,
           max_tool_calls=None, max_calls_per_tool=None,
           auto_shield=True, recipients=()):
    """Build a custom contract with optional auto-shielding.

    When auto_shield=True (default), all shielded paths are
    automatically added to exclude_read and exclude_write.

    Usage:
        contract = contracts.custom(
            task_id="my-task",
            tools={"read_file", "write_file"},
            read=("/work/",),
            write=("/work/output/",),
        )
    """
    if auto_shield:
        ex_read, ex_write = _apply_shield(
            read=read, write=write,
            exclude_read=exclude_read, exclude_write=exclude_write,
        )
    else:
        ex_read = tuple(exclude_read)
        ex_write = tuple(exclude_write)

    return TaskContract(
        task_id=task_id,
        tools=frozenset(tools),
        read=tuple(read),
        write=tuple(write),
        exclude_read=ex_read,
        exclude_write=ex_write,
        hosts=frozenset(hosts),
        recipients=frozenset(recipients),
        max_risk=max_risk,
        max_write_bytes=max_write_bytes,
        max_tool_calls=max_tool_calls,
        max_calls_per_tool=max_calls_per_tool,
    )
