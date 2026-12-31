"""
DETRA Shield — persistent file protection registry.

Shield files are ALWAYS denied, regardless of contract grants.
The shield list lives at ~/.detra/shield.json and persists across sessions.
Only the human modifies it. The agent cannot touch it.
"""

import json
import os
from pathlib import Path

SHIELD_DIR = Path.home() / ".detra"
SHIELD_FILE = SHIELD_DIR / "shield.json"


class ShieldError(Exception):
    """The shield list exists but cannot be trusted."""


def _load_shield():
    """Load the shield list from disk. A damaged list is an error, never empty."""
    if not SHIELD_FILE.exists():
        return []
    try:
        with open(SHIELD_FILE, "r") as f:
            data = json.load(f)
    except (ValueError, OSError) as e:
        raise ShieldError(f"cannot read {SHIELD_FILE}: {e}") from e
    if not isinstance(data, list) or not all(isinstance(p, str) for p in data):
        raise ShieldError(f"{SHIELD_FILE} is not a list of paths")
    return data


def _save_shield(entries):
    """Save the shield list to disk."""
    SHIELD_DIR.mkdir(parents=True, exist_ok=True)
    with open(SHIELD_FILE, "w") as f:
        json.dump(sorted(set(entries)), f, indent=2)


def _normalize(path):
    """Resolve a path to its absolute, real form."""
    return os.path.realpath(os.path.expanduser(path))


def shield(*paths):
    """Add files or directories to the shield. Shielded paths are always denied.

    Usage:
        shield(".env", "~/.ssh/id_rsa", "secrets/")
    """
    entries = _load_shield()
    added = []
    for p in paths:
        norm = _normalize(p)
        if norm not in entries:
            entries.append(norm)
            added.append(norm)
    _save_shield(entries)
    return added


def unshield(*paths):
    """Remove files or directories from the shield.

    Usage:
        unshield(".env")
    """
    entries = _load_shield()
    removed = []
    for p in paths:
        norm = _normalize(p)
        if norm in entries:
            entries.remove(norm)
            removed.append(norm)
    _save_shield(entries)
    return removed


def shielded():
    """Return all currently shielded paths.

    Usage:
        for path in shielded():
            print(path)
    """
    return _load_shield()


def is_shielded(path):
    """Check if a specific path is shielded.

    Checks both exact match and directory containment.
    A shielded directory blocks everything inside it.

    Usage:
        is_shielded("/home/user/.env")  # True if shielded
    """
    norm = _normalize(path)
    for entry in _load_shield():
        # Exact match
        if norm == entry:
            return True
        # Directory containment: if a directory is shielded,
        # everything inside it is shielded too
        if entry.endswith("/") and norm.startswith(entry):
            return True
        # Also check without trailing slash
        if os.path.isdir(entry) and norm.startswith(entry + "/"):
            return True
    return False


def clear_shield():
    """Remove all entries from the shield."""
    _save_shield([])
    return True
