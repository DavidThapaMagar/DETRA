"""
DETRA Scanner — auto-detect sensitive files in a directory.

Scans for common secret patterns and suggests files to shield.
The human reviews and approves before anything is locked.
"""

import os
from pathlib import Path

# Exact filenames that are always sensitive
SENSITIVE_NAMES = {
    ".env", ".env.local", ".env.production", ".env.staging",
    ".env.development", ".env.test",
    "credentials.json", "service-account.json",
    ".npmrc", ".pypirc", ".netrc", ".pgpass",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "known_hosts",
    ".htpasswd", "shadow", "passwd",
    "wp-config.php", "config.php",
    "docker-compose.override.yml",
}

# File extensions that indicate secrets
SENSITIVE_EXTENSIONS = {
    ".pem", ".key", ".p12", ".pfx", ".jks",
    ".keystore", ".crt", ".cer",
}

# Directory names that typically hold secrets
SENSITIVE_DIRS = {
    ".ssh", ".gnupg", ".aws", ".azure", ".gcloud",
    ".docker", ".kube", "secrets", "private",
    ".git",
}

# Patterns inside filenames
SENSITIVE_PATTERNS = [
    "secret", "password", "token", "credential",
    "api_key", "apikey", "auth",
]


def scan(directory, max_depth=5):
    """Scan a directory and return a list of potentially sensitive files.

    Args:
        directory: Path to scan.
        max_depth: How deep to recurse (default 5).

    Returns:
        List of dicts: [{"path": "/abs/path", "reason": "why it's sensitive"}]
    """
    directory = os.path.realpath(os.path.expanduser(directory))
    results = []
    seen = set()

    for root, dirs, files in os.walk(directory):
        # Respect max depth
        depth = root[len(directory):].count(os.sep)
        if depth >= max_depth:
            dirs.clear()
            continue

        # Skip venvs and node_modules
        dirs[:] = [d for d in dirs if d not in {
            ".venv", "venv", "node_modules", "__pycache__",
            ".tox", ".mypy_cache", ".pytest_cache",
        }]

        # Check if this directory itself is sensitive
        dirname = os.path.basename(root)
        if dirname in SENSITIVE_DIRS:
            abs_path = os.path.realpath(root)
            if abs_path not in seen:
                seen.add(abs_path)
                results.append({
                    "path": abs_path,
                    "reason": f"sensitive directory: {dirname}/",
                })

        for fname in files:
            full_path = os.path.realpath(os.path.join(root, fname))
            if full_path in seen:
                continue

            reason = _check_file(fname)
            if reason:
                seen.add(full_path)
                results.append({
                    "path": full_path,
                    "reason": reason,
                })

    return results


def _check_file(filename):
    """Check if a filename matches sensitive patterns. Returns reason or None."""
    lower = filename.lower()

    # Exact name match
    if lower in SENSITIVE_NAMES:
        return f"sensitive file: {filename}"

    # Extension match
    _, ext = os.path.splitext(lower)
    if ext in SENSITIVE_EXTENSIONS:
        return f"sensitive extension: {ext}"

    # Pattern match in filename
    for pattern in SENSITIVE_PATTERNS:
        if pattern in lower:
            return f"filename contains '{pattern}'"

    return None
