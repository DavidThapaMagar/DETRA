"""Tests for DETRA 0.2.0: shield, scanner, contracts, CLI."""

import json
import os
import tempfile
import shutil
import pytest

from detra.shield import shield, unshield, shielded, is_shielded, clear_shield, SHIELD_FILE, SHIELD_DIR
from detra.scanner import scan, _check_file
from detra import contracts
from detra.kernel import LOW, MEDIUM, Request, ToolSpec, tool_table, authorize


# ── Shield Tests ──────────────────────────────────────────────

class TestShield:
    """Shield registry: add, remove, query, persist."""

    def setup_method(self):
        """Backup and clear shield before each test."""
        self._backup = None
        if SHIELD_FILE.exists():
            self._backup = SHIELD_FILE.read_text()
        clear_shield()

    def teardown_method(self):
        """Restore shield after each test."""
        if self._backup is not None:
            SHIELD_FILE.write_text(self._backup)
        elif SHIELD_FILE.exists():
            SHIELD_FILE.unlink()

    def test_shield_adds_files(self):
        added = shield("/tmp/test_secret.env")
        assert len(added) == 1
        assert "/tmp/test_secret.env" in added[0] or "test_secret" in added[0]

    def test_shield_no_duplicates(self):
        shield("/tmp/detra_test_a")
        shield("/tmp/detra_test_a")
        entries = shielded()
        # Should only appear once
        count = sum(1 for e in entries if "detra_test_a" in e)
        assert count == 1

    def test_unshield_removes(self):
        shield("/tmp/detra_test_remove")
        assert any("detra_test_remove" in e for e in shielded())
        unshield("/tmp/detra_test_remove")
        assert not any("detra_test_remove" in e for e in shielded())

    def test_is_shielded_exact(self):
        shield("/tmp/detra_exact_test")
        assert is_shielded("/tmp/detra_exact_test")
        assert not is_shielded("/tmp/detra_other_test")

    def test_is_shielded_directory(self, tmp_path):
        secret_dir = tmp_path / "secrets"
        secret_dir.mkdir()
        shield(str(secret_dir))
        assert is_shielded(str(secret_dir / "passwords.txt"))

    def test_shielded_returns_list(self):
        shield("/tmp/detra_list_a", "/tmp/detra_list_b")
        entries = shielded()
        assert isinstance(entries, list)
        assert len(entries) >= 2

    def test_clear_shield(self):
        shield("/tmp/detra_clear_test")
        clear_shield()
        assert shielded() == []

    def test_shield_persists_to_disk(self):
        shield("/tmp/detra_persist_test")
        assert SHIELD_FILE.exists()
        data = json.loads(SHIELD_FILE.read_text())
        assert any("detra_persist_test" in e for e in data)

    def test_shield_multiple_at_once(self):
        added = shield("/tmp/detra_m1", "/tmp/detra_m2", "/tmp/detra_m3")
        assert len(added) == 3


# ── Scanner Tests ─────────────────────────────────────────────

class TestScanner:
    """Auto-detect sensitive files."""

    def test_detects_env(self, tmp_path):
        (tmp_path / ".env").touch()
        results = scan(str(tmp_path))
        assert any(".env" in r["path"] for r in results)

    def test_detects_pem(self, tmp_path):
        (tmp_path / "server.pem").touch()
        results = scan(str(tmp_path))
        assert any("server.pem" in r["path"] for r in results)

    def test_detects_ssh_dir(self, tmp_path):
        ssh = tmp_path / ".ssh"
        ssh.mkdir()
        (ssh / "id_rsa").touch()
        results = scan(str(tmp_path))
        paths = [r["path"] for r in results]
        assert any(".ssh" in p for p in paths)

    def test_detects_credentials_json(self, tmp_path):
        (tmp_path / "credentials.json").touch()
        results = scan(str(tmp_path))
        assert any("credentials.json" in r["path"] for r in results)

    def test_detects_pattern_in_name(self, tmp_path):
        (tmp_path / "my_api_key.txt").touch()
        results = scan(str(tmp_path))
        assert any("api_key" in r["reason"] for r in results)

    def test_ignores_normal_files(self, tmp_path):
        (tmp_path / "readme.txt").touch()
        (tmp_path / "app.py").touch()
        (tmp_path / "index.html").touch()
        results = scan(str(tmp_path))
        assert len(results) == 0

    def test_skips_venv(self, tmp_path):
        venv = tmp_path / ".venv" / "lib"
        venv.mkdir(parents=True)
        (venv / "secret.key").touch()
        results = scan(str(tmp_path))
        assert not any("secret.key" in r["path"] for r in results)

    def test_check_file_returns_none_for_safe(self):
        assert _check_file("app.py") is None
        assert _check_file("readme.md") is None

    def test_check_file_returns_reason_for_sensitive(self):
        assert _check_file(".env") is not None
        assert _check_file("server.pem") is not None
        assert _check_file("my_secret_config.yaml") is not None

    def test_max_depth(self, tmp_path):
        deep = tmp_path
        for i in range(10):
            deep = deep / f"level{i}"
        deep.mkdir(parents=True)
        (deep / ".env").touch()
        # Default depth 5, should not reach level 10
        results = scan(str(tmp_path), max_depth=3)
        assert not any(".env" in r["path"] for r in results)


# ── Contracts Tests ───────────────────────────────────────────

class TestContracts:
    """Pre-built contract templates."""

    def setup_method(self):
        self._backup = None
        if SHIELD_FILE.exists():
            self._backup = SHIELD_FILE.read_text()
        clear_shield()

    def teardown_method(self):
        if self._backup is not None:
            SHIELD_FILE.write_text(self._backup)
        elif SHIELD_FILE.exists():
            SHIELD_FILE.unlink()

    def test_read_only_allows_reads(self, tmp_path):
        c = contracts.read_only(str(tmp_path))
        assert "read_file" in c.tools
        assert "write_file" not in c.tools

    def test_read_only_path(self, tmp_path):
        c = contracts.read_only(str(tmp_path))
        real = os.path.realpath(str(tmp_path))
        assert any(real in p for p in c.read)

    def test_sandbox_allows_read_write(self, tmp_path):
        c = contracts.sandbox(str(tmp_path))
        assert "read_file" in c.tools
        assert "write_file" in c.tools

    def test_web_only_no_filesystem(self):
        c = contracts.web_only("api.example.com")
        assert "http_request" in c.tools
        assert c.read == ()
        assert c.write == ()
        assert "api.example.com" in c.hosts

    def test_shield_auto_excludes(self, tmp_path):
        secret = tmp_path / ".env"
        secret.touch()
        shield(str(secret))
        c = contracts.sandbox(str(tmp_path))
        assert any(str(secret.resolve()) in ex for ex in c.exclude_read)
        assert any(str(secret.resolve()) in ex for ex in c.exclude_write)

    def test_custom_contract(self, tmp_path):
        c = contracts.custom(
            task_id="test",
            tools={"read_file"},
            read=(str(tmp_path) + "/",),
            max_risk=LOW,
        )
        assert c.task_id == "test"
        assert "read_file" in c.tools

    def test_custom_no_auto_shield(self, tmp_path):
        shield("/tmp/detra_no_auto")
        c = contracts.custom(
            task_id="test",
            tools={"read_file"},
            read=(str(tmp_path) + "/",),
            auto_shield=False,
        )
        # Shield entries should NOT be in exclusions
        assert not any("detra_no_auto" in ex for ex in c.exclude_read)

    def test_shield_integration_with_kernel(self, tmp_path):
        """Shield -> contract -> kernel: shielded file is denied even with broad grant."""
        secret = tmp_path / ".env"
        secret.write_text("SECRET=abc123")
        shield(str(secret))

        tools = tool_table(
            ToolSpec("read_file", frozenset({"path"}), frozenset({"path"}),
                     "read", "path", risk=LOW),
        )
        c = contracts.read_only(str(tmp_path))
        
        # Normal file: allowed
        normal = tmp_path / "readme.txt"
        normal.write_text("hello")
        d = authorize(c, tools, Request("read_file", {"path": str(normal.resolve())}))
        assert d.allowed

        # Shielded file: denied
        d = authorize(c, tools, Request("read_file", {"path": str(secret.resolve())}))
        assert not d.allowed


# ── CLI Tests ─────────────────────────────────────────────────

class TestCLI:
    """CLI command dispatch."""

    def setup_method(self):
        self._backup = None
        if SHIELD_FILE.exists():
            self._backup = SHIELD_FILE.read_text()
        clear_shield()

    def teardown_method(self):
        if self._backup is not None:
            SHIELD_FILE.write_text(self._backup)
        elif SHIELD_FILE.exists():
            SHIELD_FILE.unlink()

    def test_cli_shield_and_list(self, capsys):
        from detra.cli import cmd_shield, cmd_shielded
        cmd_shield(["/tmp/detra_cli_test"])
        cmd_shielded([])
        out = capsys.readouterr().out
        assert "detra_cli_test" in out

    def test_cli_scan(self, tmp_path, capsys):
        (tmp_path / ".env").touch()
        from detra.cli import cmd_scan
        cmd_scan([str(tmp_path)])
        out = capsys.readouterr().out
        assert ".env" in out

    def test_cli_version(self, capsys):
        from detra.cli import main
        import sys
        old = sys.argv
        sys.argv = ["detra", "version"]
        main()
        sys.argv = old
        out = capsys.readouterr().out
        from detra import __version__
        assert __version__ in out
