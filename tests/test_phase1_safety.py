"""
Phase 1 tests: path guard, safety, redaction, evidence loader, logformat, hints, and server check.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import gzip
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jpa_sql_analyzer_mcp import server  # noqa: E402
from jpa_sql_analyzer_mcp.context import JpaContext, Settings  # noqa: E402
from jpa_sql_analyzer_mcp.evidence import load_evidence  # noqa: E402
from jpa_sql_analyzer_mcp.hints import call, clip, plural  # noqa: E402
from jpa_sql_analyzer_mcp.logformat import parse_log_lines, parse_log_timestamp  # noqa: E402
from jpa_sql_analyzer_mcp.redact import format_bind_value, redact_text  # noqa: E402
from jpa_sql_analyzer_mcp.safety import PathGuardError, SafetyError, resolve_allowed, run_git, run_tool  # noqa: E402


def test_path_guard_rejects_outside_roots_and_dangerous_paths(tmp_path: Path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    inside_file = allowed / "app.log"
    inside_file.write_text("ok", encoding="utf-8")
    outside_file = outside / "secret.log"
    outside_file.write_text("secret", encoding="utf-8")

    assert resolve_allowed(inside_file, (allowed,)) == inside_file.resolve()

    with pytest.raises(PathGuardError):
        resolve_allowed(outside_file, (allowed,))
    with pytest.raises(PathGuardError):
        resolve_allowed(str(allowed / ".." / "outside" / "secret.log"), (allowed,))
    with pytest.raises(PathGuardError):
        resolve_allowed("\\\\.\\PhysicalDrive0", (allowed,))
    with pytest.raises(PathGuardError):
        resolve_allowed("\\\\server\\share\\file.log", (allowed,))
    with pytest.raises(PathGuardError):
        resolve_allowed("bad\x00path.log", (allowed,))


def test_symlink_escape_rejected(tmp_path: Path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.log"
    secret.write_text("nope", encoding="utf-8")
    link = allowed / "escape.log"
    try:
        os.symlink(secret, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated privileges on this OS: {exc}")

    with pytest.raises(PathGuardError):
        resolve_allowed(link, (allowed,))


def test_read_only_git_subcommands_only(tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(tmp_path.resolve(),), cache_dir=(tmp_path / "cache").resolve()))
    with pytest.raises(SafetyError):
        run_git(["checkout", "main"], tmp_path, ctx)
    with pytest.raises(SafetyError):
        run_git(["blame", "Foo.java"], tmp_path, ctx)
    with pytest.raises(SafetyError):
        run_tool(["python", "-V"], tmp_path)


def test_redaction_and_bind_value_formatting():
    raw = (
        "jdbc:postgresql://dbhost:5432/orders?user=appuser&password=SuperSecret123 "
        "Authorization: Bearer tok_12345 "
        "card=4111-1111-1111-1111 company=Acme Order.java:41"
    )
    red = redact_text(raw)
    assert "SuperSecret123" not in red
    assert "tok_12345" not in red
    assert "4111-1111-1111-1111" not in red
    assert "****1111" in red
    assert "company=Acme" in red
    assert "Order.java:41" in red

    assert format_bind_value(42, "BIGINT", col_name="customer_id", show_bind_values=True) == "42"
    assert format_bind_value(42, "BIGINT", col_name="customer_id", show_bind_values=False) == "<BIGINT>"
    assert format_bind_value("mysecret", "VARCHAR", col_name="api_token", show_bind_values=True) == "***"
    assert format_bind_value("mysecret", "VARCHAR", col_name="api_token", for_db_query=True) == "<a real api_token>"
    assert format_bind_value(42, "BIGINT", col_name="customer_id", show_bind_values=False, for_db_query=True) == "42"


def test_evidence_supports_csv_gz_and_rejects_zip(tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(tmp_path.resolve(),), cache_dir=(tmp_path / "cache").resolve()))
    csv_f = tmp_path / "pg_stat.csv"
    csv_f.write_text("query,calls,total_exec_time\nselect 1,10,5.2\n", encoding="utf-8")
    ev_csv = load_evidence(str(csv_f), ctx)
    assert "select 1" in ev_csv.text

    gz_f = tmp_path / "app.log.gz"
    with gzip.open(gz_f, "wb") as gz:
        gz.write(b"2026-12-08T10:00:00.000Z DEBUG 1 --- [main] org.hibernate.SQL : select 1\n")
    ev_gz = load_evidence(str(gz_f), ctx)
    assert "org.hibernate.SQL" in ev_gz.text

    zip_f = tmp_path / "bundle.zip"
    zip_f.write_bytes(b"PK\x03\x04")
    with pytest.raises(SafetyError, match="Unzip it first"):
        load_evidence(str(zip_f), ctx)


def test_logformat_parses_spring_boot_and_continuations():
    raw = (
        "2026-12-08T10:15:30.123+05:30 DEBUG 12345 --- [orders] [http-nio-8080-exec-3] org.hibernate.SQL : \n"
        "    select\n"
        "        o1_0.id\n"
        "    from\n"
        "        orders o1_0\n"
    )
    lines = parse_log_lines(raw)
    assert len(lines) == 5
    assert lines[0].thread == "http-nio-8080-exec-3"
    assert lines[0].logger == "org.hibernate.SQL"
    assert lines[1].is_continuation is True
    assert lines[1].thread == "http-nio-8080-exec-3"
    assert parse_log_timestamp("2026-12-08T10:15:30.123+05:30") is not None


def test_hints_and_check_environment():
    assert call("jpa_analyze", evidence="app.log", repo_path=None) == "jpa_analyze(evidence='app.log', repo_path=<git repo folder>)"
    assert plural(1, "query", "queries") == "1 query"
    assert plural(2, "query", "queries") == "2 queries"
    assert clip("abcdefghij", 6) == "abcde…"

    out = asyncio.run(server.jpa_check_environment())
    assert "jpa-sql-analyzer-mcp v1.0.0" in out
    assert "Next" in out
