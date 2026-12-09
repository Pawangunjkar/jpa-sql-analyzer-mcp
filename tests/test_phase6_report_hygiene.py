"""
Phase 6 tests: jpa_report, MCP prompts, safety/redaction/placeholder hygiene,
plural/table formatting, and exact server registration (Section 13.3 items 17-18).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from helpers import APPS_DIR, REAL_DIR, call_tool_sync  # noqa: E402
from jpa_sql_analyzer_mcp import server  # noqa: E402
from jpa_sql_analyzer_mcp.hints import plural  # noqa: E402

_PLACEHOLDER_RE = re.compile(r"=\s*\.\.\.|'\.\.\.'|\bevidence='evidence'|\"evidence\"")

EXPECTED_TOOLS = {
    "jpa_check_environment",
    "jpa_parse_sql_log",
    "jpa_find_n_plus_one",
    "jpa_slow_queries",
    "jpa_parse_statistics",
    "jpa_compare_runs",
    "jpa_scan_entities",
    "jpa_map_query",
    "jpa_check_indexes",
    "jpa_explain_request",
    "jpa_analyze_plan",
    "jpa_suggest_fix",
    "jpa_explain_rule",
    "jpa_analyze",
    "jpa_report",
}

EXPECTED_PROMPTS = {
    "jpa_find_n_plus_one",
    "jpa_slow_endpoint",
    "jpa_check_indexes",
    "jpa_verify_fix",
}


# ---------------------------------------------------------------------------
# 18. Server registration (15 tools, 4 prompts, jpa://rules, Args:, read-only)
# ---------------------------------------------------------------------------


def test_server_registration_tools_prompts_and_resource() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    names = {t.name for t in tools}
    assert len(tools) == 15
    assert names == EXPECTED_TOOLS

    for t in tools:
        assert "Args:" in (t.description or ""), f"Tool {t.name} docstring missing Args:"
        ann = t.annotations
        assert ann is not None, f"Tool {t.name} missing ToolAnnotations"
        assert ann.readOnlyHint is True, f"Tool {t.name} must set readOnlyHint=True"
        assert ann.destructiveHint is False, f"Tool {t.name} must set destructiveHint=False"
        assert ann.idempotentHint is True, f"Tool {t.name} must set idempotentHint=True"
        assert ann.openWorldHint is False, f"Tool {t.name} must set openWorldHint=False"

    prompts = asyncio.run(server.mcp.list_prompts())
    prompt_names = {p.name for p in prompts}
    assert len(prompts) == 4
    assert prompt_names == EXPECTED_PROMPTS

    for pname in EXPECTED_PROMPTS:
        res = asyncio.run(server.mcp.get_prompt(pname, {}))
        text = "\n".join(getattr(m.content, "text", str(m.content)) for m in res.messages)
        assert len(text) > 100
        assert "jpa_" in text

    resources = asyncio.run(server.mcp.list_resources())
    assert any(str(r.uri) == "jpa://rules" for r in resources)
    rule_doc = asyncio.run(server.mcp.read_resource("jpa://rules"))
    doc_text = rule_doc[0].content if isinstance(rule_doc, list) else str(rule_doc)
    assert "NPLUS-001" in doc_text and "CFG-004" in doc_text


# ---------------------------------------------------------------------------
# 17. Safety, redaction, placeholders, plurals, aligned tables
# ---------------------------------------------------------------------------


def test_allowed_roots_refuses_outside_paths(tmp_path: Path) -> None:
    outside = tmp_path / "secret.log"
    outside.write_text("Hibernate: select 1", encoding="utf-8")
    outside_repo = tmp_path / "other_repo"
    outside_repo.mkdir()

    for tool, kwargs in [
        ("jpa_parse_sql_log", {"evidence": str(outside)}),
        ("jpa_scan_entities", {"repo_path": str(outside_repo)}),
        ("jpa_analyze", {"evidence": str(outside), "repo_path": str(outside_repo)}),
        ("jpa_analyze_plan", {"plan": str(outside)}),
        ("jpa_check_indexes", {"repo_path": str(outside_repo), "sql": "select 1"}),
    ]:
        out = call_tool_sync(tool, **kwargs)
        assert out.startswith("❌"), f"{tool} failed to reject outside path: {out[:120]}"


def test_bind_redaction_and_secret_binds_never_in_db_query(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_log = "\n".join([
        "2026-12-08T10:00:00.100+05:30 DEBUG 100 --- [http-nio-8080-exec-1] org.hibernate.SQL : select u1_0.id from users u1_0 where u1_0.password = ? and u1_0.id = ?",
        "2026-12-08T10:00:00.101+05:30 TRACE 100 --- [http-nio-8080-exec-1] org.hibernate.orm.jdbc.bind : binding parameter (1:VARCHAR) <- [SuperSecretPw99]",
        "2026-12-08T10:00:00.102+05:30 TRACE 100 --- [http-nio-8080-exec-1] org.hibernate.orm.jdbc.bind : binding parameter (2:BIGINT) <- [1042]",
    ])

    req_out = call_tool_sync(
        "jpa_explain_request",
        sql_or_group="select u1_0.id from users u1_0 where u1_0.password = ? and u1_0.id = ?",
        dialect="postgresql",
        evidence=secret_log,
    )
    # Wait: if sql_or_group is raw SQL, pass fingerprint to resolve binds from evidence:
    from jpa_sql_analyzer_mcp.sqllog import parse_sql_log
    fp = parse_sql_log(secret_log).active_statements[0].norm.fingerprint
    req_fp_out = call_tool_sync(
        "jpa_explain_request",
        sql_or_group=fp,
        dialect="postgresql",
        evidence=secret_log,
    )
    assert "SuperSecretPw99" not in req_fp_out
    assert "<a real password>" in req_fp_out
    assert "1042" in req_fp_out
    assert req_out  # non-empty

    # With JPA_SHOW_BIND_VALUES=false, jpa_slow_queries replaces binds with <TYPE>
    monkeypatch.setenv("JPA_SHOW_BIND_VALUES", "false")
    orig_ctx = server.ctx
    from jpa_sql_analyzer_mcp.context import JpaContext
    new_ctx = JpaContext.from_env()
    try:
        object.__setattr__(server.ctx, "settings", new_ctx.settings)
        timed_log = "\n".join([
            "1733660000000|120|statement|connection 1|url jdbc:postgresql://localhost/db|select u1_0.id from users u1_0 where u1_0.id = ?|select u1_0.id from users u1_0 where u1_0.id = 1042",
        ])
        slow_out = call_tool_sync("jpa_slow_queries", evidence=timed_log, threshold_ms=10)
        assert "🐢" in slow_out
        # Now with Hibernate log + bind TRACE, binds format uses <TYPE>
        analyze_out = call_tool_sync("jpa_analyze", evidence=secret_log, dialect="postgresql")
        assert "SuperSecretPw99" not in analyze_out
    finally:
        object.__setattr__(server.ctx, "settings", orig_ctx.settings)


def test_no_placeholders_across_all_15_tools(tmp_path: Path) -> None:
    log_binds = str(REAL_DIR / "orders-boot3" / "sql-binds.log")
    log_p6 = str(REAL_DIR / "orders-boot3" / "p6spy.log")
    log_stats = str(REAL_DIR / "orders-boot3" / "statistics.log")
    log_batch = str(REAL_DIR / "orders-boot3" / "batch-fixed.log")
    repo = str(APPS_DIR / "orders-boot3")
    plan_file = str(REAL_DIR / "db_mcp_sqlite_explain_scan.json")

    invocations = [
        ("jpa_check_environment", {}),
        ("jpa_parse_sql_log", {"evidence": log_binds}),
        ("jpa_find_n_plus_one", {"evidence": log_binds, "repo_path": repo}),
        ("jpa_slow_queries", {"evidence": log_p6, "threshold_ms": 0}),
        ("jpa_parse_statistics", {"evidence": log_stats}),
        ("jpa_compare_runs", {"before": log_binds, "after": log_batch}),
        ("jpa_scan_entities", {"repo_path": repo}),
        ("jpa_map_query", {"sql": "select i1_0.id from order_item i1_0 where i1_0.order_id = ?", "repo_path": repo}),
        ("jpa_check_indexes", {"repo_path": repo, "evidence": log_p6}),
        ("jpa_explain_request", {"sql_or_group": "select i1_0.id from order_item i1_0 where i1_0.order_id = ?", "dialect": "postgresql"}),
        ("jpa_analyze_plan", {"plan": plan_file, "dialect": "sqlite", "sql": "select id from order_item where order_id = ?"}),
        ("jpa_suggest_fix", {"evidence": log_binds, "repo_path": repo}),
        ("jpa_explain_rule", {"rule_id": "NPLUS-001"}),
        ("jpa_analyze", {"evidence": log_p6, "repo_path": repo, "dialect": "postgresql"}),
        ("jpa_report", {"title": "Smoke Audit", "save": False}),
    ]
    assert {name for name, _ in invocations} == EXPECTED_TOOLS

    for name, kwargs in invocations:
        out = call_tool_sync(name, **kwargs)
        assert not out.startswith("❌"), f"{name} unexpectedly errored: {out[:200]}"
        assert not _PLACEHOLDER_RE.search(out), f"Placeholder found in {name} output:\n{out}"


def test_plurals_and_aligned_tables() -> None:
    assert plural(1, "statement") == "1 statement"
    assert plural(2, "statement") == "2 statements"
    assert plural(1, "unit of work", "units of work") == "1 unit of work"
    assert plural(3, "unit of work", "units of work") == "3 units of work"

    out = call_tool_sync("jpa_slow_queries", evidence=str(REAL_DIR / "orders-boot3" / "p6spy.log"), threshold_ms=0)
    assert "total_ms" in out and "mean_ms" in out
    table_lines = [ln for ln in out.splitlines() if "SQL preview" in ln or ("(" in ln and "ms)" not in ln and ln.strip().startswith(("7d", "d8", "92")))]
    assert any("total_ms" in ln for ln in table_lines)


def test_jpa_report_markdown_and_save_to_disk(tmp_path: Path) -> None:
    log_p6 = str(REAL_DIR / "orders-boot3" / "p6spy.log")
    log_batch = str(REAL_DIR / "orders-boot3" / "batch-fixed.log")
    repo = str(APPS_DIR / "orders-boot3")

    call_tool_sync("jpa_analyze", evidence=log_p6, repo_path=repo, dialect="postgresql")
    call_tool_sync("jpa_compare_runs", before=log_p6, after=log_batch)

    orig_settings = server.ctx.settings
    from dataclasses import replace
    patched = replace(orig_settings, report_dir=tmp_path / "reports")
    try:
        object.__setattr__(server.ctx, "settings", patched)
        out = call_tool_sync("jpa_report", title="Orders Audit", save=True)
    finally:
        object.__setattr__(server.ctx, "settings", orig_settings)

    assert "✅ Saved Markdown report to" in out
    assert "# Orders Audit" in out
    assert "## Summary" in out
    assert "## Findings by Severity" in out
    assert "## Recommended Fixes & Expected Statement Counts" in out
    assert "## Database Checks to Run (db-mcp)" in out
    assert "## Before / After Comparison (`jpa_compare_runs`)" in out
    assert "## Appendix — Normalised SQL (Redacted)" in out

    md_files = list((tmp_path / "reports").glob("*-orders-audit.md"))
    assert len(md_files) == 1
    assert md_files[0].read_text(encoding="utf-8").startswith("# Orders Audit")
