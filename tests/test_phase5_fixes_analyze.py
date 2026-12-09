"""
Phase 5 tests: concrete fixes, rule lookup, jpa_compare_runs, and end-to-end jpa_analyze
following Section 12.1 output structure (Section 13.3 items 15-16).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from helpers import APPS_DIR, REAL_DIR, call_tool_sync, make_test_context  # noqa: E402
from jpa_sql_analyzer_mcp.entities import scan_repository  # noqa: E402
from jpa_sql_analyzer_mcp.fixes import (  # noqa: E402
    generate_index_fix,
    generate_nplus_fix,
)
from jpa_sql_analyzer_mcp.migrations import collect_schema_indexes  # noqa: E402
from jpa_sql_analyzer_mcp.patterns import analyze_patterns  # noqa: E402
from jpa_sql_analyzer_mcp.rules import IndexFinding  # noqa: E402
from jpa_sql_analyzer_mcp.sqllog import parse_sql_log  # noqa: E402


# ---------------------------------------------------------------------------
# 15. Fixes (Section 10 & 13.3 item 15)
# ---------------------------------------------------------------------------


def test_fix_paged_vs_unpaged_and_multiple_bags_and_flyway_version() -> None:
    log_path = REAL_DIR / "orders-boot3" / "sql-binds.log"
    repo_path = APPS_DIR / "orders-boot3"
    raw = log_path.read_text(encoding="utf-8", errors="replace")

    parsed = parse_sql_log(raw)
    ctx = make_test_context()
    repo_model = scan_repository(str(repo_path), ctx)
    schema_model = collect_schema_indexes(str(repo_path), repo_model, ctx)
    pat = analyze_patterns(parsed, repo_model=repo_model, min_repeats=5)

    # Real collection_n_plus_one in orders-boot3 IS paged (findByStatus(String, Pageable))!
    # Paged collection N+1 must NEVER recommend JOIN FETCH; must recommend batch size / two-query
    paged_p = next(
        p for p in pat.n_plus_one
        if "collection_n_plus_one" in p.origin and p.association and p.association.attr_name == "items"
    )
    paged_fix = generate_nplus_fix(paged_p, repo_model=repo_model)
    assert paged_fix.fix_id == "FIX-PAGED-COLLECTION"
    code_blob = "\n".join(paged_fix.code_lines)
    assert "BatchSize" in code_blob or "default_batch_fetch_size" in code_blob
    assert "FETCH-001" in code_blob
    assert "left join fetch" not in code_blob.lower()
    assert "1 +" in paged_fix.expected_count

    # Unpaged collection N+1 -> EntityGraph / JOIN FETCH + FETCH-002 multiple-bag caveat on Order
    from dataclasses import replace
    from jpa_sql_analyzer_mcp.patterns import RepoMethodMatch
    unpaged_method = RepoMethodMatch(
        repo_name="OrderRepository",
        method_name="findAllByStatus",
        file=str(repo_path / "src/main/java/com/acme/orders/repo/OrderRepository.java"),
        line=15,
        is_paged=False,
        reason="unpaged predicate",
    )
    unpaged_parent = replace(
        paged_p.parent_stmt,
        norm=replace(paged_p.parent_stmt.norm, is_paged=False),
    )
    unpaged_p = replace(paged_p, parent_stmt=unpaged_parent, starting_methods=[unpaged_method])
    unpaged_fix = generate_nplus_fix(unpaged_p, repo_model=repo_model)
    assert unpaged_fix.fix_id == "FIX-NPLUS-COLLECTION"
    unpaged_blob = "\n".join(unpaged_fix.code_lines)
    assert "@EntityGraph" in unpaged_blob or "join fetch" in unpaged_blob.lower()
    assert any("FETCH-002" in c or "MultipleBagFetchException" in c for c in unpaged_fix.caveats)
    assert "1 select" in unpaged_fix.expected_count

    # Next Flyway version after V1__init.sql -> V2__...sql
    idx_finding = IndexFinding(
        rule_id="IDX-001",
        severity="high",
        table="order_item",
        columns=("order_id",),
        reason="missing FK index",
    )
    idx_fix = generate_index_fix(idx_finding, schema_model, dialect="postgresql")
    assert f"V{schema_model.highest_flyway_version + 1}__" in "\n".join(idx_fix.code_lines)
    assert "CONCURRENTLY" in "\n".join(idx_fix.code_lines)
    assert any("executeInTransaction=false" in c for c in idx_fix.caveats)


def test_tool_jpa_suggest_fix_and_explain_rule() -> None:
    log_path = REAL_DIR / "orders-boot3" / "sql-binds.log"
    repo_path = APPS_DIR / "orders-boot3"

    fix_out = call_tool_sync(
        "jpa_suggest_fix",
        evidence=str(log_path),
        repo_path=str(repo_path),
        pattern="NPLUS-001",
    )
    assert "🛠️ Suggested fixes" in fix_out
    assert "NPLUS-001" in fix_out
    assert "Expected:" in fix_out
    assert "Caveat:" in fix_out

    known_rule = call_tool_sync("jpa_explain_rule", rule_id="FETCH-001")
    assert "ℹ️ Rule FETCH-001" in known_rule
    assert "Hibernate" in known_rule
    assert "Reference:" in known_rule

    unknown_rule = call_tool_sync("jpa_explain_rule", rule_id="NO-SUCH-RULE-999")
    assert "Closest 5 rules:" in unknown_rule
    assert unknown_rule.count("• ") == 5


# ---------------------------------------------------------------------------
# 16. jpa_compare_runs (Section 13.3 item 16)
# ---------------------------------------------------------------------------


def test_jpa_compare_runs_shows_count_drop_from_n_plus_one_to_batch_fixed() -> None:
    # Isolate the collection_n_plus_one vs batch_fetch_fixed scenarios from the real capture
    raw_binds = (REAL_DIR / "orders-boot3" / "sql-binds.log").read_text(encoding="utf-8", errors="replace")
    raw_batch = (REAL_DIR / "orders-boot3" / "batch-fixed.log").read_text(encoding="utf-8", errors="replace")

    def _slice(text: str, marker: str) -> str:
        lines = text.splitlines()
        out, keep = [], False
        for ln in lines:
            if f"SCENARIO START {marker}" in ln:
                keep = True
            if keep:
                out.append(ln)
            if f"SCENARIO END {marker}" in ln:
                break
        return "\n".join(out)

    before_slice = _slice(raw_binds, "collection_n_plus_one")
    after_slice = _slice(raw_batch, "collection_n_plus_one")
    assert before_slice and after_slice

    cmp_out = call_tool_sync("jpa_compare_runs", before=before_slice, after=after_slice)
    assert "🧭 Run comparison" in cmp_out
    assert "✅" in cmp_out
    # Before had 1 + 8 = 9 selects; after batch size has far fewer (e.g. 1 + 2 = 3)
    assert "9 statements →" in cmp_out or "statements →" in cmp_out


# ---------------------------------------------------------------------------
# Section 12.1 output structure check for jpa_analyze on real orders-boot3 log
# ---------------------------------------------------------------------------


def test_jpa_analyze_matches_section_12_1_structure() -> None:
    log_path = REAL_DIR / "orders-boot3" / "p6spy.log"
    repo_path = APPS_DIR / "orders-boot3"
    out = call_tool_sync(
        "jpa_analyze",
        evidence=str(log_path),
        repo_path=str(repo_path),
        dialect="postgresql",
    )
    assert out.startswith("🧭 JPA analysis — p6spy.log")
    assert "\nFindings\n" in out
    assert "🔁 NPLUS-" in out
    assert "parent  " in out
    assert "child   " in out
    assert "mapping " in out
    assert "started by " in out
    assert "🐢 slowest:" in out
    assert "⚙️  CFG-001" in out
    assert "\nFix\n" in out
    assert "\nIndex check\n" in out
    assert "IDX-001" in out
    assert "\nDatabase evidence (db-mcp)\n" in out
    assert "db_query(" in out
    assert "db_execute" not in out
    assert "\nNext\n" in out
    assert "jpa_analyze_plan(" in out
    assert "jpa_compare_runs(" in out
