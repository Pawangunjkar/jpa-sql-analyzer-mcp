"""
Phase 4 tests: EXPLAIN request generation and multi-dialect execution plan analysis (Section 13.3 items 13-14).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from helpers import DOCS_DIR, REAL_DIR, call_tool_sync  # noqa: E402
from jpa_sql_analyzer_mcp.plans import (  # noqa: E402
    analyze_plan,
    build_explain_request,
    replace_positional_params,
)
from jpa_sql_analyzer_mcp.sqllog import BindParam  # noqa: E402


# ---------------------------------------------------------------------------
# 13. EXPLAIN request generation
# ---------------------------------------------------------------------------


def test_replace_positional_params_skips_strings_and_comments() -> None:
    sql = "/* ? comment */ select '?' as q, t.note from orders t where t.status = ? and t.id = ? -- trailing ?"
    out, count = replace_positional_params(sql, style="named")
    assert count == 2
    assert "'?'" in out
    assert "/* ? comment */" in out
    assert "t.status = :p1 and t.id = :p2" in out


def test_explain_request_params_json_types_and_secret_masking() -> None:
    sql = "select id, email from users where id = ? and active = ? and password = ? and total > ?"
    binds = [
        BindParam(1, "BIGINT", "42"),
        BindParam(2, "BOOLEAN", "true"),
        BindParam(3, "VARCHAR", "s3cr3tPass!"),
        BindParam(4, "DECIMAL", "19.95"),
    ]
    req = build_explain_request(sql, binds=binds, dialect="postgresql", db_session="prod-ro")
    params = json.loads(req.params_json)
    assert params["p1"] == 42 and isinstance(params["p1"], int)
    assert params["p2"] is True and isinstance(params["p2"], bool)
    assert "<a real" in params["p3"]
    assert "s3cr3tPass!" not in req.params_json
    assert params["p4"] == 19.95 and isinstance(params["p4"], float)
    assert "EXPLAIN (FORMAT JSON)" in req.explain_sql
    assert "db_execute" not in req.explain_call
    assert any("pg_indexes" in c for c in req.index_calls)
    assert not req.needs_db_status


def test_explain_request_postgresql_generic_plan_when_binds_missing() -> None:
    sql = "select i1_0.id from order_item i1_0 where i1_0.order_id = ?"
    req = build_explain_request(sql, binds=None, dialect="postgresql", analyze=False)
    assert req.uses_generic_plan is True
    assert "EXPLAIN (GENERIC_PLAN, FORMAT JSON)" in req.explain_sql
    assert "$1" in req.explain_sql
    assert req.params_json == "{}"
    assert any("16+" in n for n in req.notes)
    assert req.needs_db_status is True


def test_explain_request_analyze_only_for_select() -> None:
    sel = build_explain_request(
        "select * from order_item where order_id = ?",
        binds=[BindParam(1, "BIGINT", "10")],
        dialect="postgresql",
        analyze=True,
    )
    assert sel.analyze_applied is True
    assert "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)" in sel.explain_sql
    assert any("actually executes" in n for n in sel.notes)

    for write_sql in (
        "insert into order_item (order_id, qty) values (?, ?)",
        "update order_item set qty = ? where id = ?",
        "delete from order_item where id = ?",
    ):
        wr = build_explain_request(write_sql, dialect="postgresql", analyze=True)
        assert wr.analyze_applied is False
        assert "ANALYZE" not in wr.explain_sql.upper()
        assert wr.analyze_refused_reason != ""


def test_explain_request_dialects_mysql_sqlite_oracle_sqlserver() -> None:
    sql = "select * from order_item where order_id = ?"
    binds = [BindParam(1, "BIGINT", "7")]

    my_est = build_explain_request(sql, binds=binds, dialect="mysql", analyze=False)
    assert my_est.explain_sql.startswith("EXPLAIN FORMAT=JSON ")
    assert any("information_schema.statistics" in c for c in my_est.index_calls)

    my_ana = build_explain_request(sql, binds=binds, dialect="mysql", analyze=True)
    assert my_ana.explain_sql.startswith("EXPLAIN ANALYZE ")

    sq = build_explain_request(sql, binds=binds, dialect="sqlite", analyze=False)
    assert sq.explain_sql.startswith("EXPLAIN QUERY PLAN ")
    assert any("pragma_index_list('order_item')" in c for c in sq.index_calls)

    ora = build_explain_request(sql, binds=binds, dialect="oracle")
    assert ora.explain_call == ""
    assert any("EXPLAIN PLAN FOR" in s for s in ora.manual_statements)
    assert any("DBMS_XPLAN" in s for s in ora.manual_statements)

    ms = build_explain_request(sql, binds=binds, dialect="sqlserver")
    assert ms.explain_call == ""
    assert any("SHOWPLAN_TEXT ON" in s for s in ms.manual_statements)


def test_tool_jpa_explain_request_with_fingerprint_and_real_log() -> None:
    log_path = REAL_DIR / "orders-boot3" / "sql-binds.log"
    # Extract a real fingerprint using analyze/parse_sql_log or pass SQL directly
    from jpa_sql_analyzer_mcp.sqllog import parse_sql_log

    parsed = parse_sql_log(log_path.read_text(encoding="utf-8", errors="replace"))
    child_stmt = next(
        s for s in parsed.active_statements
        if s.norm.kind == "select" and any(t == "order_item" for t, _ in s.norm.tables) and s.binds
    )
    out = call_tool_sync(
        "jpa_explain_request",
        sql_or_group=child_stmt.norm.fingerprint,
        dialect="postgresql",
        evidence=str(log_path),
    )
    assert "Database evidence (db-mcp)" in out
    assert "db_status()" in out
    assert "db_query(" in out
    assert "EXPLAIN (FORMAT JSON)" in out
    assert "db_execute" not in out


# ---------------------------------------------------------------------------
# 14. Execution plan analysis (generated SQLite, db-mcp JSON, docs PG/MySQL/Oracle/MSSQL)
# ---------------------------------------------------------------------------


def test_analyze_plan_real_db_mcp_sqlite_wrappers() -> None:
    sql = "select i1_0.id from order_item i1_0 where i1_0.order_id = ?"
    scan_json = (REAL_DIR / "db_mcp_sqlite_explain_scan.json").read_text(encoding="utf-8")
    res_scan = analyze_plan(scan_json, sql=sql)
    assert res_scan.dialect == "sqlite"
    assert res_scan.is_measured is False
    assert any(f.rule_id == "PLAN-006" for f in res_scan.findings)
    assert any("CREATE INDEX idx_order_item_order_id ON order_item (order_id)" in d for d in res_scan.suggested_indexes)

    idx_json = (REAL_DIR / "db_mcp_sqlite_explain_index.json").read_text(encoding="utf-8")
    res_idx = analyze_plan(idx_json, sql=sql)
    assert res_idx.dialect == "sqlite"
    assert not any(f.rule_id == "PLAN-006" for f in res_idx.findings)


def test_analyze_plan_generated_live_sqlite_plans() -> None:
    """Generate real SQLite plans via stdlib sqlite3 before and after CREATE INDEX."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT)")
    conn.execute("CREATE TABLE order_item (id INTEGER PRIMARY KEY, order_id INTEGER, sku TEXT)")
    sql = "SELECT i1_0.id FROM order_item i1_0 WHERE i1_0.order_id = 42"

    rows_scan = [
        {"id": r[0], "parent": r[1], "notused": r[2], "detail": r[3]}
        for r in conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()
    ]
    scan_wrapper = json.dumps({"rowCount": len(rows_scan), "limit": 50, "rows": rows_scan})
    res_before = analyze_plan(scan_wrapper, dialect="sqlite", sql=sql)
    assert any(f.rule_id == "PLAN-006" for f in res_before.findings)

    conn.execute("CREATE INDEX idx_order_item_order_id ON order_item (order_id)")
    rows_idx = [
        {"id": r[0], "parent": r[1], "notused": r[2], "detail": r[3]}
        for r in conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()
    ]
    idx_wrapper = json.dumps({"rowCount": len(rows_idx), "limit": 50, "rows": rows_idx})
    res_after = analyze_plan(idx_wrapper, dialect="sqlite", sql=sql)
    assert not any(f.rule_id == "PLAN-006" for f in res_after.findings)
    conn.close()


def test_analyze_plan_postgresql_json_and_text() -> None:
    pg_json = (DOCS_DIR / "postgresql_explain.json").read_text(encoding="utf-8")
    res = analyze_plan(pg_json, sql="select * from order_item i1_0 where i1_0.order_id = ?")
    assert res.dialect == "postgresql"
    assert res.is_measured is True
    assert res.execution_time_ms == 18.492
    rule_ids = {f.rule_id for f in res.findings}
    assert "PLAN-001" in rule_ids
    assert "PLAN-004" in rule_ids

    pg_txt = (DOCS_DIR / "postgresql_explain.txt").read_text(encoding="utf-8")
    res_txt = analyze_plan(pg_txt)
    assert res_txt.is_measured is False
    txt_ids = {f.rule_id for f in res_txt.findings}
    assert "PLAN-005" in txt_ids
    assert "PLAN-001" in txt_ids

    # Clean PG Index Scan produces no PLAN-001/PLAN-005
    clean_pg = json.dumps([
        {
            "Plan": {
                "Node Type": "Index Scan",
                "Relation Name": "order_item",
                "Index Name": "idx_order_item_order_id",
                "Plan Rows": 5,
                "Actual Rows": 5,
                "Actual Total Time": 0.05,
                "Rows Removed by Filter": 0,
            },
            "Execution Time": 0.08,
        }
    ])
    res_clean = analyze_plan(clean_pg)
    assert res_clean.findings == []


def test_analyze_plan_mysql_oracle_and_sqlserver() -> None:
    my_json = (DOCS_DIR / "mysql_explain.json").read_text(encoding="utf-8")
    res_my = analyze_plan(my_json, sql="select * from order_item where order_id = ?")
    assert res_my.dialect == "mysql"
    assert res_my.is_measured is False
    my_ids = {f.rule_id for f in res_my.findings}
    assert {"PLAN-002", "PLAN-003", "PLAN-004"} <= my_ids

    ora_txt = (DOCS_DIR / "oracle_xplan.txt").read_text(encoding="utf-8")
    res_ora = analyze_plan(ora_txt, sql="select * from order_item where order_id = ?")
    assert res_ora.dialect == "oracle"
    assert res_ora.is_measured is False
    assert any("ORDER_ITEM" in n.relation.upper() for n in res_ora.root_nodes)

    ms_txt = (DOCS_DIR / "sqlserver_showplan.txt").read_text(encoding="utf-8")
    res_ms = analyze_plan(ms_txt, sql="select * from order_item i1_0 where i1_0.order_id = ? order by i1_0.created_at desc")
    assert res_ms.dialect == "sqlserver"
    assert res_ms.is_measured is False
    assert res_ms.suggested_indexes


def test_tool_jpa_analyze_plan_output_format() -> None:
    out = call_tool_sync(
        "jpa_analyze_plan",
        plan=str(REAL_DIR / "db_mcp_sqlite_explain_scan.json"),
        dialect="sqlite",
        sql="select id from order_item where order_id = ?",
    )
    assert "🧮 Execution plan analysis" in out
    assert "Estimated plan only" in out
    assert "PLAN-006" in out
    assert "CREATE INDEX idx_order_item_order_id" in out
    assert "Next" in out
