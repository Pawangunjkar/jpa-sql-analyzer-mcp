"""
Execution plan rules (PLAN-001 through PLAN-006).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_plan(sig: Signals, rid: str) -> Optional[Match]:
    hits = [p for p in sig.plan_findings if p.rule_id == rid]
    if not hits:
        return None
    top = hits[0]
    return Match(
        confidence="high" if top.severity == "high" else "medium",
        evidence=quote_evidence(f"{top.node_type} on {top.relation or 'query'}: {top.reason}"),
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="PLAN-001",
        title="PostgreSQL Seq Scan on a large/filtered relation",
        category="plan",
        what_it_matches="PostgreSQL EXPLAIN node 'Seq Scan' with large estimated/actual rows or filter.",
        explanation="Sequential scan reads the entire heap table because no selective index matches the filter.",
        hibernate_versions="PostgreSQL (all Hibernate versions)",
        reference_url="https://www.postgresql.org/docs/current/using-explain.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Check Filter / Rows Removed by Filter in EXPLAIN (ANALYZE, BUFFERS).",),
        refute=("Refuted on tiny tables (< ~1000 rows) where a Seq Scan is cheaper than index lookup.",),
        next_steps=("Add an index on the filtered column(s) and re-run EXPLAIN.",),
        match=lambda sig: _match_plan(sig, "PLAN-001"),
        aliases=("Seq Scan", "sequential scan"),
    ),
    Rule(
        id="PLAN-002",
        title="MySQL full table scan (access type ALL)",
        category="plan",
        what_it_matches="MySQL EXPLAIN access_type = 'ALL' on a non-trivial table.",
        explanation="Access type ALL reads every row in the table without using an index.",
        hibernate_versions="MySQL 8.x / MariaDB",
        reference_url="https://dev.mysql.com/doc/refman/8.0/en/explain-output.html#explain-join-types",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Check possible_keys and key (null) in MySQL EXPLAIN output.",),
        refute=("Refuted if table has very few rows or query intentionally reads the whole table.",),
        next_steps=("Add an index covering the WHERE/JOIN predicate.",),
        match=lambda sig: _match_plan(sig, "PLAN-002"),
        aliases=("access type ALL", "mysql ALL"),
    ),
    Rule(
        id="PLAN-003",
        title="MySQL Using filesort / Using temporary",
        category="plan",
        what_it_matches="MySQL EXPLAIN showing using_filesort=true or using_temporary_table=true.",
        explanation="MySQL cannot satisfy ORDER BY or GROUP BY from the index order and must allocate a sort buffer or temporary table.",
        hibernate_versions="MySQL 8.x / MariaDB",
        reference_url="https://dev.mysql.com/doc/refman/8.0/en/order-by-optimization.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Confirm ORDER BY / GROUP BY columns follow equality columns in the index.",),
        refute=("Refuted if only a handful of rows remain after an index range scan.",),
        next_steps=("Extend the index with the ORDER BY / GROUP BY columns.",),
        match=lambda sig: _match_plan(sig, "PLAN-003"),
        aliases=("Using filesort", "Using temporary"),
    ),
    Rule(
        id="PLAN-004",
        title="Rows examined / filtered far exceed rows returned",
        category="plan",
        what_it_matches="EXPLAIN ANALYZE where Rows Removed by Filter or rows_examined_per_scan is >> actual rows returned.",
        explanation="The engine scans and discards many rows per returned row, indicating a missing or insufficiently selective index.",
        hibernate_versions="PostgreSQL / MySQL",
        reference_url="https://www.postgresql.org/docs/current/using-explain.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Compare Actual Rows against Rows Removed by Filter / rows_examined.",),
        refute=("Refuted if predicate selectivity genuinely matches most of the table.",),
        next_steps=("Index the selective predicate columns or build a composite index.",),
        match=lambda sig: _match_plan(sig, "PLAN-004"),
        aliases=("rows examined", "rows removed by filter"),
    ),
    Rule(
        id="PLAN-005",
        title="PostgreSQL Nested Loop with large outer side and unindexed inner scan",
        category="plan",
        what_it_matches="PostgreSQL Nested Loop whose outer child has high row estimate and inner child uses Seq Scan.",
        explanation="A Nested Loop re-executes its inner child for each outer row; an inner Seq Scan turns this into O(N * M) I/O.",
        hibernate_versions="PostgreSQL",
        reference_url="https://www.postgresql.org/docs/current/planner-optimizer.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Confirm the inner side of Nested Loop is a Seq Scan with no index on the join key.",),
        refute=("Refuted if inner side uses Index Scan or outer side returns <= 1 row.",),
        next_steps=("Index the join key on the inner table.",),
        match=lambda sig: _match_plan(sig, "PLAN-005"),
        aliases=("Nested Loop", "inner seq scan"),
    ),
    Rule(
        id="PLAN-006",
        title="SQLite SCAN <table> on filtered query",
        category="plan",
        what_it_matches="SQLite EXPLAIN QUERY PLAN detail 'SCAN <table>' (without USING INDEX) on a filtered SQL query.",
        explanation="SQLite is performing a full table scan instead of SEARCH <table> USING INDEX.",
        hibernate_versions="SQLite",
        reference_url="https://www.sqlite.org/eqp.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Confirm the query has a WHERE or JOIN predicate on the scanned table.",),
        refute=("Refuted if the query has no WHERE clause or intentionally reads the whole table.",),
        next_steps=("Add an index on the WHERE/JOIN column and verify SEARCH <table> USING INDEX.",),
        match=lambda sig: _match_plan(sig, "PLAN-006"),
        aliases=("SCAN table", "sqlite scan"),
    ),
)
