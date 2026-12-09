"""
Index & predicate rules (IDX-001 through IDX-005).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import Optional

from jpa_sql_analyzer_mcp.rules import Match, Rule, Signals, quote_evidence


def _match_idx(sig: Signals, rid: str) -> Optional[Match]:
    hits = [f for f in sig.index_findings if f.rule_id == rid]
    if not hits:
        return None
    top = hits[0]
    ev = [f"{top.table}({', '.join(top.columns)}): {top.reason}"]
    if top.suggested_ddl:
        ev.append(top.suggested_ddl)
    return Match(confidence="high" if top.severity == "high" else "medium", evidence=quote_evidence(*ev))


RULES: tuple[Rule, ...] = (
    Rule(
        id="IDX-001",
        title="Foreign key column has no index",
        category="index",
        what_it_matches="A foreign key column without a leading index in entity mappings, migrations, or DB metadata (PostgreSQL/Oracle/SQL Server).",
        explanation=(
            "PostgreSQL, Oracle, and SQL Server do NOT automatically index foreign-key columns (MySQL InnoDB does). "
            "Every lazy collection load (`where child.fk_id = ?`) and parent delete/update scans the child table without an index."
        ),
        hibernate_versions="Database-side (all Hibernate versions)",
        reference_url="https://www.postgresql.org/docs/current/ddl-constraints.html#DDL-CONSTRAINTS-FK",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Confirm via db-mcp pg_indexes / information_schema.statistics that no index leads with the FK column.",),
        refute=("Refuted on MySQL InnoDB (auto-creates FK indexes) or if an index already starts with this column.",),
        next_steps=("Add a migration creating an index on the FK column (CONCURRENTLY on PostgreSQL production tables).",),
        match=lambda sig: _match_idx(sig, "IDX-001"),
        aliases=("unindexed fk", "missing fk index"),
    ),
    Rule(
        id="IDX-002",
        title="Hot equality predicate has no matching leading index",
        category="index",
        what_it_matches="WHERE equality/IN columns of a query with no index starting with those columns (leftmost-prefix rule).",
        explanation=(
            "A composite B-tree index on (a, b) can serve queries filtering on (a) or (a, b), but not (b) alone. "
            "Hot predicates without a matching leftmost prefix fall back to sequential scans."
        ),
        hibernate_versions="Database-side (all Hibernate versions)",
        reference_url="https://www.postgresql.org/docs/current/indexes-multicolumn.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Run EXPLAIN via db-mcp to confirm sequential/full table scan on the table.",),
        refute=("Refuted if table cardinality is tiny or a covering index exists in the live DB.",),
        next_steps=("Create an index matching the equality columns (putting most selective equality columns first).",),
        match=lambda sig: _match_idx(sig, "IDX-002"),
        aliases=("leftmost prefix", "missing predicate index"),
    ),
    Rule(
        id="IDX-003",
        title="Leading-wildcard LIKE '%...' prevents B-tree index usage",
        category="index",
        what_it_matches="A LIKE or ILIKE predicate with a leading '%' or '_' wildcard literal.",
        explanation=(
            "Standard B-tree indexes only support prefix matches ('abc%'). A leading wildcard ('%abc') forces a full index or table scan."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://www.postgresql.org/docs/current/pgtrgm.html",
        fix_id="FIX-WILDCARD-LIKE",
        confirm=("Confirm whether prefix-only search suffices or substring matching is required.",),
        refute=("Refuted if a PostgreSQL GIN/GiST pg_trgm index is defined on the column.",),
        next_steps=("Use prefix search where possible, or add a GIN trigram index (PostgreSQL pg_trgm) / full-text index.",),
        match=lambda sig: _match_idx(sig, "IDX-003"),
        aliases=("leading wildcard", "like %"),
    ),
    Rule(
        id="IDX-004",
        title="Function on indexed column (e.g. lower(col)) bypasses plain B-tree index",
        category="index",
        what_it_matches="A WHERE predicate wrapping a column in a function such as lower(col) = ? without a matching expression index.",
        explanation=(
            "Applying lower(), upper(), trim(), or date_trunc() to a column prevents the planner from using a plain index on col."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://www.postgresql.org/docs/current/indexes-expressional.html",
        fix_id="FIX-EXPRESSION-INDEX",
        confirm=("Confirm no expression index or case-insensitive collation index exists on that expression.",),
        refute=("Refuted if an expression index on lower(col) or citext column type is used.",),
        next_steps=("Create an expression index on lower(col) (PostgreSQL) or use a generated column (MySQL).",),
        match=lambda sig: _match_idx(sig, "IDX-004"),
        aliases=("function on column", "lower(col)", "expression index"),
    ),
    Rule(
        id="IDX-005",
        title="ORDER BY ... LIMIT has no supporting index",
        category="index",
        what_it_matches="A paged query with ORDER BY columns not covered after equality predicates by any index.",
        explanation=(
            "Without an index matching (equality_cols..., order_by_cols...), the database must read and sort all matching rows before applying LIMIT."
        ),
        hibernate_versions="5.x, 6.x",
        reference_url="https://www.postgresql.org/docs/current/indexes-ordering.html",
        fix_id="FIX-CREATE-INDEX",
        confirm=("Confirm EXPLAIN shows an explicit Sort / filesort node before Limit.",),
        refute=("Refuted if an index covers equality predicates followed by the ORDER BY columns.",),
        next_steps=("Add a composite index (equality_cols, order_by_cols) to allow top-N index scan.",),
        match=lambda sig: _match_idx(sig, "IDX-005"),
        aliases=("order by limit index", "filesort index"),
    ),
)
