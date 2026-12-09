"""
Guided MCP Prompts for common JPA/Hibernate SQL performance workflows:
  - jpa_find_n_plus_one
  - jpa_slow_endpoint
  - jpa_check_indexes
  - jpa_verify_fix

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext


def register_prompts(mcp: FastMCP, ctx: JpaContext) -> None:
    """Register the 4 guided JPA performance analysis prompts."""

    @mcp.prompt()
    def jpa_find_n_plus_one(
        evidence: str = "",
        repo_path: str = "",
    ) -> str:
        """Step-by-step playbook to capture Hibernate SQL/bind logs and hunt down N+1 queries."""
        ev = evidence.strip() or "<path to SQL log or pasted log>"
        rp = repo_path.strip() or "<path to Spring Boot repo>"
        return f"""Follow this plan to detect and fix JPA/Hibernate N+1 query patterns:

1. **Enable SQL + bind logging locally / in staging (NEVER leave TRACE bind logging on in prod):**
   - Spring Boot 2.x (Hibernate 5.x):
     ```properties
     logging.level.org.hibernate.SQL=DEBUG
     logging.level.org.hibernate.type.descriptor.sql.BasicBinder=TRACE
     spring.jpa.properties.hibernate.generate_statistics=true
     ```
   - Spring Boot 3.x (Hibernate 6.x):
     ```properties
     logging.level.org.hibernate.SQL=DEBUG
     logging.level.org.hibernate.orm.jdbc.bind=TRACE
     spring.jpa.properties.hibernate.generate_statistics=true
     ```
   - If using a live server log, fetch it via appserver-mcp: `appserver_search_log(query="org.hibernate.SQL")`.

2. **Analyze in one shot:**
   - Call `jpa_analyze(evidence={ev!r}, repo_path={rp!r})`.
   - Or run `jpa_find_n_plus_one(evidence={ev!r}, repo_path={rp!r})` directly for the N+1 tree, entity association, and repository method.

3. **Apply the tailored fix from `jpa_suggest_fix`:**
   - Unpaged collection N+1 → `@EntityGraph` or `JOIN FETCH` (check `FETCH-002` if >1 `List` bag!).
   - Paged collection N+1 → `@BatchSize` / `hibernate.default_batch_fetch_size` or 2-query ID fetch (NEVER `JOIN FETCH` with `Pageable`: `FETCH-001`).
   - EAGER to-one default → `FetchType.LAZY` + explicit `@EntityGraph`.

4. **Check DB plans via db-mcp (read-only):**
   - Run the `Database evidence (db-mcp)` `db_query` calls emitted by `jpa_analyze` / `jpa_explain_request`, then pass the result to `jpa_analyze_plan`.

5. **Prove the improvement:**
   - Re-run the endpoint, capture the after log, and call `jpa_compare_runs(before={ev!r}, after=<after log>)`."""

    @mcp.prompt()
    def jpa_slow_endpoint(
        evidence: str = "",
        repo_path: str = "",
        dialect: str = "postgresql",
    ) -> str:
        """Step-by-step playbook to diagnose a slow JPA endpoint using timings, Session Metrics, and db-mcp EXPLAIN."""
        ev = evidence.strip() or "<path to slow log>"
        rp = repo_path.strip() or "<path to Spring Boot repo>"
        return f"""Diagnose a slow JPA endpoint systematically:

1. **Ensure a timing source is enabled:**
   - Hibernate slow-query log (5.4.5+ / 6.x):
     `spring.jpa.properties.hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS=25`
     `logging.level.org.hibernate.SQL_SLOW=INFO` (Boot 3 uses INFO/WARN on `org.hibernate.SQL_SLOW`)
   - Or attach `p6spy` / `datasource-proxy` in dev/staging.

2. **Run end-to-end triage:**
   - Call `jpa_analyze(evidence={ev!r}, repo_path={rp!r}, dialect={dialect!r})`.
   - Call `jpa_slow_queries(evidence={ev!r}, threshold_ms=50)` to inspect per-fingerprint total, mean, and p95/max timings.
   - If `hibernate.generate_statistics=true` is logged, call `jpa_parse_statistics(evidence={ev!r})`.

3. **Run EXPLAIN through db-mcp:**
   - Take the slowest SELECT fingerprint and call `jpa_explain_request(sql_or_group=<fp>, dialect={dialect!r}, evidence={ev!r}, analyze=True)`.
   - Execute the printed `db_query` calls via `db-mcp`, then feed the output to `jpa_analyze_plan(plan=<db_query json>, dialect={dialect!r})`.

4. **Fix & verify:**
   - Apply the code/index fix and compare before/after with `jpa_compare_runs`."""

    @mcp.prompt()
    def jpa_check_indexes(
        repo_path: str = "",
        evidence: str = "",
        dialect: str = "postgresql",
    ) -> str:
        """Playbook to cross-check hot JPA queries and foreign keys against entity annotations, Flyway/Liquibase migrations, and live DB indexes."""
        rp = repo_path.strip() or "<path to Spring Boot repo>"
        ev = evidence.strip() or "<optional log path>"
        return f"""Audit JPA & database index coverage safely (read-only):

1. **Scan entities & migrations statically:**
   - Call `jpa_scan_entities(repo_path={rp!r})` to inspect `@Table(indexes=...)`, FKs, and fetch defaults.
   - Call `jpa_check_indexes(repo_path={rp!r}, evidence={ev!r})` to check hot predicates, ORDER BY columns, and unindexed FKs (`IDX-001`..`IDX-005`).

2. **Verify against the live database catalog through db-mcp:**
   - Run the index-lookup `db_query` (`pg_indexes`, `information_schema.statistics`, or `pragma_index_list`) generated by `jpa_explain_request`.
   - Pass that JSON back into `jpa_check_indexes(repo_path={rp!r}, evidence={ev!r}, db_indexes=<db_query output>)`.

3. **Apply changes via versioned migrations only (NEVER `db_execute`):**
   - Use the next Flyway version / Liquibase changeSet suggested by `jpa_check_indexes` / `jpa_suggest_fix` (for PostgreSQL `CONCURRENTLY`, include `-- flyway:executeInTransaction=false`).

4. **Confirm plan switch:**
   - Re-run `EXPLAIN` via `db-mcp` and `jpa_analyze_plan` to verify `Seq Scan` / `ALL` / `SCAN` became an index scan."""

    @mcp.prompt()
    def jpa_verify_fix(
        before: str = "",
        after: str = "",
        repo_path: str = "",
    ) -> str:
        """Checklist to prove that a JPA performance fix reduced query counts and latency without regressions."""
        b = before.strip() or "<baseline log>"
        a = after.strip() or "<post-fix log>"
        rp = repo_path.strip() or "<path to Spring Boot repo>"
        return f"""Prove a JPA performance fix cleanly with before/after evidence:

1. **Verify before vs after statement counts and latency:**
   - Call `jpa_compare_runs(before={b!r}, after={a!r})` to get unit-of-work deltas and fingerprint-level reductions.

2. **Confirm zero residual N+1 or fetch regressions:**
   - Call `jpa_find_n_plus_one(evidence={a!r}, repo_path={rp!r})` and confirm N+1 is gone (or mitigated by `@BatchSize`).
   - Run `jpa_analyze(evidence={a!r}, repo_path={rp!r})` to confirm no `FETCH-001` in-memory pagination warnings or `FETCH-002` bag errors remain.

3. **Export the Markdown audit trail:**
   - Call `jpa_report(title="JPA Fix Verification", save=True)` to generate a Markdown report containing Summary, Findings, Fixes, Before/After table, and Redacted SQL Appendix."""
