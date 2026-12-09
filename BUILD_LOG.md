# Build Log (`jpa-sql-analyzer-mcp`)

Continuous autonomous build log across Phases 1 → 6.

## Phase 1 — Core Scaffold, Safety, Redaction, Evidence & Entrypoint — 2026-12-08 17:38 UTC
Gate: PASSED
Done:
- Initialized `jpa-sql-analyzer-mcp` git repo on `main` with `pyproject.toml`, `uv.lock` pinned to `mcp==1.28.1`, `pydantic==2.13.4`, `pydantic-core==2.46.4`, `anyio==4.16.0`, `LICENSE`, `.gitignore`, `.env.example`, and `DECISIONS.md`.
- Implemented `context.py` (`Settings` for all `JPA_*` environment variables + `JpaContext`), `redact.py` (Luhn, PEM, AWS AKIA, JWT, JDBC user/password, `{AES}`/`{xor}`, bind-value formatting for `JPA_SHOW_BIND_VALUES`), `safety.py` (path guard, bounded walk, read-only git `rev-parse`/`ls-files`/`log`, centralized `@_guarded` redaction + 40 KB clamp), `evidence.py` (text-or-path with `.csv`/`.gz`, `.zip` rejection, UTF-16 BOM, ANSI strip, reverse 1 MB tailing), `hints.py`, and `logformat.py` (timestamps, threads, loggers, MDC, continuation lines).
- Implemented `server.py` (`FastMCP("jpa-sql")`, `jpa_check_environment`, `/health`, loopback-guarded HTTP/Bearer auth + stdio) and `scripts/smoke_stdio.py`.
- Ran `.venv\Scripts\python.exe -m pytest -q` and `.venv\Scripts\python.exe scripts\smoke_stdio.py phase1` (`SMOKE OK (phase1, 1 tool)`).
Tests: 6/7 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: none (Phase 2)
Decisions: DEC-001, DEC-002, DEC-003, DEC-004, DEC-005, DEC-006
Known gaps: none
Next: Phase 2 — Sample Spring Boot apps (`orders-boot2`, `orders-boot3`), `scripts/capture_real_logs.py`, `sqllog.py`, `sqlnorm.py`, `units.py`, `stats.py`, and Logs tools (`jpa_parse_sql_log`, `jpa_slow_queries`, `jpa_parse_statistics`).

## Phase 2 — Sample Apps, Real Captures, SQL Parsers, Units, Stats & Log Tools — 2026-12-08 17:51 UTC
Gate: PASSED
Done:
- Built `tests/fixtures/apps/orders-boot2` (Spring Boot 2.7.18 / Hibernate 5.6.15.Final / `--release 8`) and `tests/fixtures/apps/orders-boot3` (Spring Boot 3.4.1 / Hibernate 6.6.4.Final / `--release 17`) with identical domain, Flyway migrations (indexed vs unindexed FKs), and 10+ named scenarios.
- Ran `scripts/capture_real_logs.py` to capture 9 real log variants per app under `tests/fixtures/real/<app>/` (`sql-binds`, `sql-formatted`, `show-sql`, `statistics`, `slow-query`, `p6spy`, `datasource-proxy`, `batch-fixed`, `sql-p6spy`) plus `tests/fixtures/docs/` (`postgresql_slow.log`, `mysql_slow.log`, `pg_stat_statements_13.csv`, `pg_stat_statements_12.csv`, marked from documentation).
- Implemented `sqlnorm.py` (pure-Python SQL tokenizer, Hibernate 5/6 alias + projection normalization, IN-list collapse, SHA-1 fingerprint, table/predicate/join/order/paging extraction, noise classification), `sqllog.py` (all 9 log sources, bind attachment for H5/H6, cross-logger de-duplication accounting for execution duration, dialect detection), `units.py` (Session Metrics, explicit markers, MDC, thread gap, and low-confidence adjacency), `stats.py` (`Session Metrics`, `HHH000117`, and `logSummary()`), and `log_tools.py` (`jpa_parse_sql_log`, `jpa_slow_queries`, `jpa_parse_statistics`).
Tests: 36/37 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: `orders-boot2/{sql-binds,sql-formatted,show-sql,statistics,slow-query,p6spy,datasource-proxy,batch-fixed,sql-p6spy}.log` and `orders-boot3/{sql-binds,sql-formatted,show-sql,statistics,slow-query,p6spy,datasource-proxy,batch-fixed,sql-p6spy}.log` via `.venv/Scripts/python.exe scripts/capture_real_logs.py` (and `slow-query` with `LOG_QUERIES_SLOWER_THAN_MS=1`)
Decisions: DEC-007, DEC-008, DEC-009
Known gaps: none
Next: Phase 3 — `entities.py`, `naming.py`, `migrations.py`, `patterns.py`, `rules/`, `jpa_find_n_plus_one`, Mapping tools (`jpa_scan_entities`, `jpa_map_query`, `jpa_check_indexes`), and `jpa://rules`.

## Phase 3 — Entity Scanner, Naming, Migrations, Pattern Engine, Rule Catalogue & Mapping Tools — 2026-12-09 14:55 UTC
Gate: PASSED
Done:
- Implemented `naming.py` (`CamelCaseToUnderscoresNamingStrategy` / `SpringPhysicalNamingStrategy` / `PhysicalNamingStrategyStandardImpl`, default join columns/tables), `entities.py` (pure-Python Java/Kotlin `@Entity`/`@MappedSuperclass`/`@Embeddable`, attributes, associations with explicit vs default fetch, bags vs sets, Lombok `@Data`/`@ToString`/`@EqualsAndHashCode` check, Spring Data repository scanner, JPA config + Boot BOM lookup in `~/.m2`, disk cache under `JPA_CACHE_DIR`), and `migrations.py` (`@Table(indexes)` + version-ordered Flyway SQL with `DROP INDEX` + Liquibase XML/YAML/JSON).
- Implemented `patterns.py` (N+1 collection, to-one EAGER/LAZY, inverse 1:1, element collection, nested N+1 trees, batch-fetch mitigation, repeated identical queries, un-batched writes + `GenerationType.IDENTITY`, count queries, pagination-over-fetch warnings, large results, large IN-lists).
- Implemented 33-rule catalogue in `rules/` (`nplus.py`, `fetch.py`, `query.py`, `index.py`, `plan.py`, `config.py`) with `jpa://rules` Markdown resource.
- Implemented `jpa_find_n_plus_one` in `log_tools.py` and `mapping_tools.py` (`jpa_scan_entities`, `jpa_map_query`, `jpa_check_indexes`), wired into `server.py`.
- Added `tests/test_phase3_rules_mapping.py` verifying Section 13.3 items 5, 6, 9–12 and positive/negative fixtures for all 33 rules.
Tests: 47/48 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: verified against `orders-boot2` and `orders-boot3` real logs and sources
Decisions: DEC-010, DEC-011, DEC-012
Known gaps: none
Next: Phase 4 — `plans.py`, `db_tools.py` (`jpa_explain_request`, `jpa_analyze_plan`), db-mcp SQLite output capture, and SQLite/doc plan fixtures.

## Phase 4 — EXPLAIN Request Builder, Multi-Dialect Plan Parser & Database Tools — 2026-12-09 14:55 UTC
Gate: PASSED
Done:
- Implemented `plans.py` (`build_explain_request` converting `?` outside strings/comments to `:pN` or PostgreSQL 16+ `GENERIC_PLAN` `$1..$n`, typed `params_json` with secret-bind `<a real ...>` substitution, `ANALYZE` refusal on non-SELECTs, PostgreSQL/MySQL/SQLite index lookup calls, Oracle `DBMS_XPLAN` & SQL Server `SHOWPLAN_TEXT` multi-statement limitations; `analyze_plan` unwrapping `db-mcp` JSON wrappers, PostgreSQL JSON/text, MySQL JSON, SQLite rows, Oracle/SQL Server text, indented tree, estimate-only disclaimers, `PLAN-001`..`PLAN-006`, alias-to-table resolution against SQL, and `CREATE INDEX` suggestions).
- Implemented `db_tools.py` (`jpa_explain_request`, `jpa_analyze_plan`) and wired `register_db_tools(mcp, ctx)` into `server.py`.
- Added real `db-mcp` SQLite JSON captures (`db_mcp_sqlite_explain_scan.json`, `db_mcp_sqlite_explain_index.json`, `db_mcp_sqlite_indexes.json`), documentation plan fixtures (`postgresql_explain.json`, `postgresql_explain.txt`, `mysql_explain.json`, `oracle_xplan.txt`, `sqlserver_showplan.txt`), shared `tests/helpers.py`, and `tests/test_phase4_plans.py` (Section 13.3 items 13–14 + dynamic live `sqlite3` `EXPLAIN QUERY PLAN` generation).
Tests: 58/59 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: `db_mcp_sqlite_explain_scan.json`, `db_mcp_sqlite_explain_index.json`, `db_mcp_sqlite_indexes.json` (captured in-process from `db-mcp` `db_query` on SQLite); doc fixtures added under `tests/fixtures/docs/` and documented in `tests/fixtures/README.md`
Decisions: DEC-013
Known gaps: none
Next: Phase 5 — `fixes.py`, `fix_tools.py` (`jpa_suggest_fix`, `jpa_explain_rule`), `jpa_compare_runs`, and `analyze_tools.py` (`jpa_analyze`).

## Phase 5 — Fix Generator, Compare Runs, Rule Lookup & End-to-End Analyzer — 2026-12-09 14:59 UTC
Gate: PASSED
Done:
- Implemented `fixes.py` (pagination-aware collection fixes avoiding `JOIN FETCH` when paged via `@BatchSize` / `default_batch_fetch_size` or two-query ID pattern, unpaged `@EntityGraph` / `JOIN FETCH` + `FETCH-002` multiple-bag / `FETCH-003` Cartesian caveats, `ManyToOne`/`OneToOne` EAGER -> LAZY + `LazyInitializationException` caveat, inverse `@OneToOne(mappedBy)` `@MapsId` / bytecode enhancement, read-only interface projection, JDBC batching + `IDENTITY` -> `SEQUENCE`, repeated query hoisting without blind L2C, `Page` -> `Slice`, Flyway next-version & `CONCURRENTLY` index DDL, `open-in-view=false` with controller entity-return list).
- Implemented `fix_tools.py` (`jpa_suggest_fix`, `jpa_explain_rule` returning exact rule cards or closest 5 matches) and upgraded `lookup_rule` in `rules/__init__.py` to always return 5 suggestions for unknown ids.
- Added `jpa_compare_runs` to `log_tools.py` (unit-of-work + per-fingerprint count and timing deltas, stored on `ctx.last_comparison`).
- Implemented `analyze_tools.py` (`jpa_analyze` implementing Section 12.1 structure with 60s time budget, complete SQL in `Database evidence (db-mcp)`, and `ctx.last_analysis` snapshot) and wired `fix_tools` & `analyze_tools` into `server.py`.
- Added `tests/test_phase5_fixes_analyze.py` (Section 13.3 items 15–16 and Section 12.1 output structure on `orders-boot3`).
Tests: 62/63 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: verified fixes, `jpa_compare_runs`, and `jpa_analyze` directly on `orders-boot3/sql-binds.log`, `orders-boot3/batch-fixed.log`, and `orders-boot3/p6spy.log`
Decisions: none (existing DEC-001..DEC-013 applied)
Known gaps: none
Next: Phase 6 — `jpa_report`, `prompts.py`, `README.md`, `CHANGELOG.md`, safety/hygiene/registration tests, `uv build` wheel verification, `smoke_stdio.py` against fresh wheel venv, and full Phase 6 self-review on every real capture over stdio.

## Phase 6 — Report, Prompts, Docs, Packaging, Hygiene & Self-Review — 2026-12-09 15:04 UTC
Gate: PASSED
Done:
- Implemented `jpa_report(title="", save=False)` in `analyze_tools.py` (Summary, Findings by severity, Fixes with code, Expected counts, Database checks, optional `jpa_compare_runs` before/after table, redacted Normalised SQL appendix, and `<JPA_REPORT_DIR>/<UTC>-<slug>.md` file export).
- Implemented 4 MCP prompts in `prompts.py` (`jpa_find_n_plus_one`, `jpa_slow_endpoint`, `jpa_check_indexes`, `jpa_verify_fix`) and wired into `server.py`.
- Wrote full `README.md` (with Boot 2/3 capture guides, p6spy/datasource-proxy setup, TRACE bind warning, db-mcp & appserver-mcp integration, worked `orders-boot3` example, configuration, safety, and limitations) and `CHANGELOG.md` (`1.0.0`).
- Added `tests/test_phase6_report_hygiene.py` covering Section 13.3 items 17 & 18 (15 tools, 4 prompts, `jpa://rules`, `Args:` + read-only annotations, outside-root refusal, `JPA_SHOW_BIND_VALUES=false`, secret masking in `db_query`, placeholder-free check across all 15 tools, plurals/alignment, `jpa_report` disk save).
- Built sdist and wheel via `uv build`, installed `dist/jpa_sql_analyzer_mcp-1.0.0-py3-none-any.whl` into fresh `.venv-wheel` with Section 2 pinned packages, and verified `PYTHONIOENCODING=utf-8 .venv-wheel\Scripts\python.exe scripts\smoke_stdio.py` -> `SMOKE OK`.

### Phase 6 Self-Review Checklist (Sections 6, 8, 9, 10, 11, 12 against code + stdio output inspection)
- Section 6 (Safety): ✅ Read-only tools with `ToolAnnotations(readOnlyHint=True)`, path guard (`resolve_allowed`), hardened git (`rev-parse`/`ls-files`/`log`), central `@_guarded` redaction + `JPA_SHOW_BIND_VALUES`, no `db_execute`, `ANALYZE` strictly refused on non-SELECTs.
- Section 8 (SQL Evidence): ✅ All 9 SQL log formats (`hibernate_sql` 5/6 + `format_sql` + `use_sql_comments`, `show_sql`, `BasicBinder` / `orm.jdbc.bind` TRACE, `SQL_SLOW` 5/6, `p6spy`, `datasource-proxy`, PG slow, MySQL slow, `pg_stat_statements` 12 & 13+), Hibernate 5/6 alias folding, noise filtering, cross-logger de-duplication, 4 unit-boundary strategies, `Session Metrics` + `HHH000117` + `logSummary()`.
- Section 9 (Rules & Migrations): ✅ 33 rules (`nplus=6`, `fetch=6`, `query=6`, `index=5`, `plan=6`, `config=4`), positive & negative test per rule, `jpa://rules` Markdown resource, `@Table(indexes)` + Flyway version order + Liquibase XML/YAML/JSON.
- Section 10 (Fixes): ✅ Paged vs unpaged N+1 separation (`@BatchSize`/two-query vs `@EntityGraph`/`JOIN FETCH`, never `JOIN FETCH` on `Pageable`), `FETCH-002`/`FETCH-003` bag & cartesian caveats, EAGER->LAZY + OSIV `LazyInitializationException` caveat, inverse `@OneToOne` `@MapsId`/bytecode enhancement, read-only DTO projection, `IDENTITY`->`SEQUENCE`, Flyway next-version & `CONCURRENTLY` `-- flyway:executeInTransaction=false`.
- Section 11 (Plans & db-mcp): ✅ `?` -> `:pN` (typed `params_json`, secret binds masked `<a real ...>`) or PG 16+ `GENERIC_PLAN` `$1..$n`, PG/MySQL/SQLite index queries, Oracle/SQL Server multi-statement notes, `db-mcp` wrapper + PG/MySQL/SQLite/Oracle/MSSQL plan parsers, estimates vs measured distinction, `PLAN-001`..`PLAN-006`.
- Section 12 (Tools, Prompt & Format): ✅ Exact 15 tools + 4 prompts + `jpa://rules`; `jpa_analyze` follows 12.1 format with complete `db_query` SQL.
- Self-review fixes applied after reading stdio outputs across all 15 tools:
  1. Fixed `_map_association` step-2 fallback in `patterns.py` so `parent_table` is checked (`orders` matched instead of `customer_profile` on `collection_n_plus_one`, enabling exact `OrderRepository.findByStatus(Pageable)` + `FIX-PAGED-COLLECTION` detection).
  2. Stripped `(args)` signature in `fixes.py` `_resolve_repo_method` (removed double `()()`), deduplicated identical fixes, sorted `unbatched_writes` to prioritize `QRY-005` `IDENTITY`.
  3. Coerced integer strings with SQL type `NUMERIC`/`DECIMAL` to `int` rather than `float` in `plans.py` (`{"p1": 1}` instead of `1.0`).
  4. Deduplicated `FETCH-001`/`FETCH-002` in `analyze_tools.py` and prioritized non-sequence SELECTs in `mapping_tools.py` `Next` lines.

Tests: 68/69 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Real captures: verified all 15 tools over live stdio against `orders-boot2`, `orders-boot3`, and `db_mcp_sqlite_*.json`
Decisions: DEC-001..DEC-013 (all recorded)
Known gaps:
- PostgreSQL and MySQL binaries are not installed locally, so `postgresql_slow.log`, `mysql_slow.log`, `pg_stat_statements_*.csv`, `postgresql_explain.*`, `mysql_explain.json`, `oracle_xplan.txt`, and `sqlserver_showplan.txt` under `tests/fixtures/docs/` are from official documentation (marked `from documentation, not generated`), rather than locally captured runs.
- `test_symlink_escape_rejected` in `tests/test_phase1_safety.py` skips on Windows without Developer Mode / SeCreateSymbolicLinkPrivilege.
Next: Project complete (Phases 1–6 done).
