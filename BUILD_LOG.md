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
