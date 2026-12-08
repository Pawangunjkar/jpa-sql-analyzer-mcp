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
