# Test Fixtures

## `real/`
Real logs captured by running `orders-boot2` (Spring Boot 2.7.18 / Hibernate 5.6.15.Final) and `orders-boot3` (Spring Boot 3.4.1 / Hibernate 6.6.4.Final) on JDK 25 via `scripts/capture_real_logs.py`. See `real/README.md` for exact commands and versions.

## `docs/` (from documentation, not generated)
Neither PostgreSQL nor MySQL is installed on this machine, so the following fixtures are from official database documentation (marked `from documentation, not generated`):
- `postgresql_slow.log` — from documentation, not generated (PostgreSQL `log_min_duration_statement` `duration: <ms> ms  statement:` / `execute` + `DETAIL:  parameters:`)
- `mysql_slow.log` — from documentation, not generated (MySQL 8.0 Slow Query Log `# Query_time:` / `SET timestamp=` format)
- `pg_stat_statements_13.csv` — from documentation, not generated (PostgreSQL 13+ `pg_stat_statements` CSV export with `total_exec_time` / `mean_exec_time`)
- `pg_stat_statements_12.csv` — from documentation, not generated (PostgreSQL 12 `pg_stat_statements` CSV export with `total_time` / `mean_time`)
- `postgresql_explain.json`, `postgresql_explain.txt`, `mysql_explain.json`, `oracle_xplan.txt`, `sqlserver_showplan.txt` — from documentation, not generated (added in Phase 4)
