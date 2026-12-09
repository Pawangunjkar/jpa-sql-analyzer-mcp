# Changelog

All notable changes to `jpa-sql-analyzer-mcp` will be documented in this file.

## [1.0.0] - 2026-12-09

### Added
- **SQL Evidence Parsers (`sqllog.py`, `sqlnorm.py`, `units.py`, `stats.py`):**
  - Hibernate 5 (`org.hibernate.SQL`, `BasicBinder` TRACE, `SQL_SLOW`), Hibernate 6 (`org.hibernate.SQL`, `org.hibernate.orm.jdbc.bind` TRACE, `SQL_SLOW`, SQL comments), `spring.jpa.show-sql=true`, `p6spy`, `datasource-proxy`, PostgreSQL `log_min_duration_statement`, MySQL Slow Query Log, `pg_stat_statements` CSV exports (PG 12 & 13+), and Hibernate `Session Metrics` / `logSummary()`.
  - Pure-Python SQL tokenizer & normalizer with Hibernate 5/6 alias folding, `IN (?+)` collapse, SHA-1 fingerprinting, cross-logger de-duplication, and DDL/Flyway/Liquibase/health-check noise exclusion.
  - Multi-strategy unit-of-work grouping (Session Metrics, explicit markers, MDC trace ids, thread gap, low-confidence adjacency).
- **Entity, Repository & Migration Scanners (`entities.py`, `naming.py`, `migrations.py`):**
  - Pure-Python Java/Kotlin `@Entity`/`@MappedSuperclass`/`@Embeddable` scanner covering `javax.persistence` & `jakarta.persistence`, default vs explicit fetch types, bag vs set collections, Lombok lazy pitfalls, Spring Data repositories (`@Query`, `@EntityGraph`, `Pageable`/`Slice`), Boot BOM detection, and disk index caching (`JPA_CACHE_DIR`).
  - Physical naming resolver (`CamelCaseToUnderscoresNamingStrategy`, `SpringPhysicalNamingStrategy`, `PhysicalNamingStrategyStandardImpl`) and version-ordered Flyway SQL / Liquibase XML+YAML+JSON index/FK extraction.
- **33-Rule Catalogue (`rules/`, `jpa://rules`):**
  - `NPLUS-001..006`, `FETCH-001..006`, `QRY-001..006`, `IDX-001..005`, `PLAN-001..006`, `CFG-001..004`.
- **Execution Plan & DB Hand-off (`plans.py`, `db_tools.py`):**
  - Read-only `db-mcp` (`db_query`) `EXPLAIN` and index-listing call generator (PostgreSQL including 16+ `GENERIC_PLAN`, MySQL 8/MariaDB, SQLite; safe multi-statement notes for Oracle/SQL Server; `ANALYZE` strictly guarded to `SELECT`).
  - Plan parser/analyzer for `db-mcp` JSON wrappers, PostgreSQL JSON/text, MySQL JSON, SQLite `EXPLAIN QUERY PLAN`, Oracle `DBMS_XPLAN`, and SQL Server `SHOWPLAN_TEXT`.
- **Fixes, Analysis & Reports (`fixes.py`, `fix_tools.py`, `analyze_tools.py`, `prompts.py`):**
  - 15 read-only MCP tools, 4 guided MCP prompts, `jpa://rules` resource, centralized secret/Luhn redaction, `JPA_ALLOWED_ROOTS` path guard, and 40 KB bounded output.
