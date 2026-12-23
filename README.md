# 🔍 JPA SQL Analyzer MCP Server (`jpa-sql-analyzer-mcp`)

Offline **Model Context Protocol (MCP)** server that turns Hibernate SQL logs, statistics, slow-query logs, database `EXPLAIN` plans, and JPA source code into concrete **N+1 fixes, batching fixes, index migrations, and read-only `db-mcp` query checks**.

Everything runs locally with **zero external runtime dependencies beyond `mcp[cli]`**, zero network access, and zero live database connections.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![MCP Protocol](https://img.shields.io/badge/protocol-MCP-green.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## What It Does

1. **Parses SQL evidence** across Hibernate 5 (`org.hibernate.SQL`, `BasicBinder` TRACE, `SQL_SLOW`), Hibernate 6 (`org.hibernate.SQL`, `org.hibernate.orm.jdbc.bind` TRACE, `SQL_SLOW`, `use_sql_comments`), `spring.jpa.show-sql=true`, `p6spy`, `datasource-proxy`, PostgreSQL `log_min_duration_statement`, MySQL slow query log, `pg_stat_statements` CSV exports (PG 12 & 13+), and Hibernate `Session Metrics` / `logSummary()`.
2. **De-duplicates overlapping loggers** (e.g., `org.hibernate.SQL` + `p6spy` for the same execution) and **excludes schema DDL / Flyway / Liquibase / pool check noise**.
3. **Groups units of work** using Session Metrics boundaries, explicit request markers / MDC trace IDs, thread + gap heuristics, or low-confidence adjacency (`show-sql`).
4. **Maps SQL back to JPA code** (`@Entity`, `@MappedSuperclass`, `@Embeddable`, default vs explicit fetch types, `List` bags vs `Set`, Spring Data `@Query` / `@EntityGraph` / `Pageable` / `Slice`, Lombok pitfalls, and `application*.properties|yml`).
5. **Checks indexes** against entity annotations, version-ordered Flyway SQL migrations, Liquibase changelogs (XML/YAML/JSON), and optional live `db-mcp` index output (`pg_indexes`, `information_schema.statistics`, `pragma_index_list`).
6. **Hands off to `db-mcp` (`db_query`) & parses plans** for PostgreSQL (including PG 16+ `GENERIC_PLAN`), MySQL 8 / MariaDB, SQLite, plus pasted Oracle `DBMS_XPLAN` and SQL Server `SHOWPLAN_TEXT`.
7. **Proposes concrete, caveat-aware fixes** (`@EntityGraph`, `JOIN FETCH`, `@BatchSize` / `default_batch_fetch_size` for paged queries, two-query ID pagination, `@MapsId` / bytecode enhancement, JDBC batching vs `GenerationType.IDENTITY`, and next-version Flyway/Liquibase `CREATE INDEX` migrations).

---

## How to Capture Evidence

> **Warning:** Never leave TRACE bind logging (`BasicBinder` / `org.hibernate.orm.jdbc.bind`) enabled in production — it logs every parameter at high overhead and exposes sensitive data in log files.

### Spring Boot 2.x (Hibernate 5.x)

```properties
logging.level.org.hibernate.SQL=DEBUG
logging.level.org.hibernate.type.descriptor.sql.BasicBinder=TRACE
# Optional: Hibernate slow queries & session metrics
spring.jpa.properties.hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS=25
logging.level.org.hibernate.SQL_SLOW=INFO
spring.jpa.properties.hibernate.generate_statistics=true
```

### Spring Boot 3.x (Hibernate 6.x)

```properties
logging.level.org.hibernate.SQL=DEBUG
logging.level.org.hibernate.orm.jdbc.bind=TRACE
# Optional: Hibernate slow queries, HQL origin comments & session metrics
spring.jpa.properties.hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS=25
logging.level.org.hibernate.SQL_SLOW=INFO
spring.jpa.properties.hibernate.use_sql_comments=true
spring.jpa.properties.hibernate.generate_statistics=true
```

### p6spy (single-line timings + bound SQL)

```properties
# Add p6spy dependency + spy.properties on classpath:
appender=com.p6spy.engine.spy.appender.Slf4JLogger
logMessageFormat=com.p6spy.engine.spy.appender.SingleLineFormat
```

### datasource-proxy (timings + batch flags + query count)

```java
// Add net.ttddyy:datasource-proxy and wrap your DataSource bean:
ProxyDataSourceBuilder.create(actualDataSource)
    .logQueryBySlf4j(SLF4JLogLevel.INFO)
    .build();
```

---

## Works With `db-mcp` and `appserver-mcp`

`jpa-sql-analyzer-mcp` never opens database sockets or attaches to remote servers:

- **No log file yet?** Tools suggest `appserver_search_log` / `appserver_tail_log` (from `appserver-mcp`) under `Live evidence (appserver-mcp)`.
- **Need an execution plan or live index list?** Tools emit complete, copy-paste-ready read-only calls under `Database evidence (db-mcp)`, which you run with `db-mcp` and pass right back:

```text
1. jpa_analyze(evidence="C:/logs/orders.log", repo_path="C:/src/orders-service", dialect="postgresql")
   -> emits: db_query(sql='EXPLAIN (FORMAT JSON) select ... where i1_0.order_id=:p1', params_json='{"p1": 1}', ...)
2. Run that `db_query(...)` through `db-mcp`
3. jpa_analyze_plan(plan=<db_query output>, dialect="postgresql", sql="...")
4. Apply the suggested @BatchSize / @EntityGraph / migration index fix
5. jpa_compare_runs(before="before.log", after="after.log")
```

---

## Requirements

- **Python 3.10+** and [`uv`](https://docs.astral.sh/uv/) (or `pip`). No Java, Maven or database driver is needed: the server reads log files, plan output and source code.
- Optional: [`db-mcp`](https://github.com/Pawangunjkar/db-mcp) to run the read-only `EXPLAIN` and index-listing calls this server prints, and [`appserver-mcp`](https://github.com/Pawangunjkar/appserver-mcp) to fetch logs from a running server.

---

## Installation & Client Configuration

This package is not on PyPI. Install it straight from GitHub.

### Run with `uvx` (recommended)

```bash
uvx --from git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp jpa-sql-analyzer-mcp
```

**Windows says "An Application Control policy has blocked this file"?** Smart App Control blocks the small `.exe` that
`uvx` creates. Start the server through Python instead:

```bash
uvx --from git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp python -m jpa_sql_analyzer_mcp
```

In a JSON config, use `"args": ["--from", "git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp", "python", "-m", "jpa_sql_analyzer_mcp"]`.

### Or install with `pip`

```bash
pip install git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp
jpa-sql-analyzer-mcp
```

### Claude Code

```bash
claude mcp add jpa-sql -e JPA_ALLOWED_ROOTS=C:/src/orders-service;C:/logs -e JPA_DEFAULT_DIALECT=postgresql -- uvx --from git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp jpa-sql-analyzer-mcp
```

### Claude Desktop / Cursor / Antigravity (`mcpServers` JSON)

```json
{
  "mcpServers": {
    "jpa-sql": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp", "jpa-sql-analyzer-mcp"],
      "env": {
        "JPA_ALLOWED_ROOTS": "C:/src/orders-service;C:/logs",
        "JPA_DEFAULT_DIALECT": "postgresql"
      }
    }
  }
}
```

> On Windows, separate path lists (`*_ALLOWED_ROOTS`) with `;`; on macOS/Linux use `:`. The server speaks stdio by default; set `HOST`/`PORT` (and a token for non-loopback hosts) to serve Streamable HTTP instead.

---

## Tools (15), Resource (`jpa://rules`), and Prompts (4)

| Group | Tool | Purpose |
| --- | --- | --- |
| **Environment** | `jpa_check_environment` | Report server/Python/MCP versions, active `JPA_*` settings, cache & report paths, and git probe |
| **Logs** | `jpa_parse_sql_log` | Auto-detect SQL source format, group units of work, count noise, rank top SQL fingerprints |
| **Logs** | `jpa_find_n_plus_one` | Detect collection, to-one, inverse `@OneToOne`, element-collection, and nested N+1 patterns mapped to code |
| **Logs** | `jpa_slow_queries` | Rank timed fingerprints by total and mean duration with p95/max latency and worst bind sample |
| **Logs** | `jpa_parse_statistics` | Parse Hibernate `Session Metrics`, per-query `HHH000117` metrics, and `Statistics.logSummary()` counters |
| **Logs** | `jpa_compare_runs` | Compare statement counts and timings per unit and per fingerprint before vs after a fix |
| **Mapping** | `jpa_scan_entities` | Scan `@Entity` classes, associations, fetch defaults, bags/sets, Lombok risks, repositories, and Boot JPA config |
| **Mapping** | `jpa_map_query` | Map a SQL query's tables, joins, and predicates to entities, fields, associations, and candidate repo methods |
| **Mapping** | `jpa_check_indexes` | Audit hot SQL predicates, ORDER BY, and FKs against `@Table(indexes)`, Flyway, Liquibase, and `db-mcp` indexes |
| **Database** | `jpa_explain_request` | Build read-only `db-mcp` (`db_query`) `EXPLAIN` and index-listing calls (or PG 16+ `GENERIC_PLAN`) |
| **Database** | `jpa_analyze_plan` | Parse `db-mcp` wrappers or raw plans (PG/MySQL/SQLite/Oracle/MSSQL), flag `PLAN-*` rules, suggest indexes |
| **Fix** | `jpa_suggest_fix` | Propose top concrete Java/YAML/Flyway/Liquibase fixes with expected query counts and caveats |
| **Fix** | `jpa_explain_rule` | Show a rule card from the 33-rule catalogue, or the closest 5 rule IDs if unknown |
| **Analyze** | `jpa_analyze` | One-shot end-to-end analysis combining log parsing, N+1, slow queries, indexes, fixes, and `db-mcp` calls |
| **Analyze** | `jpa_report` | Render Markdown report (including before/after comparison & SQL appendix) and optionally save to disk |

- **Resource:** `jpa://rules` returns the generated 33-rule catalogue (`NPLUS-*`, `FETCH-*`, `QRY-*`, `IDX-*`, `PLAN-*`, `CFG-*`).
- **Prompts:** `jpa_find_n_plus_one`, `jpa_slow_endpoint`, `jpa_check_indexes`, `jpa_verify_fix`.

---

## Configuration (Environment Variables)

| Variable | Default | Description |
| --- | --- | --- |
| `JPA_ALLOWED_ROOTS` | current working directory | `os.pathsep`-separated folders readable by tools |
| `JPA_MIN_REPEATS` | `5` | Minimum child query executions in one unit before flagging N+1 |
| `JPA_UNIT_GAP_MS` | `1000` | Inter-statement gap (ms) closing a thread unit when stronger boundaries are absent |
| `JPA_SLOW_MS` | `100` | Default slow-query threshold in milliseconds |
| `JPA_MAX_FILE_MB` | `256` | Files larger than this are tailed from the end with a `⚠️` warning |
| `JPA_DEFAULT_DIALECT` | *(auto-detect)* | `postgresql`, `mysql`, `mariadb`, `sqlite`, `oracle`, `sqlserver`, `h2` |
| `JPA_DB_SESSION` | `<db-mcp session>` | Default `session_name` embedded into `db_query(...)` suggestions |
| `JPA_UNIT_MARKER` | *(unset)* | Optional regex matching log lines that delimit custom request units |
| `JPA_LARGE_RESULT` | `1000` | Row-count threshold triggering `QRY-002` unpaged large-result warnings |
| `JPA_SHOW_BIND_VALUES` | `true` | `false` masks SQL bind values as `<TYPE>` (non-secret values still kept in `db_query` `params_json`) |
| `JPA_REPORT_DIR` | `~/.jpa-sql-analyzer-mcp/reports` | Output folder for `jpa_report(save=True)` |
| `JPA_CACHE_DIR` | `~/.jpa-sql-analyzer-mcp/cache` | Entity/repository scan cache keyed by git `HEAD` (or newest source mtime) |
| `HOST` / `PORT` / `JPA_HTTP_TOKEN` | `127.0.0.1` / `8000` / *(empty)* | Streamable-HTTP transport binding and Bearer token |

---

## Safety & Privacy

- **Read-only (`readOnlyHint=True`):** Never connects to databases, never modifies repository source files, and never executes git write commands (`rev-parse`, `ls-files`, `log` only). Only `jpa_report(save=True)` writes a Markdown report inside `JPA_REPORT_DIR`, and `JPA_CACHE_DIR` caches repository metadata.
- **Path Guard:** Every file argument is normalized and verified inside `JPA_ALLOWED_ROOTS` via `Path.resolve()` and `is_relative_to()` (blocking symlink escapes, `..` traversal, UNC shares, and Windows device paths).
- **Never suggests `db_execute`:** Missing-index DDL is emitted as Flyway/Liquibase text only; `EXPLAIN ANALYZE` is strictly refused on non-`SELECT` statements.
- **Central Redaction:** `@_guarded` scrubs PEM keys, JWTs, AWS keys, JDBC URL credentials, secret key/value pairs, and Luhn payment card numbers before returning any output (and before emitting `db_query` bind parameters).

---

## Worked Example (`orders-boot3`, Real Captured Log)

`jpa_analyze(evidence="tests/fixtures/real/orders-boot3/sql-binds.log", repo_path="tests/fixtures/apps/orders-boot3")` on a real Spring Boot 3.4 / Hibernate 6 log with 11 request scenarios (output shortened):

```text
🧭 JPA analysis — sql-binds.log (Hibernate 6 SQL log + bind TRACE, 11 units of work)

Findings
  🔁 NPLUS-001  Lazy collection loaded per row  (medium)
     collection_n_plus_one [req-col-n1]: 1 + 10 selects
     parent  select t0.id, … from orders t0 where t0.status = ? fetch first ? rows only
     child   select t0.order_id, … from order_item t0 where t0.order_id = ?   ×10 (10 distinct bind values)
     mapping Order.items  @OneToMany List<OrderItem>  fetch=LAZY (default)  Order.java:27
     started by OrderRepository.findByStatus(String status, Pageable pageable)  OrderRepository.java:16 (paged; predicate (status))
  🔁 NPLUS-006  Nested N+1 (multi-level association traversal)  (medium)
     to_one_n_plus_one [req-toone-n1]: 1 + 8 + 8 selects
     nested  NPLUS-004: select t0.id, t0.customer_id, t0.loyalty_tier from customer_profile t0 where t0.customer_id = ?   ×8
     mapping Order.customer  @ManyToOne Customer  fetch=EAGER (default)  Order.java:20
     started by ScenarioService.createQuery  ScenarioService.java:99 (JPQL in code matches the entity and predicate (status))
  🔁 NPLUS-004  Inverse @OneToOne(mappedBy) loaded per row  (medium)
     inverse_one_to_one [req-inv-1to1]: 1 + 10 selects
     started by CustomerRepository.findAll()  CustomerRepository.java:6 (inherited JpaRepository method (no WHERE predicate))
  🔁 QRY-001  Repeated identical query ×5 in repeated_identical_query: select t0.id, … from orders t0 where t0.order_number = ?
  🔁 QRY-005  50 individual inserts; AuditEntry uses GenerationType.IDENTITY which disables Hibernate JDBC insert batching
  ⚠️ FETCH-001  HHH90003004: firstResult/maxResults specified with collection fetch; applying in memory
  ⚠️ FETCH-002  MultipleBagFetchException: cannot simultaneously fetch multiple bags: [com.acme.orders.entity.Order.items, com.acme.orders.entity.Order.tags]
  ⚙️  CFG-002  hibernate.default_batch_fetch_size is unset while 4 collection N+1 pattern(s) occurred
  ⚙️  CFG-001  spring.jpa.open-in-view=true explicitly enabled

Fix
  The query is paged, so JOIN FETCH would page in memory (FETCH-001). Use batch fetching:
    Order.java:27
      @OneToMany(mappedBy = "order")
    + @BatchSize(size = 50)
      private List<OrderItem> items;
    or application.properties:
    + spring.jpa.properties.hibernate.default_batch_fetch_size=50
  Expected: 1 + 1 selects for 10 parent rows with batch size 50 (was 1 + 10)

  [NPLUS-006] Eliminate nested N+1 (Order -> customer -> profile) (ScenarioService.java:99):
    ScenarioService.java:99 (JPQL in code, not a repository method)
      List<Order> orders = em.createQuery("SELECT o FROM Order o WHERE o.status = :st", Order.class)
    + EntityGraph<Order> graph = em.createEntityGraph(Order.class);
    + graph.addSubgraph("customer").addAttributeNodes("profile");
    + // on the same query: .setHint("jakarta.persistence.fetchgraph", graph)
    Expected: 1 select (was 1 + 8 + 8)

Index check
  order_item.order_id  no index in migrations/entities (src/main/java/com/acme/orders/entity/OrderItem.java:12 defines FK to orders.id only) — IDX-001 (h2)
    V4__add_index_order_item_order_id.sql:
          CREATE INDEX idx_order_item_order_id ON order_item (order_id);

Database evidence (db-mcp)
  • db_query(sql='EXPLAIN select i1_0.order_id,i1_0.id,i1_0.product_id,i1_0.quantity,i1_0.unit_price from order_item i1_0 where i1_0.order_id=:p1', params_json='{"p1": 1}', session_name=<db-mcp session>)

Next
  1. jpa_analyze_plan(plan=<db_query output>, dialect='h2', sql='select i1_0.order_id,i1_0.id,i1_0.product_id,i1_0.quantity,i1_0.unit_price from order_item i1_0 where i1_0.order_id=:p1')
  2. jpa_compare_runs(before='…/sql-binds.log', after=<log text or file after the fix>)
  3. jpa_report(title='JPA Performance Analysis')
```

---

## Development

```bash
git clone https://github.com/Pawangunjkar/jpa-sql-analyzer-mcp
cd jpa-sql-analyzer-mcp
uv sync --extra dev          # or: python -m venv .venv && pip install -e ".[dev]"
uv run pytest -q
```

The tests run against real logs captured from the two sample apps in `tests/fixtures/apps/` (Spring Boot 2.7 / Hibernate 5 and Spring Boot 3.4 / Hibernate 6). `scripts/capture_real_logs.py` re-captures them; it needs Maven and a JDK 17+.

`scripts/smoke_stdio.py` starts the server over stdio the way an MCP client does, lists its tools and calls a few of them on the sample fixtures.

---

## Known Limitations

- **No live database connection:** Database plans and live indexes rely on `db-mcp` hand-offs (`db_query`) or pasted plan output.
- **Oracle & SQL Server execution plans:** `EXPLAIN PLAN FOR` / `DBMS_XPLAN` and `SET SHOWPLAN_TEXT ON` require multi-statement or session-state calls that a single `db_query` cannot hold; run the printed SQL manually and paste the output into `jpa_analyze_plan` (best-effort parse of operations and estimates).
- **Heuristic pure-Python SQL & Java/Kotlin scanning:** Uses zero external parsers (`sqlparse`/`javalang`); complex native SQL CTEs, Criteria/QueryDSL dynamic queries, and advanced Kotlin constructs are best-effort.
- **Documentation fixtures for PostgreSQL/MySQL:** PostgreSQL and MySQL server binaries are not installed in this development environment, so `tests/fixtures/docs/` contains PostgreSQL/MySQL log, `pg_stat_statements`, and `EXPLAIN` fixtures taken from official docs (all Hibernate 5, Hibernate 6, p6spy, datasource-proxy, and `db-mcp` SQLite captures under `tests/fixtures/real/` are real).

---

## License

MIT — see [LICENSE](LICENSE).
