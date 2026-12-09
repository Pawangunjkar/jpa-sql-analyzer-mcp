# `jpa-sql-analyzer-mcp`

Offline **Model Context Protocol (MCP)** server that turns Hibernate SQL logs, statistics, slow-query logs, database `EXPLAIN` plans, and JPA source code into concrete **N+1 fixes, batching fixes, index migrations, and read-only `db-mcp` query checks**.

Everything runs locally with **zero external runtime dependencies beyond `mcp[cli]`**, zero network access, and zero live database connections.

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

## Installation

```bash
# Run directly with uvx
uvx jpa-sql-analyzer-mcp

# Or install into a virtualenv
pip install jpa-sql-analyzer-mcp
```

---

## MCP Client Configuration

### Claude Code

```bash
claude mcp add jpa-sql -- uvx jpa-sql-analyzer-mcp
```

### Claude Desktop / Cursor / Antigravity (`mcpServers` JSON)

```json
{
  "mcpServers": {
    "jpa-sql": {
      "command": "uvx",
      "args": ["jpa-sql-analyzer-mcp"],
      "env": {
        "JPA_ALLOWED_ROOTS": "C:/path/to/repo;C:/path/to/logs",
        "JPA_DEFAULT_DIALECT": "postgresql"
      }
    }
  }
}
```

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

Running `jpa_analyze` on the `collection_n_plus_one` scenario from `tests/fixtures/real/orders-boot3/sql-binds.log` paired with `tests/fixtures/apps/orders-boot3`:

```text
🧭 JPA analysis — text (Hibernate 6 SQL log + bind TRACE, 1 unit of work)

Findings
  🔁 NPLUS-001  Lazy collection loaded per row  (medium)
     collection_n_plus_one [req-col-n1]: 1 + 10 selects
     parent  select t0.id, … from orders t0 where t0.status = ? fetch first ? rows only
     child   select t0.order_id, … from order_item t0 where t0.order_id = ?   ×10 (10 distinct bind values)
     mapping Order.items  @OneToMany List<OrderItem>  fetch=LAZY (default)  Order.java:27
     started by OrderRepository.findByStatus(String status, Pageable pageable)  OrderRepository.java:16 (paged; predicate (status))
  ⚠️ FETCH-001  OrderRepository.findWithItemsPaged (src/main/java/com/acme/orders/repo/OrderRepository.java:27) uses JOIN FETCH with Pageable
  ℹ️ No timing source in this evidence (timings require p6spy, datasource-proxy, SQL_SLOW, or DB logs).
  ⚙️  CFG-002  hibernate.default_batch_fetch_size is unset while 1 collection N+1 pattern(s) occurred
  ⚙️  FETCH-002  OrderRepository.findWithTwoBagsByStatus (src/main/java/com/acme/orders/repo/OrderRepository.java:30): @EntityGraph fetches 2+ bags (['items', 'tags'])
  ⚙️  FETCH-004  Order.customer (@ManyToOne EAGER by default) at src/main/java/com/acme/orders/entity/Order.java:20
  ⚙️  CFG-001  spring.jpa.open-in-view=true explicitly enabled
  ⚙️  FETCH-003  OrderRepository.findWithTwoBagsByStatus (src/main/java/com/acme/orders/repo/OrderRepository.java:30): @EntityGraph fetches multiple collections (['items', 'tags'])

Fix
  The query is paged, so JOIN FETCH would page in memory (FETCH-001). Use batch fetching:
    Order.java:27
      @OneToMany(mappedBy = "order")
    + @BatchSize(size = 50)
      private List<OrderItem> items;
    or application.properties:
    + spring.jpa.properties.hibernate.default_batch_fetch_size=50
  
    Alternative (two-query pattern when you want exact 2 queries instead of IN batches):
      1) Page<Long> findIds(Pageable pageable); // IDs only
      2) @EntityGraph(attributePaths = {"items"})
         List<Order> findWithItemsByIdIn(Collection<Long> ids);
  Expected: 1 + 1 selects for 10 parent rows with batch size 50 (was 1 + 10)
  Caveat: JOIN FETCH + Pageable loads all rows into JVM memory and triggers HHH000104 (Hibernate 5) / HHH90003004 (Hibernate 6); batch fetching avoids in-memory pagination.

  [QRY-006] Replace Page<...> with Slice<...> if total pages are not needed (orders) (Repository.java):
    - Page<Order> findByStatus(String status, Pageable pageable);
    + Slice<Order> findByStatus(String status, Pageable pageable);
    Expected: Eliminates 1 count(*) query(s) per paged endpoint call

  [CFG-001] Disable spring.jpa.open-in-view after fixing controller/view lazy access (application.properties):
    spring.jpa.open-in-view=false
    Expected: Releases DB connections right after @Transactional service methods instead of holding connections across HTTP response serialization

Index check
  order_item.order_id  no index in migrations/entities (src/main/java/com/acme/orders/entity/OrderItem.java:12 defines FK to orders.id only) — IDX-001 (postgresql)
    V3__add_index_order_item_order_id.sql (add `-- flyway:executeInTransaction=false` at top for CONCURRENTLY):
          CREATE INDEX CONCURRENTLY idx_order_item_order_id ON order_item (order_id);
  order_item.product_id  no index in migrations/entities (src/main/java/com/acme/orders/entity/OrderItem.java:16 defines FK to product.id only) — IDX-001 (postgresql)
    V3__add_index_order_item_product_id.sql (add `-- flyway:executeInTransaction=false` at top for CONCURRENTLY):
          CREATE INDEX CONCURRENTLY idx_order_item_product_id ON order_item (product_id);

Database evidence (db-mcp)
  • db_status()
  • db_query(sql='EXPLAIN (FORMAT JSON) select i1_0.order_id,i1_0.id,i1_0.product_id,i1_0.quantity,i1_0.unit_price from order_item i1_0 where i1_0.order_id=:p1', params_json='{"p1": 1}', session_name='<db-mcp session>')
  • db_query(sql='select indexname, indexdef from pg_indexes where schemaname = current_schema() and tablename = :t', params_json='{"t": "order_item"}', session_name='<db-mcp session>')
  • db_query(sql='EXPLAIN (FORMAT JSON) select o1_0.id,o1_0.created_at,o1_0.customer_id,o1_0.order_number,o1_0.status from orders o1_0 where o1_0.status=:p1 fetch first :p2 rows only', params_json='{"p1": "OPEN", "p2": 10}', session_name='<db-mcp session>')
  • db_query(sql='select indexname, indexdef from pg_indexes where schemaname = current_schema() and tablename = :t', params_json='{"t": "orders"}', session_name='<db-mcp session>')

Next
  1. jpa_analyze_plan(plan='<db_query output>', dialect='postgresql', sql='select i1_0.order_id,i1_0.id,i1_0.product_id,i1_0.quantity,i1_0.unit_price from order_item i1_0 where i1_0.order_id=$1')
  2. jpa_compare_runs(before=<log text or file before the fix>, after='<log after applying fix>')
  3. jpa_report(title='JPA Performance Analysis')
```

---

## Known Limitations

- **No live database connection:** Database plans and live indexes rely on `db-mcp` hand-offs (`db_query`) or pasted plan output.
- **Oracle & SQL Server execution plans:** `EXPLAIN PLAN FOR` / `DBMS_XPLAN` and `SET SHOWPLAN_TEXT ON` require multi-statement or session-state calls that a single `db_query` cannot hold; run the printed SQL manually and paste the output into `jpa_analyze_plan` (best-effort parse of operations and estimates).
- **Heuristic pure-Python SQL & Java/Kotlin scanning:** Uses zero external parsers (`sqlparse`/`javalang`); complex native SQL CTEs, Criteria/QueryDSL dynamic queries, and advanced Kotlin constructs are best-effort.
- **Documentation fixtures for PostgreSQL/MySQL:** PostgreSQL and MySQL server binaries are not installed in this development environment, so `tests/fixtures/docs/` contains PostgreSQL/MySQL log, `pg_stat_statements`, and `EXPLAIN` fixtures taken from official docs (all Hibernate 5, Hibernate 6, p6spy, datasource-proxy, and `db-mcp` SQLite captures under `tests/fixtures/real/` are real).

---

## License

MIT — Pawan Gunjkar (`pawangunjkar@gmail.com`)
