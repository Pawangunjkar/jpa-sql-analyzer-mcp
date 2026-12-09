# Real Captured SQL & Hibernate Logs

Captured on 2026-12-08 17:47 UTC by `scripts/capture_real_logs.py`.

- **JDK:** Java 25.0.1 (`C:\Program Files\Java\jdk-25`)
- **`orders-boot2`:** Spring Boot 2.7.18, Hibernate ORM 5.6.15.Final, `--release 8`, `-Dnet.bytebuddy.experimental=true`, H2 2.1.214 (PostgreSQL mode)
- **`orders-boot3`:** Spring Boot 3.4.1, Hibernate ORM 6.6.4.Final, `--release 17`, H2 2.3.232 (PostgreSQL mode)

## Captured Files

- `orders-boot2/sql-binds.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=sql-binds`
- `orders-boot2/sql-formatted.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=sql-formatted`
- `orders-boot2/show-sql.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=show-sql`
- `orders-boot2/statistics.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=statistics`
- `orders-boot2/slow-query.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=slow-query`
- `orders-boot2/p6spy.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=p6spy`
- `orders-boot2/datasource-proxy.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=datasource-proxy`
- `orders-boot2/batch-fixed.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=sql-binds,batch-fixed`
- `orders-boot2/sql-p6spy.log`: `java -Dnet.bytebuddy.experimental=true -jar target/orders-boot2-1.0.0.jar --spring.profiles.active=sql-binds,p6spy`
- `orders-boot3/sql-binds.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=sql-binds`
- `orders-boot3/sql-formatted.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=sql-formatted`
- `orders-boot3/show-sql.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=show-sql`
- `orders-boot3/statistics.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=statistics`
- `orders-boot3/slow-query.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=slow-query`
- `orders-boot3/p6spy.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=p6spy`
- `orders-boot3/datasource-proxy.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=datasource-proxy`
- `orders-boot3/batch-fixed.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=sql-binds,batch-fixed`
- `orders-boot3/sql-p6spy.log`: `java -jar target/orders-boot3-1.0.0.jar --spring.profiles.active=sql-binds,p6spy`

## Real `db-mcp` Captures (SQLite)

Captured by running `db-mcp`'s `db_query` in-process against a temporary SQLite database with the sample `orders` / `order_item` schema:
- `db_mcp_sqlite_explain_scan.json`: real `db_query` JSON wrapper for `EXPLAIN QUERY PLAN` full table scan (`SCAN i1_0`)
- `db_mcp_sqlite_explain_index.json`: real `db_query` JSON wrapper for `EXPLAIN QUERY PLAN` index lookup (`SEARCH i1_0 USING INDEX ...`)
- `db_mcp_sqlite_indexes.json`: real `db_query` JSON wrapper for `select * from pragma_index_list('orders')`
