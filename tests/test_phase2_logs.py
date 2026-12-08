"""
Phase 2 tests (Section 13.3 items 1-4, 7, 8): real captures & documentation fixtures,
SQL normalization/fingerprinting, unit-of-work boundaries, slow-query ranking, and de-duplication.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jpa_sql_analyzer_mcp import server  # noqa: E402
from jpa_sql_analyzer_mcp.context import Settings  # noqa: E402
from jpa_sql_analyzer_mcp.sqllog import parse_sql_log  # noqa: E402
from jpa_sql_analyzer_mcp.sqlnorm import normalize_sql  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL = FIXTURES / "real"
DOCS = FIXTURES / "docs"


@pytest.fixture
def tools(tmp_path: Path):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(), FIXTURES.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
    )

    def run(name: str, **args) -> str:
        return asyncio.run(server.mcp._tool_manager.get_tool(name).fn(**args))

    try:
        yield run
    finally:
        server.ctx.settings = orig


# ---------------------------------------------------------------- 1. Source detection
@pytest.mark.parametrize(
    "rel_path,expected_substr",
    [
        ("real/orders-boot2/sql-binds.log", "Hibernate 5 SQL log"),
        ("real/orders-boot2/sql-formatted.log", "format_sql"),
        ("real/orders-boot2/show-sql.log", "Hibernate show-sql"),
        ("real/orders-boot2/statistics.log", "Session Metrics"),
        ("real/orders-boot2/slow-query.log", "SQL_SLOW"),
        ("real/orders-boot2/p6spy.log", "p6spy"),
        ("real/orders-boot2/datasource-proxy.log", "datasource-proxy"),
        ("real/orders-boot3/sql-binds.log", "Hibernate 6 SQL log"),
        ("real/orders-boot3/sql-formatted.log", "format_sql"),
        ("real/orders-boot3/show-sql.log", "Hibernate show-sql"),
        ("real/orders-boot3/statistics.log", "Session Metrics"),
        ("real/orders-boot3/slow-query.log", "SQL_SLOW"),
        ("real/orders-boot3/p6spy.log", "p6spy"),
        ("real/orders-boot3/datasource-proxy.log", "datasource-proxy"),
        ("docs/postgresql_slow.log", "PostgreSQL slow log"),
        ("docs/mysql_slow.log", "MySQL slow query log"),
        ("docs/pg_stat_statements_13.csv", "pg_stat_statements CSV"),
        ("docs/pg_stat_statements_12.csv", "pg_stat_statements CSV"),
    ],
)
def test_source_detection_on_all_captures_and_docs(rel_path: str, expected_substr: str):
    raw = (FIXTURES / rel_path).read_text(encoding="utf-8", errors="replace")
    parsed = parse_sql_log(raw)
    joined = " + ".join(parsed.sources_detected)
    assert expected_substr in joined, f"{rel_path}: got {parsed.sources_detected}"


# ---------------------------------------------------------------- 2. Statement extraction & binds
@pytest.mark.parametrize("app", ["orders-boot2", "orders-boot3"])
def test_statement_counts_and_binds_on_real_captures(app: str):
    raw = (REAL / app / "sql-binds.log").read_text(encoding="utf-8", errors="replace")
    parsed = parse_sql_log(raw)
    units_by_origin = {u.origin: u for u in parsed.grouping.units}

    # collection_n_plus_one: 1 paged orders + 1 customer + 1 profile + 1 count + 10 order_item = 14
    col_u = units_by_origin["collection_n_plus_one"]
    item_selects = [s for s in col_u.statements if "order_item" in s.norm.normal_form]
    assert len(item_selects) == 10
    order_ids = [s.binds[0].value for s in item_selects if s.binds]
    assert len(set(order_ids)) == 10

    # unbatched_identity_inserts: 50 inserts
    id_u = units_by_origin["unbatched_identity_inserts"]
    assert sum(1 for s in id_u.statements if s.norm.kind == "insert") == 50


@pytest.mark.parametrize("app", ["orders-boot2", "orders-boot3"])
def test_formatted_sql_comments_and_ansi_stripping(app: str):
    raw = (REAL / app / "sql-formatted.log").read_text(encoding="utf-8", errors="replace")
    # Inject ANSI color escape to verify stripping
    ansi_raw = "\x1b[36m" + raw
    parsed = parse_sql_log(ansi_raw)
    assert any("format_sql" in s for s in parsed.sources_detected)
    comments = [s.origin for s in parsed.active_statements if s.origin]
    assert len(comments) > 20, "Expected leading /* ... */ Hibernate SQL comments preserved as origin"


def test_show_sql_has_no_threads_and_low_confidence():
    raw = (REAL / "orders-boot3" / "show-sql.log").read_text(encoding="utf-8", errors="replace")
    parsed = parse_sql_log(raw)
    assert parsed.has_threads is False
    assert parsed.grouping.boundary_kind == "adjacency"
    assert parsed.grouping.confidence == "low"
    assert len(parsed.active_statements) > 50


# ---------------------------------------------------------------- 3. Normalisation & Fingerprints
def test_hibernate5_and_hibernate6_normalize_to_same_fingerprint():
    hib5 = (
        "select items0_.order_id as order_id4_5_0_, items0_.id as id1_5_0_, "
        "items0_.id as id1_5_1_, items0_.order_id as order_id4_5_1_, "
        "items0_.product_id as product_5_5_1_, items0_.quantity as quantity2_5_1_, "
        "items0_.unit_price as unit_pri3_5_1_ from order_item items0_ where items0_.order_id=?"
    )
    hib6 = (
        "select i1_0.order_id,i1_0.id,i1_0.product_id,i1_0.quantity,i1_0.unit_price "
        "from order_item i1_0 where i1_0.order_id=?"
    )
    n5 = normalize_sql(hib5)
    n6 = normalize_sql(hib6)
    assert n5.fingerprint == n6.fingerprint
    assert n5.normal_form == n6.normal_form

    c5 = "select customer0_.id as id1_2_0_, customer0_.email as email2_2_0_, customer0_.name as name3_2_0_ from customer customer0_ where customer0_.id=?"
    c6 = "select c1_0.id,c1_0.email,c1_0.name from customer c1_0 where c1_0.id=?"
    assert normalize_sql(c5).fingerprint == normalize_sql(c6).fingerprint


def test_normalization_in_collapse_strings_quotes_and_paging():
    n_in2 = normalize_sql("select id from order_item where order_id in (?, ?)")
    n_in5 = normalize_sql("select id from order_item where order_id in (?, ?, ?, ?, ?)")
    assert n_in2.fingerprint == n_in5.fingerprint
    assert "in (?+)" in n_in2.normal_form

    n_str = normalize_sql("""SELECT "id", `name` FROM "orders" WHERE status = 'it''s ok' AND total > 42""")
    assert "'it''s ok'" not in n_str.normal_form
    assert "status = ?" in n_str.normal_form
    assert "total > ?" in n_str.normal_form

    for paged_sql in (
        "select id from orders limit 10 offset 20",
        "select id from orders offset 20 rows fetch first 10 rows only",
        "select top 10 id from orders",
        "select * from (select id from orders) where rownum <= 10",
    ):
        assert normalize_sql(paged_sql).is_paged is True


# ---------------------------------------------------------------- 4. Units of work
def test_unit_boundaries_session_metrics_marker_mdc_gap():
    # Session Metrics boundary on real statistics capture
    stat_raw = (REAL / "orders-boot3" / "statistics.log").read_text(encoding="utf-8", errors="replace")
    parsed_stat = parse_sql_log(stat_raw)
    assert parsed_stat.grouping.boundary_kind == "session_metrics"
    assert parsed_stat.grouping.confidence == "high"
    assert len(parsed_stat.grouping.units) >= 10

    # Explicit marker boundary
    marker_raw = (
        "2026-12-08T10:00:00.001Z INFO 1 --- [main] App : REQUEST GET /a\n"
        "2026-12-08T10:00:00.002Z DEBUG 1 --- [main] org.hibernate.SQL : select id from orders where id=1\n"
        "2026-12-08T10:00:00.005Z INFO 1 --- [main] App : REQUEST GET /b\n"
        "2026-12-08T10:00:00.006Z DEBUG 1 --- [main] org.hibernate.SQL : select id from orders where id=2\n"
    )
    parsed_mk = parse_sql_log(marker_raw, unit_marker=r"REQUEST\s+(?:GET|POST)")
    assert parsed_mk.grouping.boundary_kind == "marker"
    assert len(parsed_mk.grouping.units) == 2

    # MDC [traceId,spanId]
    mdc_raw = (
        "2026-12-08T10:00:00.001Z DEBUG 1 --- [http-1] [65f1a2b3c4d5e6f70123456789abcdef,0123456789abcdef] org.hibernate.SQL : select id from orders where id=1\n"
        "2026-12-08T10:00:00.002Z DEBUG 1 --- [http-1] [aaaaaaaaaaaaaaaa1111111111111111,2222222222222222] org.hibernate.SQL : select id from orders where id=2\n"
    )
    parsed_mdc = parse_sql_log(mdc_raw)
    assert parsed_mdc.grouping.boundary_kind == "mdc"
    assert len(parsed_mdc.grouping.units) == 2

    # Gap boundary
    gap_raw = (
        "2026-12-08T10:00:00.001Z DEBUG 1 --- [http-1] org.hibernate.SQL : select id from orders where id=1\n"
        "2026-12-08T10:00:05.001Z DEBUG 1 --- [http-1] org.hibernate.SQL : select id from orders where id=2\n"
    )
    parsed_gap = parse_sql_log(gap_raw, unit_gap_ms=1000)
    assert parsed_gap.grouping.boundary_kind == "thread_gap"
    assert len(parsed_gap.grouping.units) == 2


# ---------------------------------------------------------------- 7. Slow queries
def test_slow_queries_ranking_and_no_timing_info(tools):
    # p6spy, datasource-proxy, and SQL_SLOW all rank SYSTEM_RANGE slow query #1
    for variant in ("p6spy.log", "datasource-proxy.log", "slow-query.log"):
        out = tools("jpa_slow_queries", evidence=str(REAL / "orders-boot3" / variant), threshold_ms=1)
        assert "🐢 Slow queries" in out
        assert "system_range" in out.lower()

    # No timing source gives info line
    no_time_out = tools("jpa_slow_queries", evidence=str(REAL / "orders-boot3" / "sql-binds.log"))
    assert "ℹ️ No timing source in this evidence" in no_time_out


# ---------------------------------------------------------------- 8. De-duplication
@pytest.mark.parametrize("app", ["orders-boot2", "orders-boot3"])
def test_deduplication_between_hibernate_sql_and_p6spy(app: str):
    solo = parse_sql_log((REAL / app / "sql-binds.log").read_text(encoding="utf-8", errors="replace"))
    combined = parse_sql_log((REAL / app / "sql-p6spy.log").read_text(encoding="utf-8", errors="replace"))
    assert combined.deduplicated_count >= 300
    assert combined.has_timings is True
    # sql-p6spy also runs the 1 extra slow_query scenario when p6spy profile is active
    assert len(combined.active_statements) in (len(solo.active_statements), len(solo.active_statements) + 1)
    assert "p6spy" in combined.timing_source


def test_parse_sql_log_and_statistics_tools(tools):
    out_log = tools("jpa_parse_sql_log", evidence=str(REAL / "orders-boot3" / "sql-binds.log"))
    assert "🧭 Parsed" in out_log
    assert "Excluded noise:" in out_log
    assert "Next" in out_log

    out_stat = tools("jpa_parse_statistics", evidence=str(REAL / "orders-boot3" / "statistics.log"))
    assert "🧭 Hibernate Statistics" in out_stat
    assert "Statistics.logSummary() counters:" in out_stat
    assert "HHH000117" in out_stat
