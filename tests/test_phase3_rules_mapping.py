"""
Phase 3 tests (Section 13.3 items 5, 6, 9-12 + positive/negative fixtures for every rule).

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
from jpa_sql_analyzer_mcp.context import JpaContext, Settings  # noqa: E402
from jpa_sql_analyzer_mcp.entities import scan_repository  # noqa: E402
from jpa_sql_analyzer_mcp.migrations import collect_schema_indexes  # noqa: E402
from jpa_sql_analyzer_mcp.naming import (  # noqa: E402
    classify_naming_strategy,
    resolve_join_column_name,
    resolve_physical_name,
    to_snake_case,
)
from jpa_sql_analyzer_mcp.patterns import analyze_patterns  # noqa: E402
from jpa_sql_analyzer_mcp.rules import (  # noqa: E402
    IndexFinding,
    PlanFinding,
    Signals,
    evaluate_rules,
    get_rules,
    lookup_rule,
    render_rules_markdown,
)
from jpa_sql_analyzer_mcp.sqllog import parse_sql_log  # noqa: E402
from jpa_sql_analyzer_mcp.sqlnorm import normalize_sql  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL = FIXTURES / "real"
APPS = FIXTURES / "apps"


@pytest.fixture
def tools(tmp_path: Path):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(), FIXTURES.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
    )
    server.ctx.entity_indexes.clear()

    def run(name: str, **args) -> str:
        return asyncio.run(server.mcp._tool_manager.get_tool(name).fn(**args))

    try:
        yield run
    finally:
        server.ctx.settings = orig


# ---------------------------------------------------------------- 5. N+1 on real captures
@pytest.mark.parametrize("app", ["orders-boot2", "orders-boot3"])
def test_n_plus_one_scenarios_found_in_both_apps(app: str, tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(FIXTURES.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    repo_model = scan_repository(APPS / app, ctx)
    parsed = parse_sql_log((REAL / app / "sql-binds.log").read_text(encoding="utf-8", errors="replace"))
    pat = analyze_patterns(parsed, repo_model, min_repeats=5)

    by_origin = {p.origin: p for p in pat.n_plus_one}
    assert "collection_n_plus_one" in by_origin
    assert by_origin["collection_n_plus_one"].rule_id == "NPLUS-001"
    assert by_origin["collection_n_plus_one"].child_count == 10
    assert by_origin["collection_n_plus_one"].association.attr_name == "items"

    assert "to_one_n_plus_one" in by_origin
    # Real Hibernate also eagerly loads inverse @OneToOne Customer.profile for each loaded Customer, forming 1 + 8 + 8
    assert by_origin["to_one_n_plus_one"].rule_id in ("NPLUS-002", "NPLUS-006")
    assert by_origin["to_one_n_plus_one"].child_count == 8
    assert by_origin["to_one_n_plus_one"].association.attr_name == "customer"

    assert "nested_n_plus_one" in by_origin
    nested = by_origin["nested_n_plus_one"]
    assert nested.rule_id == "NPLUS-006"
    assert nested.child_count == 8
    assert len(nested.nested_children) == 1
    assert nested.nested_children[0].child_count == 8
    assert nested.total_selects_display == "1 + 8 + 8"

    assert "inverse_one_to_one" in by_origin
    assert by_origin["inverse_one_to_one"].rule_id == "NPLUS-004"

    assert "element_collection_n_plus_one" in by_origin
    assert by_origin["element_collection_n_plus_one"].rule_id == "NPLUS-005"

    # entity_graph_fixed must NOT be reported as N+1
    assert "entity_graph_fixed" not in by_origin


def test_batch_fixed_not_reported_as_n_plus_one_and_reported_as_mitigated(tools):
    out = tools(
        "jpa_find_n_plus_one",
        evidence=str(REAL / "orders-boot3" / "batch-fixed.log"),
        repo_path=str(APPS / "orders-boot3"),
    )
    assert "Mitigated by batch fetching" in out
    assert "collection_n_plus_one: Order.items mitigated by batch fetching (batch size 5" in out
    # collection_n_plus_one should no longer appear as an NPLUS-001 finding
    assert "unit: collection_n_plus_one" not in out


# ---------------------------------------------------------------- 6. Other patterns
@pytest.mark.parametrize(
    "app,expected_warn",
    [
        ("orders-boot2", "HHH000104: firstResult/maxResults specified with collection fetch; applying in memory!"),
        ("orders-boot3", "HHH90003004: firstResult/maxResults specified with collection fetch; applying in memory"),
    ],
)
def test_other_patterns_and_exact_pagination_warnings(app: str, expected_warn: str, tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(FIXTURES.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    repo_model = scan_repository(APPS / app, ctx)
    parsed = parse_sql_log((REAL / app / "sql-binds.log").read_text(encoding="utf-8", errors="replace"))
    pat = analyze_patterns(parsed, repo_model, min_repeats=5)

    assert any(r.repeat_count == 5 and r.origin == "repeated_identical_query" for r in pat.repeated_queries)
    assert any(w.rule_id == "QRY-005" and w.entity_name == "AuditEntry" and w.write_count == 50 for w in pat.unbatched_writes)
    assert pat.count_queries
    assert any(expected_warn in w for w in pat.pagination_in_memory)
    assert any("MultipleBagFetchException" in w for w in pat.multiple_bag_errors)

    # In batch-fixed.log (where jdbc.batch_size=25 is configured), BatchItem (SEQUENCE) is NOT flagged as un-batched,
    # whereas AuditEntry (IDENTITY) STILL triggers QRY-005!
    batch_parsed = parse_sql_log((REAL / app / "batch-fixed.log").read_text(encoding="utf-8", errors="replace"))
    # Simulate repo config having batch_size=25
    from dataclasses import replace
    cfg25 = replace(repo_model.config, jdbc_batch_size=25, default_batch_fetch_size=5)
    rm25 = replace(repo_model, config=cfg25)
    pat_batch = analyze_patterns(batch_parsed, rm25, min_repeats=5)
    assert not any(w.entity_name == "BatchItem" for w in pat_batch.unbatched_writes)
    assert any(w.entity_name == "AuditEntry" and w.rule_id == "QRY-005" for w in pat_batch.unbatched_writes)


# ---------------------------------------------------------------- 9. Entities & Repositories
def test_javax_and_jakarta_apps_produce_same_entity_model(tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(FIXTURES.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    m2 = scan_repository(APPS / "orders-boot2", ctx)
    m3 = scan_repository(APPS / "orders-boot3", ctx)

    assert {e.name for e in m2.entities} == {e.name for e in m3.entities}
    o2 = m2.entity_by_name("Order")
    o3 = m3.entity_by_name("Order")
    assert o2 and o3
    assert o2.table_name == o3.table_name == "orders"

    cust_assoc_2 = next(a for a in o2.associations if a.attr_name == "customer")
    cust_assoc_3 = next(a for a in o3.associations if a.attr_name == "customer")
    assert cust_assoc_2.fetch == "EAGER" and cust_assoc_2.fetch_is_default is True
    assert cust_assoc_3.fetch == "EAGER" and cust_assoc_3.fetch_is_default is True
    assert cust_assoc_3.join_column == "customer_id"

    items_3 = next(a for a in o3.associations if a.attr_name == "items")
    assert items_3.collection_kind == "bag"
    assert items_3.fetch == "LAZY"

    assert m2.entity_by_name("AuditEntry").id_strategy == "IDENTITY"
    assert m3.entity_by_name("BatchItem").id_strategy == "SEQUENCE"
    assert m3.config.spring_boot_version == "3.4.1"
    assert m2.config.spring_boot_version == "2.7.18"


def test_entity_property_access_lombok_set_batch_and_index(tmp_path: Path):
    repo = tmp_path / "sample-repo"
    java_dir = repo / "src" / "main" / "java" / "com" / "acme"
    java_dir.mkdir(parents=True)
    (java_dir / "Invoice.java").write_text(
        """package com.acme;
import jakarta.persistence.*;
import lombok.Data;
import org.hibernate.annotations.BatchSize;
import java.util.Set;

@Data
@Entity
@Table(name = "invoice", indexes = {@Index(name = "idx_inv_num", columnList = "invoice_number", unique = true)})
public class Invoice {
    private Long id;
    private String invoiceNumber;
    private Set<InvoiceLine> lines;

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE)
    public Long getId() { return id; }

    @Column(name = "invoice_number", nullable = false)
    public String getInvoiceNumber() { return invoiceNumber; }

    @OneToMany(mappedBy = "invoice")
    @BatchSize(size = 25)
    public Set<InvoiceLine> getLines() { return lines; }
}
""",
        encoding="utf-8",
    )
    ctx = JpaContext(settings=Settings(allowed_roots=(tmp_path.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    m = scan_repository(repo, ctx)
    inv = m.entity_by_name("Invoice")
    assert inv is not None
    assert inv.access_type == "property"
    assert inv.lombok_unsafe_lazy is True
    assert inv.table_indexes[0].columns == ["invoice_number"]
    lines_assoc = next(a for a in inv.associations if a.attr_name == "lines")
    assert lines_assoc.collection_kind == "set"
    assert lines_assoc.batch_size == 25


# ---------------------------------------------------------------- 10. Naming
def test_naming_strategies_and_join_columns():
    assert to_snake_case("orderNumber") == "order_number"
    assert to_snake_case("OrderItem") == "order_item"
    assert classify_naming_strategy("org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy") == ("snake_case", False)
    assert classify_naming_strategy("org.springframework.boot.orm.jpa.hibernate.SpringPhysicalNamingStrategy") == ("snake_case", False)
    assert classify_naming_strategy("org.hibernate.boot.model.naming.PhysicalNamingStrategyStandardImpl") == ("standard", False)
    assert classify_naming_strategy("com.acme.CustomNaming") == ("snake_case", True)
    assert resolve_physical_name("orderNumber", naming_mode="standard") == "ordernumber"
    assert resolve_physical_name("orderNumber", explicit_name="ord_no") == "ord_no"
    assert resolve_join_column_name("customer") == "customer_id"


# ---------------------------------------------------------------- 11. Migrations (Flyway + Liquibase XML/YAML)
def test_migrations_flyway_drop_order_and_liquibase_xml_yaml(tmp_path: Path):
    # Flyway with DROP INDEX in V3
    fw_repo = tmp_path / "fw"
    mig_dir = fw_repo / "src" / "main" / "resources" / "db" / "migration"
    mig_dir.mkdir(parents=True)
    (mig_dir / "V1__init.sql").write_text(
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL REFERENCES customer(id));\n"
        "CREATE INDEX idx_temp ON orders (customer_id);\n",
        encoding="utf-8",
    )
    (mig_dir / "V2__add_status.sql").write_text(
        "CREATE INDEX idx_orders_status ON orders (status);\n",
        encoding="utf-8",
    )
    (mig_dir / "V3__drop_temp.sql").write_text(
        "DROP INDEX idx_temp;\n",
        encoding="utf-8",
    )
    ctx = JpaContext(settings=Settings(allowed_roots=(tmp_path.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    fw_model = scan_repository(fw_repo, ctx)
    fw_schema = collect_schema_indexes(fw_repo, fw_model, ctx)
    assert fw_schema.highest_flyway_version == 3
    idx_names = {ix.name for ix in fw_schema.indexes_by_table["orders"]}
    assert "idx_temp" not in idx_names
    assert "idx_orders_status" in idx_names

    # Liquibase XML + YAML
    lb_repo = tmp_path / "lb"
    cl_dir = lb_repo / "src" / "main" / "resources" / "db" / "changelog"
    cl_dir.mkdir(parents=True)
    (cl_dir / "db.changelog-master.xml").write_text(
        """<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog">
  <include file="db/changelog/001-init.xml"/>
  <include file="db/changelog/002-extra.yaml"/>
</databaseChangeLog>""",
        encoding="utf-8",
    )
    (cl_dir / "001-init.xml").write_text(
        """<databaseChangeLog xmlns="http://www.liquibase.org/xml/ns/dbchangelog">
  <changeSet id="1" author="dev">
    <createTable tableName="orders">
      <column name="id" type="bigint"><constraints primaryKey="true"/></column>
      <column name="customer_id" type="bigint"/>
    </createTable>
    <createIndex tableName="orders" indexName="idx_ord_cust">
      <column name="customer_id"/>
    </createIndex>
  </changeSet>
</databaseChangeLog>""",
        encoding="utf-8",
    )
    (cl_dir / "002-extra.yaml").write_text(
        """databaseChangeLog:
  - changeSet:
      id: 2
      author: dev
      changes:
        - createIndex:
            tableName: orders
            indexName: idx_ord_status
            columns:
              - column:
                  name: status
""",
        encoding="utf-8",
    )
    lb_model = scan_repository(lb_repo, ctx)
    lb_schema = collect_schema_indexes(lb_repo, lb_model, ctx)
    assert lb_schema.migration_tool == "liquibase"
    lb_names = {ix.name for ix in lb_schema.indexes_by_table["orders"]}
    assert {"pk_orders", "idx_ord_cust", "idx_ord_status"} <= lb_names


# ---------------------------------------------------------------- 12. Index check
def test_index_check_fk_leftmost_wildcard_and_function(tools):
    out_real = tools(
        "jpa_check_indexes",
        repo_path=str(APPS / "orders-boot3"),
        evidence=str(REAL / "orders-boot3" / "sql-binds.log"),
    )
    assert "IDX-001" in out_real
    assert "order_item.order_id" in out_real
    # orders.customer_id IS indexed in V2__indexes.sql, so it must NOT be flagged
    assert "orders.customer_id" not in out_real

    # Leftmost prefix: orders has composite index (status, created_at)
    # Filtering on created_at alone violates leftmost-prefix -> IDX-002
    out_left = tools(
        "jpa_check_indexes",
        repo_path=str(APPS / "orders-boot3"),
        sql="select id from orders where created_at = '2026-12-08'",
    )
    assert "IDX-002" in out_left

    # Filtering on status alone IS covered by (status, created_at) -> no IDX-002 on status
    out_cov = tools(
        "jpa_check_indexes",
        repo_path=str(APPS / "orders-boot3"),
        sql="select id from orders where status = 'OPEN'",
    )
    assert "IDX-002" not in out_cov

    # IDX-003 leading wildcard LIKE and IDX-004 lower(col)
    out_craft = tools(
        "jpa_check_indexes",
        repo_path=str(APPS / "orders-boot3"),
        sql="select id from customer where name like '%alice' and lower(email) = 'a@b.com'",
    )
    assert "IDX-003" in out_craft
    assert "IDX-004" in out_craft


# ---------------------------------------------------------------- All 33 rules positive + negative fixtures
def test_every_rule_has_positive_and_negative_fixture_and_jpa_rules_resource(tmp_path: Path):
    rules = get_rules()
    assert len(rules) == 33
    md = render_rules_markdown()
    for r in rules:
        assert r.id in md

    ctx = JpaContext(settings=Settings(allowed_roots=(FIXTURES.resolve(), tmp_path.resolve()), cache_dir=(tmp_path / "c").resolve()))
    repo_model = scan_repository(APPS / "orders-boot3", ctx)
    parsed = parse_sql_log((REAL / "orders-boot3" / "sql-binds.log").read_text(encoding="utf-8", errors="replace"))
    pat = analyze_patterns(parsed, repo_model, min_repeats=5)

    # Craft additional signals to cover QRY-002, QRY-003, QRY-004, FETCH-003, FETCH-006, IDX-001..005, PLAN-001..006, CFG-001..004
    from jpa_sql_analyzer_mcp.entities import RepoMethod, RepositoryInfo
    from dataclasses import replace

    # Add synthetic FETCH-003, FETCH-005, FETCH-006, NPLUS-002, NPLUS-003 so every rule in the 33-rule catalogue has a positive trigger
    extra_methods = [
        RepoMethod("findDual", "List<Order>", "", False, False, False, query_value="SELECT DISTINCT o FROM Order o JOIN FETCH o.items JOIN FETCH o.customer", risks=["FETCH-003", "FETCH-006"], line=99),
    ]
    patched_entities = [
        replace(e, lombok_unsafe_lazy=True, lombok_annotations=["Data"]) if e.name == "Order" else e
        for e in repo_model.entities
    ]
    rm_ext = replace(
        repo_model,
        config=replace(repo_model.config, show_sql=True),
        entities=patched_entities,
        repositories=[*repo_model.repositories, RepositoryInfo("ExtraRepo", "com.acme.ExtraRepo", "ExtraRepo.java", 1, "Order", "Long", extra_methods)],
    )
    # Add QRY-002, QRY-003, QRY-004, NPLUS-002, NPLUS-003 into pat copy
    dummy_sel = parsed.active_statements[0]
    dummy_ins = next(s for s in parsed.active_statements if s.norm.kind == "insert")
    from jpa_sql_analyzer_mcp.patterns import NPlusOnePattern, UnbatchedWriteFinding
    pat_ext = replace(
        pat,
        n_plus_one=[
            *pat.n_plus_one,
            NPlusOnePattern("NPLUS-002", "To-one EAGER", "U_E", "t1", "to_one_eager", dummy_sel, dummy_sel, 8, 8, 10.0, 8.0, "high", ["distinct binds"]),
            NPlusOnePattern("NPLUS-003", "To-one LAZY", "U_L", "t2", "to_one_lazy", dummy_sel, dummy_sel, 8, 8, 10.0, 8.0, "high", ["distinct binds"]),
        ],
        large_results=[(dummy_sel, 2500)],
        large_in_lists=[(dummy_sel, 1500)],
        unbatched_writes=[
            *pat.unbatched_writes,
            UnbatchedWriteFinding("U9", "batch", dummy_ins, 20, "batch_item", "BatchItem", "SEQUENCE", "QRY-004", "unbatched"),
        ],
    )

    idx_findings = [
        IndexFinding("IDX-001", "high", "order_item", ("order_id",), "fk", "CREATE INDEX idx ON order_item(order_id);"),
        IndexFinding("IDX-002", "high", "orders", ("created_at",), "eq", "CREATE INDEX idx ON orders(created_at);"),
        IndexFinding("IDX-003", "medium", "customer", ("name",), "wildcard"),
        IndexFinding("IDX-004", "medium", "customer", ("email",), "lower(email)"),
        IndexFinding("IDX-005", "medium", "orders", ("status", "created_at"), "order by"),
    ]
    plan_findings = [
        PlanFinding("PLAN-001", "high", "order_item", "Seq Scan", "seq scan", 50000, 10),
        PlanFinding("PLAN-002", "high", "order_item", "ALL", "full table scan", 50000, 10),
        PlanFinding("PLAN-003", "medium", "orders", "filesort", "Using filesort", 1000, 10),
        PlanFinding("PLAN-004", "high", "orders", "Filter", "rows_examined 50000 >> 10", 50000, 10),
        PlanFinding("PLAN-005", "high", "order_item", "Nested Loop", "inner Seq Scan", 10000, 100),
        PlanFinding("PLAN-006", "medium", "order_item", "SCAN order_item", "SCAN table", None, None),
    ]
    pos_sig = Signals(
        log_analysis=parsed,
        patterns=pat_ext,
        repo_model=rm_ext,
        index_findings=idx_findings,
        plan_findings=plan_findings,
    )
    matched_ids = {mr.rule.id for mr in evaluate_rules(pos_sig)}
    missing_pos = {r.id for r in rules} - matched_ids
    assert not missing_pos, f"Rules failed to fire on positive fixture: {sorted(missing_pos)}"

    # Negative fixture: empty / clean signals must fire ZERO rules
    clean_sig = Signals()
    assert evaluate_rules(clean_sig) == []

    # Lookup exact & fuzzy
    r_exact, sugg_exact = lookup_rule("NPLUS-001")
    assert r_exact and r_exact.id == "NPLUS-001" and sugg_exact == []
    r_miss, sugg_miss = lookup_rule("NPLUS-999")
    assert r_miss is None and len(sugg_miss) == 5
