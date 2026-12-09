"""
Regression tests for the fixes made in the Claude Code review of the Antigravity build.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import re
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
from jpa_sql_analyzer_mcp.fixes import generate_nplus_fix  # noqa: E402
from jpa_sql_analyzer_mcp.patterns import analyze_patterns  # noqa: E402
from jpa_sql_analyzer_mcp.sqllog import parse_sql_log  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL = FIXTURES / "real"
APPS = FIXTURES / "apps"


def _read(app: str, name: str) -> str:
    return (REAL / app / name).read_text(encoding="utf-8", errors="replace")


def _patterns(app: str, log: str, tmp_path: Path):
    ctx = JpaContext(settings=Settings(allowed_roots=(FIXTURES.resolve(),), cache_dir=(tmp_path / "c").resolve()))
    repo_model = scan_repository(APPS / app, ctx)
    return analyze_patterns(parse_sql_log(_read(app, log)), repo_model, min_repeats=5), repo_model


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


def test_datasource_proxy_statements_are_unquoted_and_classified():
    """datasource-proxy writes Query:["select ..."]: the quotes must not turn every statement into 'other'."""
    parsed = parse_sql_log(_read("orders-boot3", "datasource-proxy.log"))
    kinds = {s.norm.kind for s in parsed.active_statements}
    assert "select" in kinds and "insert" in kinds
    assert not any(s.raw_sql.startswith('"') for s in parsed.statements)
    assert not any(s.raw_sql.strip() == "," for s in parsed.statements)


@pytest.mark.parametrize("log", ["sql-binds.log", "datasource-proxy.log", "p6spy.log"])
def test_same_n_plus_one_found_in_every_log_format(log: str, tmp_path: Path):
    pat, _ = _patterns("orders-boot3", log, tmp_path)
    origins = {p.origin for p in pat.n_plus_one}
    assert {"collection_n_plus_one", "to_one_n_plus_one", "nested_n_plus_one", "inverse_one_to_one"} <= origins


def test_unpaged_jpql_query_is_not_credited_to_a_paged_or_other_finder(tmp_path: Path):
    pat, _ = _patterns("orders-boot3", "sql-binds.log", tmp_path)
    to_one = next(p for p in pat.n_plus_one if p.origin == "to_one_n_plus_one")
    m0 = to_one.starting_methods[0]
    assert m0.method_name == "createQuery"
    assert m0.file.endswith("ScenarioService.java")
    for p in pat.n_plus_one:
        for m in p.starting_methods:
            assert "findByOrderNumber" not in m.method_name, "a finder on order_number cannot produce where status = ?"


def test_jpql_site_gets_a_fetch_graph_not_an_entity_graph_on_createQuery(tmp_path: Path):
    pat, repo_model = _patterns("orders-boot3", "sql-binds.log", tmp_path)
    nested = next(p for p in pat.n_plus_one if p.origin == "to_one_n_plus_one")
    fix = generate_nplus_fix(nested, repo_model)
    code = "\n".join(fix.code_lines)
    assert "createQuery();" not in code
    assert "createEntityGraph(Order.class)" in code
    assert 'addSubgraph("customer").addAttributeNodes("profile")' in code
    assert "jakarta.persistence.fetchgraph" in code


def test_same_pattern_in_two_units_is_reported_once(tmp_path: Path):
    pat, _ = _patterns("orders-boot3", "sql-binds.log", tmp_path)
    inverse = [p for p in pat.n_plus_one if p.rule_id == "NPLUS-004"]
    assert len(inverse) == 1
    assert inverse[0].also_in_units == ["element_collection_n_plus_one"]


def test_suggested_flyway_migrations_get_distinct_versions(tools):
    out = tools("jpa_check_indexes", repo_path=str(APPS / "orders-boot3"))
    versions = re.findall(r"\bV(\d+)__add_index_", out)
    assert len(versions) >= 2
    assert len(versions) == len(set(versions)), versions


def test_next_lines_number_from_one_and_hints_are_not_quoted(tools):
    out = tools("jpa_check_indexes", repo_path=str(APPS / "orders-boot3"))
    nxt = out.split("Next", 1)[1].strip().splitlines()
    assert nxt[0].lstrip().startswith("1. ")
    req = tools("jpa_explain_request", sql_or_group="select o.id from orders o where o.customer_id = ?", dialect="postgresql")
    assert "'<" not in req, "a quoted '<hint>' reads as a real value"
