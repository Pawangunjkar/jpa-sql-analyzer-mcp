"""
Database EXPLAIN request builder (for db-mcp hand-off) and multi-dialect execution
plan parser / analyzer (PostgreSQL, MySQL/MariaDB, SQLite, Oracle, SQL Server).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from jpa_sql_analyzer_mcp.hints import call
from jpa_sql_analyzer_mcp.redact import is_secret_bind_value, redact_text
from jpa_sql_analyzer_mcp.rules import PlanFinding
from jpa_sql_analyzer_mcp.sqllog import BindParam
from jpa_sql_analyzer_mcp.sqlnorm import normalize_sql

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INT_SQL_TYPES = frozenset({
    "BIGINT", "INT8", "INTEGER", "INT", "INT4", "SMALLINT", "INT2", "TINYINT", "SERIAL", "BIGSERIAL",
})
_FLOAT_SQL_TYPES = frozenset({"NUMERIC", "DECIMAL", "FLOAT", "FLOAT4", "FLOAT8", "DOUBLE", "REAL"})
_BOOL_SQL_TYPES = frozenset({"BOOLEAN", "BOOL", "BIT"})

_PG_TEXT_NODE_RE = re.compile(
    r"^(?P<indent>\s*)(?:->\s*)?(?P<node>[A-Za-z][A-Za-z0-9_ ]+?)\s*"
    r"(?:\s+using\s+(?P<index>[A-Za-z0-9_.\"]+))?"
    r"(?:\s+on\s+(?P<relation>[A-Za-z0-9_.\"]+)(?:\s+(?P<alias>[A-Za-z0-9_]+))?)?\s*"
    r"\(cost=(?P<cost>[0-9.]+)\.\.(?P<tot_cost>[0-9.]+)\s+rows=(?P<est_rows>\d+)\s+width=\d+\)"
    r"(?:\s*\(actual time=[0-9.]+\.\.(?P<act_time>[0-9.]+)\s+rows=(?P<act_rows>\d+)\s+loops=(?P<loops>\d+)\))?",
    re.IGNORECASE,
)
_PG_ROWS_REMOVED_RE = re.compile(r"Rows Removed by Filter:\s*(\d+)", re.IGNORECASE)
_PG_FILTER_RE = re.compile(r"(?:Filter|Index Cond):\s*(.+)$", re.IGNORECASE)
_SQLITE_SEARCH_RE = re.compile(
    r"^(SEARCH|SCAN)\s+(?:TABLE\s+)?([A-Za-z0-9_\"`]+)(?:\s+AS\s+([A-Za-z0-9_]+))?"
    r"(?:\s+USING\s+(?:COVERING\s+)?INDEX\s+([A-Za-z0-9_]+))?",
    re.IGNORECASE,
)
_ORACLE_ROW_RE = re.compile(
    r"^\|\s*\*?\s*(\d+)\s*\|\s*([A-Z0-9 _-]+?)\s*\|\s*([A-Z0-9_$#]*)\s*\|\s*(\d+[KMG]?|)\s*\|",
    re.IGNORECASE,
)
_MSSQL_NODE_RE = re.compile(
    r"^(\s*(?:\|--)?)(.+?)(?:\((.*)\))?\s*$"
)


@dataclass(frozen=True)
class ExplainRequestResult:
    dialect: str
    kind: str
    parameterized_sql: str
    explain_sql: str
    params_json: str
    index_calls: list[str]
    explain_call: str
    needs_db_status: bool
    uses_generic_plan: bool
    analyze_applied: bool
    analyze_refused_reason: str
    manual_statements: list[str]
    notes: list[str]


@dataclass
class PlanNode:
    node_type: str
    relation: str = ""
    alias: str = ""
    index_name: str = ""
    estimated_rows: Optional[int] = None
    actual_rows: Optional[int] = None
    actual_loops: Optional[int] = None
    actual_time_ms: Optional[float] = None
    rows_removed: Optional[int] = None
    filter_expr: str = ""
    access_type: str = ""
    using_filesort: bool = False
    using_temporary: bool = False
    raw_detail: str = ""
    children: list["PlanNode"] = field(default_factory=list)


@dataclass
class PlanAnalysisResult:
    dialect: str
    source_format: str
    is_measured: bool
    planning_time_ms: Optional[float]
    execution_time_ms: Optional[float]
    root_nodes: list[PlanNode]
    findings: list[PlanFinding]
    suggested_indexes: list[str]
    notes: list[str]


def _normalize_dialect(dialect: str) -> str:
    d = (dialect or "").strip().lower()
    if d in ("pg", "postgres", "postgresql"):
        return "postgresql"
    if d in ("mysql", "mysql8"):
        return "mysql"
    if d in ("mariadb",):
        return "mariadb"
    if d in ("sqlite", "sqlite3"):
        return "sqlite"
    if d in ("oracle", "ora"):
        return "oracle"
    if d in ("mssql", "sqlserver", "tsql"):
        return "sqlserver"
    if d in ("h2",):
        return "h2"
    return ""


def _coerce_bind_json_value(
    bind: BindParam,
    col_hint: str,
) -> Any:
    """Convert a logged BindParam into a JSON-serializable typed value, masking secrets."""
    raw = bind.value
    if is_secret_bind_value(col_hint, raw):
        label = col_hint or f"p{bind.index}"
        return f"<a real {label}>"
    if raw is None:
        return None
    s = str(raw).strip()
    if s.lower() == "null" or s == "<null>":
        return None
    sql_t = (bind.sql_type or "").strip().upper()
    if sql_t in _BOOL_SQL_TYPES or (not sql_t and s.lower() in ("true", "false")):
        if s.lower() == "true":
            return True
        if s.lower() == "false":
            return False
    if (sql_t in _INT_SQL_TYPES or sql_t in ("NUMERIC", "DECIMAL", "")) and re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    if sql_t in _FLOAT_SQL_TYPES or (not sql_t and re.fullmatch(r"-?\d+\.\d+", s)):
        try:
            return float(s)
        except ValueError:
            pass
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        s = s[1:-1].replace("''", "'")
    return redact_text(s)


def replace_positional_params(sql: str, *, style: str = "named") -> tuple[str, int]:
    """
    Replace `?` JDBC placeholders outside string literals, quoted identifiers, and SQL comments
    with `:p1`, `:p2`, ... (style='named') or `$1`, `$2`, ... (style='dollar').
    """
    out: list[str] = []
    n = len(sql)
    i = 0
    idx = 0
    while i < n:
        ch = sql[i]
        # Line comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 1])
            i = end + 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 2])
            i = end + 2
            continue
        # Single-quoted string literal (supports '' and \')
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(sql[i:j])
            i = j
            continue
        # Double-quoted or backtick identifier
        if ch in ('"', "`"):
            quote = ch
            j = i + 1
            while j < n:
                if sql[j] == quote:
                    if j + 1 < n and sql[j + 1] == quote:
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(sql[i:j])
            i = j
            continue
        # Bracket-quoted identifier [...]
        if ch == "[":
            end = sql.find("]", i + 1)
            if end != -1:
                out.append(sql[i : end + 1])
                i = end + 1
                continue
        if ch == "?":
            idx += 1
            out.append(f"${idx}" if style == "dollar" else f":p{idx}")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), idx


def _clean_sql_for_explain(sql: str) -> str:
    """Strip leading Hibernate /* ... */ comment and collapse excessive internal newlines safely."""
    s = (sql or "").strip()
    if s.startswith("/*"):
        end = s.find("*/")
        if end != -1:
            s = s[end + 2 :].strip()
    return re.sub(r"\s+", " ", s).rstrip(";").strip()


def _validate_ident(name: str) -> str:
    clean = name.strip().strip('"').strip("`").strip("[]")
    if "." in clean:
        clean = clean.split(".")[-1]
    if _IDENT_RE.fullmatch(clean):
        return clean.lower()
    return ""


def build_explain_request(
    sql: str,
    *,
    binds: Optional[list[BindParam]] = None,
    dialect: str = "",
    analyze: bool = False,
    db_session: str = "",
) -> ExplainRequestResult:
    """Build complete, ready-to-run db-mcp `db_query` EXPLAIN and index-lookup calls."""
    cleaned = _clean_sql_for_explain(sql)
    norm = normalize_sql(cleaned)
    d = _normalize_dialect(dialect)
    notes: list[str] = []
    if not d:
        d = "postgresql"
        notes.append("No dialect specified; defaulting to postgresql (pass dialect='mysql'|'sqlite'|'oracle'|'sqlserver' to override).")
    elif d == "h2":
        notes.append("H2 detected; emitting standard EXPLAIN ANALYZE / index-agnostic SQL, or specify target DB dialect (e.g. postgresql).")

    bind_list = list(binds or [])
    pred_cols = [p.column for p in norm.predicates if p.column]

    # Safety: refuse ANALYZE on non-SELECT statements
    analyze_applied = False
    analyze_refused_reason = ""
    if analyze:
        if norm.kind != "select":
            analyze_refused_reason = (
                f"Refused EXPLAIN ANALYZE on {norm.kind.upper()} statement: "
                "EXPLAIN ANALYZE executes the statement and would modify data. Using non-executing EXPLAIN only."
            )
            notes.append(analyze_refused_reason)
        elif d == "sqlite":
            notes.append("SQLite has no EXPLAIN ANALYZE; using EXPLAIN QUERY PLAN (read-only plan).")
        else:
            analyze_applied = True
            notes.append("EXPLAIN ANALYZE actually executes this SELECT statement against the database.")

    # Count `?` placeholders first to see if binds are missing for PostgreSQL GENERIC_PLAN
    _, qcount = replace_positional_params(cleaned, style="named")
    has_binds = len(bind_list) > 0
    uses_generic_plan = (
        d == "postgresql"
        and qcount > 0
        and not has_binds
        and not analyze_applied
    )

    if uses_generic_plan:
        param_sql, _ = replace_positional_params(cleaned, style="dollar")
        params_dict: dict[str, Any] = {}
        explain_sql = f"EXPLAIN (GENERIC_PLAN, FORMAT JSON) {param_sql}"
        notes.append(
            "No bind values were available, so GENERIC_PLAN ($1..$n) was emitted (PostgreSQL 16+). "
            "On PostgreSQL <= 15, replace $n with :pN and supply real binds in params_json."
        )
    else:
        param_sql, param_count = replace_positional_params(cleaned, style="named")
        params_dict = {}
        if has_binds:
            for pos in range(1, max(param_count, len(bind_list)) + 1):
                match_b = next((b for b in bind_list if b.index == pos), None)
                if match_b is None and pos - 1 < len(bind_list):
                    match_b = bind_list[pos - 1]
                col_hint = pred_cols[pos - 1] if pos - 1 < len(pred_cols) else ""
                if match_b is not None:
                    params_dict[f"p{pos}"] = _coerce_bind_json_value(match_b, col_hint)
                else:
                    params_dict[f"p{pos}"] = f"<a real {col_hint or f'p{pos}'}>"
        elif param_count > 0:
            for pos in range(1, param_count + 1):
                col_hint = pred_cols[pos - 1] if pos - 1 < len(pred_cols) else "value"
                params_dict[f"p{pos}"] = f"<a real {col_hint}>"
            notes.append("Bind values are not in the input; replace `<a real ...>` placeholders with sample values before running.")

        if d == "postgresql":
            opts = "ANALYZE, BUFFERS, FORMAT JSON" if analyze_applied else "FORMAT JSON"
            explain_sql = f"EXPLAIN ({opts}) {param_sql}"
        elif d in ("mysql", "mariadb"):
            if analyze_applied:
                explain_sql = (
                    f"ANALYZE FORMAT=JSON {param_sql}" if d == "mariadb" else f"EXPLAIN ANALYZE {param_sql}"
                )
                if d == "mysql":
                    notes.append("EXPLAIN ANALYZE requires MySQL 8.0.18+ (runs the SELECT and reports actual timings).")
            else:
                explain_sql = f"EXPLAIN FORMAT=JSON {param_sql}"
        elif d == "sqlite":
            explain_sql = f"EXPLAIN QUERY PLAN {param_sql}"
        elif d == "h2":
            explain_sql = f"EXPLAIN {param_sql}"
        elif d == "oracle":
            explain_sql = param_sql
        elif d == "sqlserver":
            explain_sql = param_sql
        else:
            explain_sql = f"EXPLAIN {param_sql}"

    params_json = json.dumps(params_dict, ensure_ascii=False)
    session_val = db_session.strip() or "<db-mcp session>"
    needs_db_status = not bool(db_session.strip())

    # Index lookup calls for validated table identifiers
    seen_tables: list[str] = []
    for tbl, _alias in norm.tables:
        clean_t = _validate_ident(tbl)
        if clean_t and clean_t not in seen_tables:
            seen_tables.append(clean_t)

    index_calls: list[str] = []
    manual_statements: list[str] = []

    if d == "oracle":
        manual_statements = [
            f"EXPLAIN PLAN FOR {param_sql};",
            "SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY);",
        ]
        notes.append(
            "Oracle EXPLAIN PLAN requires two statements that a single db_query call cannot hold. "
            "Run the statements above in SQL*Plus/SQLcl and pass the DBMS_XPLAN output to jpa_analyze_plan(plan='<DBMS_XPLAN output>', dialect='oracle')."
        )
        explain_call = ""
    elif d == "sqlserver":
        manual_statements = [
            "SET SHOWPLAN_TEXT ON;",
            "GO",
            f"{param_sql};",
            "GO",
            "SET SHOWPLAN_TEXT OFF;",
        ]
        notes.append(
            "SQL Server SHOWPLAN_TEXT uses session SET options that a single db_query call cannot hold. "
            "Run the statements above in SSMS/sqlcmd and pass the output to jpa_analyze_plan(plan='<SHOWPLAN_TEXT output>', dialect='sqlserver')."
        )
        explain_call = ""
    else:
        explain_call = call(
            "db_query",
            sql=explain_sql,
            params_json=params_json,
            session_name=session_val,
        )
        for tbl in seen_tables:
            if d == "postgresql":
                index_calls.append(
                    call(
                        "db_query",
                        sql="select indexname, indexdef from pg_indexes where schemaname = current_schema() and tablename = :t",
                        params_json=json.dumps({"t": tbl}),
                        session_name=session_val,
                    )
                )
            elif d in ("mysql", "mariadb"):
                index_calls.append(
                    call(
                        "db_query",
                        sql=(
                            "select index_name, column_name, seq_in_index, non_unique "
                            "from information_schema.statistics "
                            "where table_schema = database() and table_name = :t "
                            "order by index_name, seq_in_index"
                        ),
                        params_json=json.dumps({"t": tbl}),
                        session_name=session_val,
                    )
                )
            elif d == "sqlite":
                index_calls.append(
                    call(
                        "db_query",
                        sql=f"select * from pragma_index_list('{tbl}')",
                        params_json="{}",
                        session_name=session_val,
                    )
                )
                index_calls.append(
                    call(
                        "db_query",
                        sql=f"select il.name as index_name, ii.seqno, ii.name as column_name, il.[unique] from pragma_index_list('{tbl}') il join pragma_index_info(il.name) ii on 1=1 order by il.name, ii.seqno",
                        params_json="{}",
                        session_name=session_val,
                    )
                )

    return ExplainRequestResult(
        dialect=d,
        kind=norm.kind,
        parameterized_sql=param_sql,
        explain_sql=explain_sql,
        params_json=params_json,
        index_calls=index_calls,
        explain_call=explain_call,
        needs_db_status=needs_db_status,
        uses_generic_plan=uses_generic_plan,
        analyze_applied=analyze_applied,
        analyze_refused_reason=analyze_refused_reason,
        manual_statements=manual_statements,
        notes=notes,
    )


def _to_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return int(round(val))
    s = str(val).strip().upper()
    mult = 1
    if s.endswith("K"):
        mult = 1000
        s = s[:-1]
    elif s.endswith("M"):
        mult = 1_000_000
        s = s[:-1]
    elif s.endswith("G"):
        mult = 1_000_000_000
        s = s[:-1]
    try:
        return int(float(s) * mult)
    except ValueError:
        return None


def _to_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (ValueError, TypeError):
        return None


def _parse_pg_json_node(obj: dict[str, Any]) -> PlanNode:
    rows_removed = _to_int(obj.get("Rows Removed by Filter"))
    act_rows = _to_int(obj.get("Actual Rows"))
    loops = _to_int(obj.get("Actual Loops"))
    act_time = _to_float(obj.get("Actual Total Time"))
    est_rows = _to_int(obj.get("Plan Rows"))
    children = [_parse_pg_json_node(c) for c in obj.get("Plans", []) if isinstance(c, dict)]
    return PlanNode(
        node_type=str(obj.get("Node Type", "Unknown")),
        relation=str(obj.get("Relation Name", "")),
        alias=str(obj.get("Alias", "")),
        index_name=str(obj.get("Index Name", "")),
        estimated_rows=est_rows,
        actual_rows=act_rows,
        actual_loops=loops,
        actual_time_ms=act_time,
        rows_removed=rows_removed,
        filter_expr=str(obj.get("Filter") or obj.get("Index Cond") or ""),
        children=children,
    )


def _parse_pg_text(lines: list[str]) -> tuple[list[PlanNode], Optional[float], Optional[float]]:
    roots: list[PlanNode] = []
    stack: list[tuple[int, PlanNode]] = []
    last_node: Optional[PlanNode] = None
    planning_ms: Optional[float] = None
    exec_ms: Optional[float] = None

    for line in lines:
        pm = re.search(r"Planning Time:\s*([0-9.]+)\s*ms", line, re.IGNORECASE)
        if pm:
            planning_ms = _to_float(pm.group(1))
            continue
        em = re.search(r"Execution Time:\s*([0-9.]+)\s*ms", line, re.IGNORECASE)
        if em:
            exec_ms = _to_float(em.group(1))
            continue

        nm = _PG_TEXT_NODE_RE.match(line)
        if nm:
            indent = len(nm.group("indent") or "") + (2 if "->" in line else 0)
            node = PlanNode(
                node_type=nm.group("node").strip(),
                relation=(nm.group("relation") or "").strip('"'),
                alias=nm.group("alias") or "",
                index_name=(nm.group("index") or "").strip('"'),
                estimated_rows=_to_int(nm.group("est_rows")),
                actual_rows=_to_int(nm.group("act_rows")),
                actual_loops=_to_int(nm.group("loops")),
                actual_time_ms=_to_float(nm.group("act_time")),
            )
            while stack and stack[-1][0] >= indent:
                stack.pop()
            if stack:
                stack[-1][1].children.append(node)
            else:
                roots.append(node)
            stack.append((indent, node))
            last_node = node
            continue

        if last_node is not None:
            rrm = _PG_ROWS_REMOVED_RE.search(line)
            if rrm:
                last_node.rows_removed = _to_int(rrm.group(1))
                continue
            fm = _PG_FILTER_RE.search(line)
            if fm and not last_node.filter_expr:
                last_node.filter_expr = fm.group(1).strip()

    return roots, planning_ms, exec_ms


def _parse_mysql_json_block(block: dict[str, Any]) -> list[PlanNode]:
    nodes: list[PlanNode] = []

    def _collect_table(t: dict[str, Any]) -> PlanNode:
        tbl_name = str(t.get("table_name", ""))
        acc = str(t.get("access_type", ""))
        idx = str(t.get("key") or "")
        rows_exam = _to_int(t.get("rows_examined_per_scan"))
        rows_prod = _to_int(t.get("rows_produced_per_join"))
        filesort = bool(t.get("using_filesort", False))
        temp = bool(t.get("using_temporary_table", False))
        cond = str(t.get("attached_condition") or "")
        label = f"MySQL {acc or 'scan'}"
        return PlanNode(
            node_type=label,
            relation=tbl_name,
            index_name=idx,
            estimated_rows=rows_exam,
            actual_rows=rows_prod,
            filter_expr=cond,
            access_type=acc,
            using_filesort=filesort,
            using_temporary=temp,
        )

    def _walk(obj: Any) -> list[PlanNode]:
        found: list[PlanNode] = []
        if not isinstance(obj, dict):
            return found
        if "table" in obj and isinstance(obj["table"], dict):
            found.append(_collect_table(obj["table"]))
        if "nested_loop" in obj and isinstance(obj["nested_loop"], list):
            for entry in obj["nested_loop"]:
                found.extend(_walk(entry))
        if "ordering_operation" in obj and isinstance(obj["ordering_operation"], dict):
            oo = obj["ordering_operation"]
            children = _walk(oo)
            if bool(oo.get("using_filesort", False)) or bool(oo.get("using_temporary_table", False)):
                op_node = PlanNode(
                    node_type="Sort / Temp",
                    using_filesort=bool(oo.get("using_filesort", False)),
                    using_temporary=bool(oo.get("using_temporary_table", False)),
                    children=children,
                )
                found.append(op_node)
            else:
                found.extend(children)
        if "grouping_operation" in obj and isinstance(obj["grouping_operation"], dict):
            go = obj["grouping_operation"]
            children = _walk(go)
            if bool(go.get("using_filesort", False)) or bool(go.get("using_temporary_table", False)):
                found.append(
                    PlanNode(
                        node_type="Group / Temp",
                        using_filesort=bool(go.get("using_filesort", False)),
                        using_temporary=bool(go.get("using_temporary_table", False)),
                        children=children,
                    )
                )
            else:
                found.extend(children)
        if "duplicates_removal" in obj and isinstance(obj["duplicates_removal"], dict):
            found.extend(_walk(obj["duplicates_removal"]))
        if "query_block" in obj and isinstance(obj["query_block"], dict):
            found.extend(_walk(obj["query_block"]))
        return found

    nodes.extend(_walk(block))
    return nodes


def _parse_sqlite_rows(rows: list[dict[str, Any]]) -> list[PlanNode]:
    by_id: dict[int, PlanNode] = {}
    parents: list[tuple[int, int]] = []
    for idx, r in enumerate(rows):
        rl = {str(k).lower(): v for k, v in r.items()}
        rid = _to_int(rl.get("id"))
        if rid is None:
            rid = idx + 1
        pid = _to_int(rl.get("parent")) or 0
        detail = str(rl.get("detail", "")).strip()
        m = _SQLITE_SEARCH_RE.match(detail)
        if m:
            verb = m.group(1).upper()
            rel = (m.group(2) or "").strip('"`')
            alias = m.group(3) or ""
            idx_name = m.group(4) or ""
            if "USING INTEGER PRIMARY KEY" in detail.upper():
                idx_name = idx_name or "INTEGER PRIMARY KEY"
            node_type = f"SQLite {verb}"
        else:
            rel = ""
            alias = ""
            idx_name = ""
            node_type = detail or "SQLite Step"
        node = PlanNode(
            node_type=node_type,
            relation=rel,
            alias=alias,
            index_name=idx_name,
            raw_detail=detail,
        )
        by_id[rid] = node
        parents.append((rid, pid))

    roots: list[PlanNode] = []
    for rid, pid in parents:
        node = by_id[rid]
        if pid in by_id and pid != rid:
            by_id[pid].children.append(node)
        else:
            roots.append(node)
    return roots


def _parse_oracle_xplan(text: str) -> list[PlanNode]:
    nodes: list[PlanNode] = []
    for line in text.splitlines():
        m = _ORACLE_ROW_RE.match(line)
        if not m:
            continue
        op = m.group(2).strip()
        name = m.group(3).strip()
        rows_val = _to_int(m.group(4))
        idx = name if "INDEX" in op.upper() else ""
        rel = "" if "INDEX" in op.upper() else name
        nodes.append(
            PlanNode(
                node_type=op,
                relation=rel.lower() if rel else "",
                index_name=idx.lower() if idx else "",
                estimated_rows=rows_val,
                raw_detail=line.strip(),
            )
        )
    return nodes


def _parse_sqlserver_showplan(text: str) -> list[PlanNode]:
    roots: list[PlanNode] = []
    stack: list[tuple[int, PlanNode]] = []
    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped or stripped.startswith("StmtText") or set(stripped) <= {"-"}:
            continue
        m = _MSSQL_NODE_RE.match(stripped)
        if not m:
            continue
        prefix, body, args = m.group(1), m.group(2).strip(), (m.group(3) or "")
        indent = len(prefix)
        rel = ""
        idx = ""
        obj_m = re.search(r"OBJECT:\(\[[^\]]+\]\.\[[^\]]+\]\.\[([^\]]+)\](?:,\s*\[([^\]]+)\])?", args, re.IGNORECASE)
        if obj_m:
            rel = obj_m.group(1).lower()
            if obj_m.group(2):
                idx = obj_m.group(2).lower()
        node = PlanNode(
            node_type=body,
            relation=rel,
            index_name=idx,
            raw_detail=stripped.strip(),
        )
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if stack:
            stack[-1][1].children.append(node)
        else:
            roots.append(node)
        stack.append((indent, node))
    return roots


def _iter_nodes(nodes: list[PlanNode]):
    for n in nodes:
        yield n
        yield from _iter_nodes(n.children)


def _evaluate_plan_rules(
    dialect: str,
    root_nodes: list[PlanNode],
    sql: str,
) -> tuple[list[PlanFinding], list[str]]:
    findings: list[PlanFinding] = []
    norm = normalize_sql(sql) if sql.strip() else None
    has_filter_sql = bool(norm and (norm.predicates or norm.joins))
    suggested_indexes: list[str] = []

    alias_to_table: dict[str, str] = {}
    if norm:
        for tbl, alias in norm.tables:
            t_clean = _validate_ident(tbl)
            if t_clean:
                alias_to_table[t_clean] = t_clean
                if alias:
                    alias_to_table[alias.lower()] = t_clean

    def _resolve_table_name(name: str) -> str:
        ident = _validate_ident(name)
        if ident and ident in alias_to_table:
            return alias_to_table[ident]
        if norm and len(norm.tables) == 1:
            only = _validate_ident(norm.tables[0][0])
            if only:
                return only
        return ident

    def _suggest_idx_for(table: str) -> None:
        tbl = _resolve_table_name(table)
        if not tbl:
            return
        if norm:
            cols: list[str] = []
            for p in norm.predicates:
                pt = _validate_ident(p.table)
                if (not pt or pt == tbl) and p.column and not p.has_leading_wildcard:
                    if p.column not in cols:
                        cols.append(p.column)
            for ob_t, ob_c, _ in norm.order_by:
                obt = _validate_ident(ob_t)
                if (not obt or obt == tbl) and ob_c and ob_c not in cols:
                    cols.append(ob_c)
            if cols:
                col_list = ", ".join(cols)
                ddl = f"CREATE INDEX idx_{tbl}_{'_'.join(cols)} ON {tbl} ({col_list});"
                if ddl not in suggested_indexes:
                    suggested_indexes.append(ddl)

    for node in _iter_nodes(root_nodes):
        nt_low = node.node_type.lower()
        rel = node.relation or node.alias

        # PLAN-001: PostgreSQL Seq Scan
        if "seq scan" in nt_low:
            est = node.estimated_rows
            act = node.actual_rows
            removed = node.rows_removed or 0
            if (
                node.filter_expr
                or has_filter_sql
                or (est is not None and est >= 100)
                or removed >= 100
            ):
                sev = "high" if ((est or 0) >= 1000 or removed >= 1000 or (act is not None and removed >= 100)) else "medium"
                findings.append(
                    PlanFinding(
                        rule_id="PLAN-001",
                        severity=sev,
                        relation=rel,
                        node_type=node.node_type,
                        reason=f"Seq Scan on {rel or 'relation'}" + (f" with filter {node.filter_expr}" if node.filter_expr else ""),
                        estimated_rows=est,
                        actual_rows=act,
                    )
                )
                _suggest_idx_for(rel)

        # PLAN-002: MySQL access type ALL
        if node.access_type.upper() == "ALL":
            est = node.estimated_rows
            if node.filter_expr or has_filter_sql or (est is None or est >= 100):
                sev = "high" if (est is None or est >= 1000) else "medium"
                findings.append(
                    PlanFinding(
                        rule_id="PLAN-002",
                        severity=sev,
                        relation=rel,
                        node_type="access_type=ALL",
                        reason=f"Full table scan (ALL) on {rel or 'table'} (~{est or '?'} rows examined)",
                        estimated_rows=est,
                        actual_rows=node.actual_rows,
                    )
                )
                _suggest_idx_for(rel)

        # PLAN-003: MySQL filesort / temporary table
        if node.using_filesort or node.using_temporary:
            parts = []
            if node.using_filesort:
                parts.append("Using filesort")
            if node.using_temporary:
                parts.append("Using temporary")
            findings.append(
                PlanFinding(
                    rule_id="PLAN-003",
                    severity="medium",
                    relation=rel,
                    node_type=" / ".join(parts),
                    reason=f"{' + '.join(parts)} required to sort/group rows",
                    estimated_rows=node.estimated_rows,
                    actual_rows=node.actual_rows,
                )
            )
            _suggest_idx_for(rel)

        # PLAN-004: Rows examined / removed far exceed rows returned
        if node.rows_removed is not None and node.actual_rows is not None:
            ratio_base = max(node.actual_rows, 1)
            if node.rows_removed >= 100 and node.rows_removed >= ratio_base * 10:
                findings.append(
                    PlanFinding(
                        rule_id="PLAN-004",
                        severity="high",
                        relation=rel,
                        node_type=node.node_type,
                        reason=f"Rows Removed by Filter ({node.rows_removed:,}) >> Actual Rows ({node.actual_rows:,})",
                        estimated_rows=node.estimated_rows,
                        actual_rows=node.actual_rows,
                    )
                )
                _suggest_idx_for(rel)
        elif node.access_type and node.estimated_rows is not None and node.actual_rows is not None:
            ratio_base = max(node.actual_rows, 1)
            if node.estimated_rows >= 100 and node.estimated_rows >= ratio_base * 10:
                findings.append(
                    PlanFinding(
                        rule_id="PLAN-004",
                        severity="high",
                        relation=rel,
                        node_type=node.node_type,
                        reason=f"rows_examined_per_scan ({node.estimated_rows:,}) >> rows_produced_per_join ({node.actual_rows:,})",
                        estimated_rows=node.estimated_rows,
                        actual_rows=node.actual_rows,
                    )
                )

        # PLAN-005: PostgreSQL Nested Loop with large outer estimate and unindexed inner Seq Scan
        if "nested loop" in nt_low and len(node.children) >= 2:
            outer = node.children[0]
            inner = node.children[1]
            outer_rows = outer.actual_rows if outer.actual_rows is not None else outer.estimated_rows
            inner_seq = any("seq scan" in c.node_type.lower() for c in _iter_nodes([inner]))
            if inner_seq and (outer_rows is None or outer_rows >= 50):
                inner_target = next((c for c in _iter_nodes([inner]) if "seq scan" in c.node_type.lower()), inner)
                findings.append(
                    PlanFinding(
                        rule_id="PLAN-005",
                        severity="high",
                        relation=inner_target.relation or inner_target.alias,
                        node_type="Nested Loop",
                        reason=(
                            f"Nested Loop with outer rows={outer_rows if outer_rows is not None else '?'} "
                            f"and inner Seq Scan on {inner_target.relation or 'inner table'}"
                        ),
                        estimated_rows=node.estimated_rows,
                        actual_rows=node.actual_rows,
                    )
                )
                _suggest_idx_for(inner_target.relation or inner_target.alias)

        # PLAN-006: SQLite SCAN <table> without USING INDEX
        if "sqlite scan" in nt_low and not node.index_name:
            if has_filter_sql or "SCAN " in node.raw_detail.upper():
                # Avoid firing PLAN-006 ONLY if sql explicitly has no WHERE/JOIN
                if norm is None or has_filter_sql:
                    findings.append(
                        PlanFinding(
                            rule_id="PLAN-006",
                            severity="high" if has_filter_sql else "medium",
                            relation=rel,
                            node_type="SCAN",
                            reason=f"SQLite full table scan ({node.raw_detail or 'SCAN ' + rel}) without USING INDEX",
                        )
                    )
                    _suggest_idx_for(rel)

        # Best-effort hints for Oracle / SQL Server full table scans
        if "table access full" in nt_low or "table scan" in nt_low:
            _suggest_idx_for(rel)

    return findings, suggested_indexes


def analyze_plan(plan_text: str, *, dialect: str = "", sql: str = "") -> PlanAnalysisResult:
    """Parse an EXPLAIN plan (raw or wrapped by db-mcp) and detect plan anti-patterns."""
    raw = (plan_text or "").strip()
    d = _normalize_dialect(dialect)
    notes: list[str] = []
    planning_ms: Optional[float] = None
    execution_ms: Optional[float] = None
    roots: list[PlanNode] = []
    source_format = "unknown"
    is_measured = False

    parsed_json: Any = None
    try:
        parsed_json = json.loads(raw)
    except ValueError:
        parsed_json = None

    # Unwrap db-mcp JSON envelope {"rowCount": ..., "limit": ..., "rows": [...]}
    if isinstance(parsed_json, dict) and isinstance(parsed_json.get("rows"), list) and "rowCount" in parsed_json:
        rows = [r for r in parsed_json["rows"] if isinstance(r, dict)]
        if rows:
            first_keys = {str(k).lower(): k for k in rows[0].keys()}
            if "detail" in first_keys and ("id" in first_keys or "parent" in first_keys):
                d = d or "sqlite"
                source_format = "db-mcp SQLite EXPLAIN QUERY PLAN wrapper"
                roots = _parse_sqlite_rows(rows)
            elif "query plan" in first_keys:
                d = d or "postgresql"
                qkey = first_keys["query plan"]
                inner = rows[0].get(qkey)
                if isinstance(inner, str):
                    try:
                        inner_json = json.loads(inner)
                        parsed_json = inner_json
                    except ValueError:
                        lines = [str(r.get(qkey, "")) for r in rows]
                        source_format = "db-mcp PostgreSQL text EXPLAIN wrapper"
                        roots, planning_ms, execution_ms = _parse_pg_text(lines)
                else:
                    parsed_json = inner
            elif "explain" in first_keys:
                d = d or "mysql"
                ekey = first_keys["explain"]
                inner = rows[0].get(ekey)
                if isinstance(inner, str):
                    try:
                        parsed_json = json.loads(inner)
                    except ValueError:
                        parsed_json = None
                elif isinstance(inner, dict):
                    parsed_json = inner
            elif "plan_table_output" in first_keys:
                d = d or "oracle"
                pkey = first_keys["plan_table_output"]
                source_format = "db-mcp Oracle DBMS_XPLAN wrapper"
                roots = _parse_oracle_xplan("\n".join(str(r.get(pkey, "")) for r in rows))
            elif "stmttext" in first_keys:
                d = d or "sqlserver"
                skey = first_keys["stmttext"]
                source_format = "db-mcp SQL Server showplan wrapper"
                roots = _parse_sqlserver_showplan("\n".join(str(r.get(skey, "")) for r in rows))

    # Handle raw JSON formats (or unwrapped PG/MySQL JSON from db-mcp)
    if not roots and isinstance(parsed_json, list) and parsed_json:
        first = parsed_json[0]
        if isinstance(first, dict) and "Plan" in first:
            d = d or "postgresql"
            source_format = "PostgreSQL EXPLAIN (FORMAT JSON)"
            roots = [_parse_pg_json_node(first["Plan"])]
            planning_ms = _to_float(first.get("Planning Time"))
            execution_ms = _to_float(first.get("Execution Time"))
        elif isinstance(first, dict) and "detail" in first:
            d = d or "sqlite"
            source_format = "SQLite EXPLAIN QUERY PLAN rows"
            roots = _parse_sqlite_rows(parsed_json)
    elif not roots and isinstance(parsed_json, dict):
        if "Plan" in parsed_json and isinstance(parsed_json["Plan"], dict):
            d = d or "postgresql"
            source_format = "PostgreSQL EXPLAIN (FORMAT JSON)"
            roots = [_parse_pg_json_node(parsed_json["Plan"])]
            planning_ms = _to_float(parsed_json.get("Planning Time"))
            execution_ms = _to_float(parsed_json.get("Execution Time"))
        elif "query_block" in parsed_json:
            d = d or "mysql"
            source_format = "MySQL EXPLAIN FORMAT=JSON"
            roots = _parse_mysql_json_block(parsed_json)

    # Handle text plan formats
    if not roots:
        if "Plan hash value:" in raw or "TABLE ACCESS" in raw or "| Id  | Operation" in raw:
            d = d or "oracle"
            source_format = "Oracle DBMS_XPLAN text (best-effort estimate-only parse)"
            roots = _parse_oracle_xplan(raw)
        elif "|--" in raw or "Table Scan(" in raw or "Index Seek(" in raw or "Clustered Index" in raw:
            d = d or "sqlserver"
            source_format = "SQL Server SHOWPLAN_TEXT (best-effort estimate-only parse)"
            roots = _parse_sqlserver_showplan(raw)
        elif "(cost=" in raw or "Seq Scan" in raw or "Index Scan" in raw or "Nested Loop" in raw:
            d = d or "postgresql"
            source_format = "PostgreSQL EXPLAIN text"
            roots, planning_ms, execution_ms = _parse_pg_text(raw.splitlines())
        elif re.search(r"(?im)^(?:SCAN|SEARCH)\s+", raw):
            d = d or "sqlite"
            source_format = "SQLite EXPLAIN QUERY PLAN text"
            rows = [{"id": i + 1, "parent": 0, "detail": ln.strip()} for i, ln in enumerate(raw.splitlines()) if ln.strip()]
            roots = _parse_sqlite_rows(rows)

    # Determine whether actual timings/rows were measured
    for n in _iter_nodes(roots):
        if n.actual_time_ms is not None or n.rows_removed is not None or (execution_ms is not None):
            is_measured = True
            break
    # Note: PostgreSQL EXPLAIN ANALYZE sets actual_rows + actual_time_ms; MySQL EXPLAIN JSON sets rows_produced_per_join (estimated!).
    if d == "mysql" and execution_ms is None:
        is_measured = False
    if d in ("oracle", "sqlserver", "sqlite"):
        is_measured = False

    if not roots:
        notes.append("Could not recognize an execution plan structure in the input. Pass PostgreSQL/MySQL JSON/text, SQLite rows, or Oracle/SQL Server text.")
    elif not is_measured:
        notes.append(
            "Estimated plan only (no measured runtime timings/actuals). Treat row counts as planner estimates; "
            "pass analyze=True on a SELECT in jpa_explain_request to measure actual rows/time."
        )

    findings, suggested_indexes = _evaluate_plan_rules(d, roots, sql)

    return PlanAnalysisResult(
        dialect=d or "unknown",
        source_format=source_format,
        is_measured=is_measured,
        planning_time_ms=planning_ms,
        execution_time_ms=execution_ms,
        root_nodes=roots,
        findings=findings,
        suggested_indexes=suggested_indexes,
        notes=notes,
    )


def format_plan_tree(nodes: list[PlanNode], *, is_measured: bool) -> list[str]:
    """Render parsed PlanNodes as an indented tree distinguishing estimates vs measured values."""
    lines: list[str] = []

    def _walk(node: PlanNode, depth: int) -> None:
        pad = "  " * depth
        arrow = "-> " if depth > 0 else ""
        parts = [f"{pad}{arrow}{node.node_type}"]
        if node.relation:
            parts.append(f"on {node.relation}")
        if node.alias and node.alias != node.relation:
            parts.append(f"({node.alias})")
        if node.index_name:
            parts.append(f"using index {node.index_name}")
        metrics: list[str] = []
        if node.estimated_rows is not None:
            metrics.append(f"est_rows={node.estimated_rows:,}")
        if is_measured and node.actual_rows is not None:
            metrics.append(f"actual_rows={node.actual_rows:,}")
        if is_measured and node.actual_time_ms is not None:
            metrics.append(f"actual_time={node.actual_time_ms:.2f}ms")
        if node.rows_removed is not None:
            metrics.append(f"rows_removed_by_filter={node.rows_removed:,}")
        if node.using_filesort:
            metrics.append("filesort=true")
        if node.using_temporary:
            metrics.append("temp_table=true")
        if metrics:
            parts.append(f"[{', '.join(metrics)}]")
        lines.append(" ".join(parts))
        if node.filter_expr:
            lines.append(f"{pad}   filter: {node.filter_expr}")
        for c in node.children:
            _walk(c, depth + 1)

    for r in nodes:
        _walk(r, 0)
    return lines
