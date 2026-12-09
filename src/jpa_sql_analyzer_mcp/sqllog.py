"""
Multi-source SQL log parser, bind-parameter attacher, source detector, dialect detector,
and cross-logger execution de-duplicator.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from jpa_sql_analyzer_mcp.logformat import TimestampedLine, filter_log_window, parse_log_lines
from jpa_sql_analyzer_mcp.sqlnorm import NormalizedSql, normalize_sql
from jpa_sql_analyzer_mcp.stats import StatisticsAnalysis, parse_statistics
from jpa_sql_analyzer_mcp.units import (
    UnitGroupingResult,
    extract_unit_markers,
    group_units_of_work,
)

# Hibernate 5 bind: binding parameter [1] as [VARCHAR] - [OPEN]
_HIB5_BIND_RE = re.compile(
    r"binding parameter \[(\d+)\] as \[([^\]]+)\] - \[(.*)\]\s*$"
)
# Hibernate 6 bind: binding parameter (1:VARCHAR) <- [OPEN]
_HIB6_BIND_RE = re.compile(
    r"binding parameter \((\d+):([^)]+)\) <- \[(.*)\]\s*$"
)

# Hibernate 5 SQL_SLOW: SlowQuery: 160 milliseconds. SQL: 'HikariProxyPreparedStatement@... wrapping prep345: SELECT ...'
# Hibernate 6 SQL_SLOW: Slow query took 201 milliseconds [SELECT ...]
_HIB5_SLOW_RE = re.compile(
    r"SlowQuery:\s*(\d+(?:\.\d+)?)\s*milliseconds?\.\s*SQL:\s*['\"]?(.*?)['\"]?\s*$",
    re.IGNORECASE,
)
_HIB6_SLOW_RE = re.compile(
    r"Slow query took\s*(\d+(?:\.\d+)?)\s*milliseconds?\s*\[(.*?)\]\s*$",
    re.IGNORECASE,
)
_PROXY_WRAP_RE = re.compile(
    r"^(?:HikariProxy\w+@\d+\s+wrapping\s+(?:prep\d+:\s*)?|com\.zaxxer\.hikari\.pool\.\w+@\w+\s+wrapping\s+)",
    re.IGNORECASE,
)

# p6spy: <epoch>|<elapsed_ms>|<category>|connection <id>|url <url>|<prepared>|<effective>
_P6SPY_MSG_RE = re.compile(
    r"^\d+\|(\d+)\|([^|]+)\|connection\s+[^|]*\|url\s+([^|]*)\|(.*?)\|(.*)$"
)

# datasource-proxy: Name:..., Connection:..., Time:..., Success:..., Type:..., Batch:..., QuerySize:..., BatchSize:..., Query:[...], Params:[...]
_DSP_HEAD_RE = re.compile(
    r"Name:([^,]+),\s*Connection:([^,]+),\s*Time:(\d+),\s*Success:([^,]+),\s*Type:([^,]+),\s*"
    r"Batch:([^,]+),\s*QuerySize:(\d+),\s*BatchSize:(\d+),\s*Query:\["
)
_DSP_TAIL_RE = re.compile(r"\],\s*Params:\[(.*)\]\s*$")

# PostgreSQL server log:
_PG_DURATION_STMT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+[A-Z]{2,5}\s+\[(\d+)\]\s+"
    r"(?:LOG|ERROR|STATEMENT):\s+duration:\s*(\d+(?:\.\d+)?)\s*ms\s+(?:statement|execute\s+[^:]+):\s*(.*)$"
)
_PG_DETAIL_PARAMS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+[A-Z]{2,5}\s+\[(\d+)\]\s+DETAIL:\s+parameters:\s*(.*)$"
)
_PG_PARAM_ITEM_RE = re.compile(r"\$(\d+)\s*=\s*(?:'((?:[^']|'')*)'|([^,]+))")

# MySQL slow query log:
_MYSQL_QUERY_TIME_RE = re.compile(
    r"^#\s*Query_time:\s*(\d+(?:\.\d+)?)\s+Lock_time:\s*(\d+(?:\.\d+)?)\s+"
    r"Rows_sent:\s*(\d+)\s+Rows_examined:\s*(\d+)"
)

# Hibernate warnings / config clues in logs
_HIB_DIALECT_RE = re.compile(r"Using dialect:\s*org\.hibernate\.dialect\.([A-Za-z0-9_]+)")
_JDBC_URL_RE = re.compile(r"jdbc:([a-zA-Z0-9_+-]+):")
_PAGINATION_WARN_RE = re.compile(r"(HHH(?:000104|90003004)\b[^\n]*)")
_MULTI_BAG_RE = re.compile(r"(MultipleBagFetchException[^\n]*)")
_OSIV_WARN_RE = re.compile(r"(spring\.jpa\.open-in-view is enabled by default[^\n]*)")


@dataclass(frozen=True)
class BindParam:
    index: int
    sql_type: str
    value: Optional[str]


@dataclass
class SqlStatement:
    line_no: int
    ts: Optional[datetime]
    thread: str
    mdc_id: str
    source: str  # hibernate_sql, show_sql, sql_slow, p6spy, datasource_proxy, pg_slow, mysql_slow, pg_stat_statements
    raw_sql: str
    norm: NormalizedSql
    binds: list[BindParam] = field(default_factory=list)
    duration_ms: Optional[float] = None
    total_time_ms: Optional[float] = None
    exec_count: int = 1
    row_count: Optional[int] = None
    rows_examined: Optional[int] = None
    is_batch: bool = False
    batch_size: int = 0
    origin: str = ""
    effective_sql: str = ""


@dataclass
class SqlLogAnalysis:
    statements: list[SqlStatement]
    sources_detected: list[str]
    timing_source: str
    deduplicated_count: int
    detected_dialect: str
    hibernate_version_hint: str
    warnings_found: list[str]
    statistics: StatisticsAnalysis
    grouping: UnitGroupingResult
    has_threads: bool
    window_start: Optional[datetime]
    window_end: Optional[datetime]

    @property
    def active_statements(self) -> list[SqlStatement]:
        return [s for s in self.statements if not s.norm.is_noise]

    @property
    def has_timings(self) -> bool:
        return any(s.duration_ms is not None or s.total_time_ms is not None for s in self.active_statements)


def _extract_p6spy_binds(prepared_sql: str, effective_sql: str) -> list[BindParam]:
    """Best-effort extraction of bind literals by aligning ? placeholders in p6spy's effective SQL."""
    if "?" not in prepared_sql or not effective_sql or prepared_sql == effective_sql:
        return []
    parts = prepared_sql.split("?")
    binds: list[BindParam] = []
    pos = 0
    for idx in range(len(parts) - 1):
        prefix = parts[idx]
        nxt_lit = parts[idx + 1]
        found = effective_sql.find(prefix, pos) if prefix else pos
        if found == -1:
            return []
        val_start = found + len(prefix)
        if nxt_lit:
            val_end = effective_sql.find(nxt_lit, val_start)
            if val_end == -1:
                return []
            raw_val = effective_sql[val_start:val_end].strip()
            pos = val_end
        else:
            raw_val = effective_sql[val_start:].strip()
            pos = len(effective_sql)
        if raw_val.startswith("'") and raw_val.endswith("'") and len(raw_val) >= 2:
            val = raw_val[1:-1].replace("''", "'")
            stype = "VARCHAR"
        elif raw_val.lower() == "null":
            val = None
            stype = "NULL"
        else:
            val = raw_val
            stype = "NUMERIC" if re.fullmatch(r"-?\d+(?:\.\d+)?", raw_val) else "PARAM"
        binds.append(BindParam(index=idx + 1, sql_type=stype, value=val))
    return binds


def _parse_dsp_params(params_raw: str) -> list[BindParam]:
    """Parse datasource-proxy Params:[(val1,val2,...)] or Params:[(1,foo),(2,bar)] (first tuple)."""
    s = (params_raw or "").strip()
    if not s or s == "()":
        return []
    m = re.search(r"\(([^)]*)\)", s)
    if not m:
        return []
    inner = m.group(1).strip()
    if not inner:
        return []
    binds: list[BindParam] = []
    for idx, item in enumerate(inner.split(","), 1):
        val = item.strip()
        if val.lower() == "null":
            binds.append(BindParam(index=idx, sql_type="NULL", value=None))
        elif re.fullmatch(r"-?\d+", val):
            binds.append(BindParam(index=idx, sql_type="BIGINT", value=val))
        else:
            binds.append(BindParam(index=idx, sql_type="VARCHAR", value=val))
    return binds


def _try_parse_pg_stat_statements(raw_text: str) -> Optional[list[SqlStatement]]:
    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        return None
    header_l = lines[0].lower()
    if "query" not in header_l or "calls" not in header_l:
        return None
    if not any(k in header_l for k in ("total_exec_time", "total_time", "mean_exec_time", "mean_time")):
        return None

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        return None
    fields = {f.strip().lower(): f for f in reader.fieldnames if f}
    q_col = fields.get("query")
    c_col = fields.get("calls")
    tot_col = fields.get("total_exec_time") or fields.get("total_time")
    mean_col = fields.get("mean_exec_time") or fields.get("mean_time")
    rows_col = fields.get("rows")
    if not q_col or not c_col or (not tot_col and not mean_col):
        return None

    stmts: list[SqlStatement] = []
    for idx, row in enumerate(reader, 2):
        sql = (row.get(q_col) or "").strip()
        if not sql:
            continue
        try:
            calls = max(1, int(float(row.get(c_col) or 1)))
        except ValueError:
            calls = 1
        try:
            tot_ms = float(row.get(tot_col)) if tot_col and row.get(tot_col) not in (None, "") else None
        except ValueError:
            tot_ms = None
        try:
            mean_ms = float(row.get(mean_col)) if mean_col and row.get(mean_col) not in (None, "") else None
        except ValueError:
            mean_ms = None
        if tot_ms is None and mean_ms is not None:
            tot_ms = round(mean_ms * calls, 3)
        if mean_ms is None and tot_ms is not None:
            mean_ms = round(tot_ms / calls, 3)
        try:
            row_cnt = int(float(row.get(rows_col))) if rows_col and row.get(rows_col) not in (None, "") else None
        except ValueError:
            row_cnt = None

        norm = normalize_sql(sql)
        stmts.append(
            SqlStatement(
                line_no=idx,
                ts=None,
                thread="",
                mdc_id="",
                source="pg_stat_statements",
                raw_sql=sql,
                norm=norm,
                duration_ms=mean_ms,
                total_time_ms=tot_ms,
                exec_count=calls,
                row_count=row_cnt,
            )
        )
    return stmts


def _try_parse_pg_slow(raw_text: str) -> Optional[list[SqlStatement]]:
    lines = raw_text.splitlines()
    hits = sum(1 for ln in lines[:200] if _PG_DURATION_STMT_RE.match(ln))
    if hits == 0:
        return None
    stmts: list[SqlStatement] = []
    n = len(lines)
    i = 0
    while i < n:
        ln = lines[i]
        m = _PG_DURATION_STMT_RE.match(ln)
        if not m:
            i += 1
            continue
        pid = m.group(1)
        dur = float(m.group(2))
        sql_parts = [m.group(3)]
        ts_str = ln[:23].strip()
        ts = None
        try:
            ts = datetime.strptime(ts_str[:23], "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            try:
                ts = datetime.strptime(ts_str[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                ts = None
        binds: list[BindParam] = []
        j = i + 1
        while j < n:
            nxt = lines[j]
            if _PG_DURATION_STMT_RE.match(nxt):
                break
            dm = _PG_DETAIL_PARAMS_RE.match(nxt)
            if dm and dm.group(1) == pid:
                for pm in _PG_PARAM_ITEM_RE.finditer(dm.group(2)):
                    idx_p = int(pm.group(1))
                    if pm.group(2) is not None:
                        binds.append(BindParam(idx_p, "VARCHAR", pm.group(2).replace("''", "'")))
                    else:
                        raw_v = (pm.group(3) or "").strip()
                        val = None if raw_v.upper() == "NULL" else raw_v
                        binds.append(BindParam(idx_p, "PARAM", val))
                j += 1
                break
            if re.match(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", nxt):
                break
            sql_parts.append(nxt)
            j += 1

        sql = " ".join(p.strip() for p in sql_parts if p.strip())
        norm = normalize_sql(sql)
        stmts.append(
            SqlStatement(
                line_no=i + 1,
                ts=ts,
                thread=f"pg-{pid}",
                mdc_id="",
                source="pg_slow",
                raw_sql=sql,
                norm=norm,
                binds=binds,
                duration_ms=dur,
                total_time_ms=dur,
            )
        )
        i = j
    return stmts


def _try_parse_mysql_slow(raw_text: str) -> Optional[list[SqlStatement]]:
    lines = raw_text.splitlines()
    if not any(_MYSQL_QUERY_TIME_RE.match(ln) for ln in lines[:200]):
        return None
    stmts: list[SqlStatement] = []
    n = len(lines)
    i = 0
    cur_ts: Optional[datetime] = None
    while i < n:
        ln = lines[i]
        if ln.startswith("# Time:"):
            t_raw = ln.split(":", 1)[1].strip()
            try:
                cur_ts = datetime.fromisoformat(t_raw.replace("Z", "+00:00"))
            except ValueError:
                pass
            i += 1
            continue
        qm = _MYSQL_QUERY_TIME_RE.match(ln)
        if not qm:
            i += 1
            continue
        dur_ms = round(float(qm.group(1)) * 1000.0, 3)
        rows_sent = int(qm.group(3))
        rows_exam = int(qm.group(4))
        j = i + 1
        sql_lines: list[str] = []
        while j < n:
            nxt = lines[j].strip()
            if nxt.startswith("# "):
                break
            if nxt.lower().startswith(("use ", "set timestamp=")):
                j += 1
                continue
            if nxt:
                sql_lines.append(nxt)
            j += 1
        sql = " ".join(sql_lines).rstrip(";").strip()
        if sql:
            norm = normalize_sql(sql)
            stmts.append(
                SqlStatement(
                    line_no=i + 1,
                    ts=cur_ts,
                    thread="",
                    mdc_id="",
                    source="mysql_slow",
                    raw_sql=sql,
                    norm=norm,
                    duration_ms=dur_ms,
                    total_time_ms=dur_ms,
                    row_count=rows_sent,
                    rows_examined=rows_exam,
                )
            )
        i = j
    return stmts


def _detect_dialect(raw_text: str, statements: list[SqlStatement], default_dialect: str = "") -> str:
    if default_dialect:
        return default_dialect
    dm = _HIB_DIALECT_RE.search(raw_text)
    if dm:
        name = dm.group(1).lower()
        if "postgres" in name:
            return "postgresql"
        if "mysql" in name:
            return "mysql"
        if "mariadb" in name:
            return "mariadb"
        if "oracle" in name:
            return "oracle"
        if "sqlserver" in name:
            return "sqlserver"
        if "sqlite" in name:
            return "sqlite"
        if "h2" in name:
            return "h2"
    if "MODE=PostgreSQL" in raw_text:
        return "postgresql"
    for um in _JDBC_URL_RE.finditer(raw_text):
        drv = um.group(1).lower()
        if "postgres" in drv:
            return "postgresql"
        if "mysql" in drv:
            return "mysql"
        if "mariadb" in drv:
            return "mariadb"
        if "oracle" in drv:
            return "oracle"
        if "sqlserver" in drv:
            return "sqlserver"
        if "sqlite" in drv:
            return "sqlite"
        if drv == "h2":
            return "h2"
    for s in statements[:50]:
        if s.source in ("pg_slow", "pg_stat_statements"):
            return "postgresql"
        if s.source == "mysql_slow":
            return "mysql"
        if "fetch first ? rows only" in s.norm.normal_form or "$1" in s.raw_sql:
            return "postgresql"
    return ""


def _deduplicate_statements(statements: list[SqlStatement]) -> tuple[list[SqlStatement], int, str]:
    """Merge duplicate executions logged simultaneously by org.hibernate.SQL and p6spy/datasource-proxy."""
    if not statements:
        return statements, 0, ""

    sources = {s.source for s in statements}
    if "hibernate_sql" not in sources or not (sources & {"p6spy", "datasource_proxy"}):
        timing_src = next(
            (s.source for s in statements if s.duration_ms is not None),
            "",
        )
        return statements, 0, timing_src

    kept: list[SqlStatement] = []
    dedup_count = 0
    timing_src = ""
    skip_indices: set[int] = set()

    n = len(statements)
    for i in range(n):
        if i in skip_indices:
            continue
        cur = statements[i]
        if cur.source == "hibernate_sql":
            # Look ahead briefly for p6spy or datasource_proxy on the same thread within 50 ms & same fingerprint
            matched_j = -1
            for j in range(i + 1, min(n, i + 8)):
                if j in skip_indices:
                    continue
                cand = statements[j]
                if cand.source not in ("p6spy", "datasource_proxy"):
                    continue
                if cur.thread and cand.thread and cur.thread != cand.thread:
                    continue
                if cur.ts is not None and cand.ts is not None:
                    tol_ms = 50.0 + float(cand.duration_ms or 0.0)
                    if abs((cand.ts - cur.ts).total_seconds() * 1000.0) > tol_ms:
                        continue
                if cand.norm.fingerprint == cur.norm.fingerprint:
                    matched_j = j
                    break
            if matched_j != -1:
                cand = statements[matched_j]
                skip_indices.add(matched_j)
                dedup_count += 1
                if cand.duration_ms is not None:
                    cur.duration_ms = cand.duration_ms
                    cur.total_time_ms = cand.total_time_ms
                    timing_src = cand.source
                if cand.is_batch:
                    cur.is_batch = True
                    cur.batch_size = max(cur.batch_size, cand.batch_size)
                if not cur.binds and cand.binds:
                    cur.binds = cand.binds
                if cand.effective_sql and not cur.effective_sql:
                    cur.effective_sql = cand.effective_sql
        kept.append(cur)

    if not timing_src:
        timing_src = next((s.source for s in kept if s.duration_ms is not None), "")
    return kept, dedup_count, timing_src


def parse_sql_log(
    raw_text: str,
    *,
    since: str = "",
    until: str = "",
    unit_gap_ms: int = 1000,
    unit_marker: str = "",
    default_dialect: str = "",
) -> SqlLogAnalysis:
    """Auto-detect SQL log format(s), extract normalized statements, binds, stats, warnings, and units."""
    # 1. Dedicated structured formats: pg_stat_statements CSV, pg_slow, mysql_slow
    pg_csv = _try_parse_pg_stat_statements(raw_text)
    if pg_csv is not None:
        dialect = _detect_dialect(raw_text, pg_csv, default_dialect)
        grouping = group_units_of_work(pg_csv, unit_gap_ms=unit_gap_ms, has_threads=False)
        return SqlLogAnalysis(
            statements=pg_csv,
            sources_detected=["pg_stat_statements CSV"],
            timing_source="pg_stat_statements",
            deduplicated_count=0,
            detected_dialect=dialect,
            hibernate_version_hint="",
            warnings_found=[],
            statistics=StatisticsAnalysis(),
            grouping=grouping,
            has_threads=False,
            window_start=None,
            window_end=None,
        )

    pg_slow = _try_parse_pg_slow(raw_text)
    if pg_slow is not None:
        dialect = _detect_dialect(raw_text, pg_slow, default_dialect)
        grouping = group_units_of_work(pg_slow, unit_gap_ms=unit_gap_ms, has_threads=True)
        ts_all = [s.ts for s in pg_slow if s.ts is not None]
        return SqlLogAnalysis(
            statements=pg_slow,
            sources_detected=["PostgreSQL slow log"],
            timing_source="pg_slow",
            deduplicated_count=0,
            detected_dialect=dialect,
            hibernate_version_hint="",
            warnings_found=[],
            statistics=StatisticsAnalysis(),
            grouping=grouping,
            has_threads=True,
            window_start=min(ts_all) if ts_all else None,
            window_end=max(ts_all) if ts_all else None,
        )

    mysql_slow = _try_parse_mysql_slow(raw_text)
    if mysql_slow is not None:
        dialect = _detect_dialect(raw_text, mysql_slow, default_dialect)
        grouping = group_units_of_work(mysql_slow, unit_gap_ms=unit_gap_ms, has_threads=False)
        ts_all = [s.ts for s in mysql_slow if s.ts is not None]
        return SqlLogAnalysis(
            statements=mysql_slow,
            sources_detected=["MySQL slow query log"],
            timing_source="mysql_slow",
            deduplicated_count=0,
            detected_dialect=dialect,
            hibernate_version_hint="",
            warnings_found=[],
            statistics=StatisticsAnalysis(),
            grouping=grouping,
            has_threads=False,
            window_start=min(ts_all) if ts_all else None,
            window_end=max(ts_all) if ts_all else None,
        )

    # 2. Java / Spring Boot / Hibernate / p6spy / datasource-proxy logs
    all_lines = parse_log_lines(raw_text)
    filtered_lines, win_start, win_end = filter_log_window(all_lines, since=since, until=until)

    stats = parse_statistics(filtered_lines)
    explicit_markers, hint_origins = extract_unit_markers(filtered_lines, unit_marker)

    statements: list[SqlStatement] = []
    last_hib_stmt_by_thread: dict[str, SqlStatement] = {}
    sources_seen: list[str] = []
    warnings_found: list[str] = []
    hib_ver = ""
    has_formatted = False
    has_binds_5 = False
    has_binds_6 = False

    def _add_source(tag: str) -> None:
        if tag not in sources_seen:
            sources_seen.append(tag)

    if "HHH000412: Hibernate ORM core version" in raw_text:
        vm = re.search(r"HHH000412:\s*Hibernate ORM core version\s+([0-9.A-Za-z-]+)", raw_text)
        if vm:
            hib_ver = vm.group(1)

    n = len(filtered_lines)
    i = 0
    while i < n:
        ln = filtered_lines[i]
        txt = ln.text
        logger = ln.logger
        msg = ln.message if logger else txt

        # Collect Hibernate warnings
        for pat in (_PAGINATION_WARN_RE, _MULTI_BAG_RE, _OSIV_WARN_RE):
            wm = pat.search(txt)
            if wm and wm.group(1) not in warnings_found:
                warnings_found.append(wm.group(1).strip())

        # a) org.hibernate.SQL
        if logger == "org.hibernate.SQL" and not ln.is_continuation:
            sql_parts = [msg.strip()] if msg.strip() else []
            j = i + 1
            while j < n and filtered_lines[j].is_continuation:
                cont_txt = filtered_lines[j].text.strip()
                if cont_txt:
                    sql_parts.append(cont_txt)
                    has_formatted = True
                j += 1
            sql = " ".join(sql_parts).strip()
            if sql:
                norm = normalize_sql(sql)
                st = SqlStatement(
                    line_no=ln.line_no,
                    ts=ln.ts,
                    thread=ln.thread,
                    mdc_id=ln.mdc_id,
                    source="hibernate_sql",
                    raw_sql=sql,
                    norm=norm,
                    origin=norm.origin_comment,
                )
                statements.append(st)
                last_hib_stmt_by_thread[ln.thread or ""] = st
                _add_source("org.hibernate.SQL")
            i = j
            continue

        # b) spring.jpa.show-sql=true: `Hibernate: select ...`
        if txt.lstrip().startswith("Hibernate:"):
            first_part = txt.lstrip()[len("Hibernate:") :].strip()
            sql_parts = [first_part] if first_part else []
            j = i + 1
            while j < n:
                nxt = filtered_lines[j]
                ntxt = nxt.text.lstrip()
                if not nxt.is_continuation or ntxt.startswith("Hibernate:"):
                    break
                # Stop at Spring/Flyway/Hikari plain log messages in show-sql stdout
                if re.match(r"^(?:HHH\d{6}:|Started |Closing |HikariPool-|o\.|com\.|org\.|SCENARIO )", ntxt):
                    break
                if ntxt.strip():
                    sql_parts.append(ntxt.strip())
                    has_formatted = True
                j += 1
            sql = " ".join(sql_parts).strip()
            if sql:
                norm = normalize_sql(sql)
                st = SqlStatement(
                    line_no=ln.line_no,
                    ts=ln.ts,
                    thread="",
                    mdc_id="",
                    source="show_sql",
                    raw_sql=sql,
                    norm=norm,
                    origin=norm.origin_comment,
                )
                statements.append(st)
                _add_source("show-sql")
            i = j
            continue

        # c) Bind parameters (Hibernate 5 BasicBinder & Hibernate 6 orm.jdbc.bind)
        if "BasicBinder" in logger or "binding parameter [" in msg:
            bm5 = _HIB5_BIND_RE.search(msg)
            if bm5:
                has_binds_5 = True
                _add_source("Hibernate 5 bind TRACE")
                target = last_hib_stmt_by_thread.get(ln.thread or "")
                if target is not None:
                    val = None if bm5.group(3) == "null" else bm5.group(3)
                    target.binds.append(BindParam(int(bm5.group(1)), bm5.group(2), val))
                i += 1
                continue

        if "jdbc.bind" in logger or "binding parameter (" in msg:
            bm6 = _HIB6_BIND_RE.search(msg)
            if bm6:
                has_binds_6 = True
                _add_source("Hibernate 6 bind TRACE")
                target = last_hib_stmt_by_thread.get(ln.thread or "")
                if target is not None:
                    val = None if bm6.group(3) == "null" else bm6.group(3)
                    target.binds.append(BindParam(int(bm6.group(1)), bm6.group(2), val))
                i += 1
                continue

        # d) Hibernate SQL_SLOW (5.x and 6.x)
        if logger == "org.hibernate.SQL_SLOW" or "SlowQuery:" in msg or "Slow query took" in msg:
            sm = _HIB6_SLOW_RE.search(msg) or _HIB5_SLOW_RE.search(msg)
            if sm:
                dur = float(sm.group(1))
                sql_parts = [sm.group(2)]
                j = i + 1
                if _HIB5_SLOW_RE.search(msg) and not msg.rstrip().endswith(("'", '"')):
                    while j < n and filtered_lines[j].is_continuation:
                        sql_parts.append(filtered_lines[j].text.strip())
                        j += 1
                sql = " ".join(p for p in sql_parts if p).rstrip("'\"").strip()
                sql = _PROXY_WRAP_RE.sub("", sql).strip()
                norm = normalize_sql(sql)
                statements.append(
                    SqlStatement(
                        line_no=ln.line_no,
                        ts=ln.ts,
                        thread=ln.thread,
                        mdc_id=ln.mdc_id,
                        source="sql_slow",
                        raw_sql=sql,
                        norm=norm,
                        duration_ms=dur,
                        total_time_ms=dur,
                    )
                )
                _add_source("org.hibernate.SQL_SLOW")
                i = j
                continue

        # e) p6spy
        if logger == "p6spy" or _P6SPY_MSG_RE.match(msg):
            pm = _P6SPY_MSG_RE.match(msg)
            if pm:
                elapsed_ms = float(pm.group(1))
                category = pm.group(2).strip().lower()
                prep_sql = pm.group(4).strip()
                eff_sql = pm.group(5).strip()
                if category in ("statement", "batch") and (prep_sql or eff_sql):
                    sql_to_norm = prep_sql or eff_sql
                    norm = normalize_sql(sql_to_norm)
                    binds = _extract_p6spy_binds(prep_sql, eff_sql)
                    statements.append(
                        SqlStatement(
                            line_no=ln.line_no,
                            ts=ln.ts,
                            thread=ln.thread,
                            mdc_id=ln.mdc_id,
                            source="p6spy",
                            raw_sql=sql_to_norm,
                            norm=norm,
                            binds=binds,
                            duration_ms=elapsed_ms,
                            total_time_ms=elapsed_ms,
                            is_batch=(category == "batch"),
                            effective_sql=eff_sql,
                        )
                    )
                    _add_source("p6spy")
                i += 1
                continue

        # f) datasource-proxy (SLF4JQueryLoggingListener)
        if "SLF4JQueryLoggingListener" in logger or _DSP_HEAD_RE.search(msg):
            dm = _DSP_HEAD_RE.search(msg)
            if dm:
                dur_ms = float(dm.group(3))
                is_batch = dm.group(6).strip().lower() == "true"
                batch_sz = int(dm.group(8))
                rest = msg[dm.end() :]
                j = i + 1
                buf = [rest]
                while not _DSP_TAIL_RE.search(buf[-1]) and j < n and filtered_lines[j].is_continuation:
                    buf.append(filtered_lines[j].text)
                    j += 1
                full_rest = "\n".join(buf)
                tm = _DSP_TAIL_RE.search(full_rest)
                if tm:
                    sql = full_rest[: tm.start()].strip()
                    params_raw = tm.group(1)
                else:
                    sql = full_rest.rstrip("]").strip()
                    params_raw = ""
                # datasource-proxy quotes every statement without escaping inner quotes:
                # Query:["select ..."], or Query:["sql1","sql2"] when QuerySize > 1.
                quoted: list[str] = []
                if len(sql) >= 2 and sql.startswith('"') and sql.endswith('"'):
                    inner = sql[1:-1]
                    quoted = inner.split('","') if int(dm.group(7)) > 1 else [inner]
                for k, one_sql in enumerate(quoted or ([sql] if sql else [])):
                    one_sql = one_sql.strip()
                    if not one_sql:
                        continue
                    norm = normalize_sql(one_sql)
                    statements.append(
                        SqlStatement(
                            line_no=ln.line_no,
                            ts=ln.ts,
                            thread=ln.thread,
                            mdc_id=ln.mdc_id,
                            source="datasource_proxy",
                            raw_sql=one_sql,
                            norm=norm,
                            binds=_parse_dsp_params(params_raw),
                            # The logged time covers the whole execution: count it once.
                            duration_ms=dur_ms if k == 0 else 0.0,
                            total_time_ms=dur_ms if k == 0 else 0.0,
                            is_batch=is_batch,
                            batch_size=batch_sz,
                        )
                    )
                    _add_source("datasource-proxy")
                i = j
                continue

        i += 1

    # Summarize source labels
    pretty_sources: list[str] = []
    hib_major = "6" if (hib_ver.startswith("6") or has_binds_6) else ("5" if (hib_ver.startswith("5") or has_binds_5) else "")
    if "org.hibernate.SQL" in sources_seen:
        label = f"Hibernate {hib_major} SQL log".strip()
        if has_formatted:
            label += " (format_sql)"
        pretty_sources.append(label)
    if "Hibernate 5 bind TRACE" in sources_seen or "Hibernate 6 bind TRACE" in sources_seen:
        pretty_sources.append("bind TRACE")
    if "show-sql" in sources_seen:
        pretty_sources.append("Hibernate show-sql")
    if "org.hibernate.SQL_SLOW" in sources_seen:
        pretty_sources.append("Hibernate SQL_SLOW")
    if "p6spy" in sources_seen:
        pretty_sources.append("p6spy")
    if "datasource-proxy" in sources_seen:
        pretty_sources.append("datasource-proxy")
    if stats.session_blocks:
        pretty_sources.append("Session Metrics")
    if not pretty_sources and stats.has_any:
        pretty_sources.append("Hibernate Statistics")

    deduped, dedup_count, timing_src = _deduplicate_statements(statements)
    has_threads = any(bool(s.thread) for s in deduped)
    dialect = _detect_dialect(raw_text, deduped, default_dialect)
    grouping = group_units_of_work(
        deduped,
        session_metrics=stats.session_blocks,
        explicit_markers=explicit_markers,
        hint_origins=hint_origins,
        unit_gap_ms=unit_gap_ms,
        has_threads=has_threads,
    )

    return SqlLogAnalysis(
        statements=deduped,
        sources_detected=pretty_sources or ["unknown"],
        timing_source=timing_src,
        deduplicated_count=dedup_count,
        detected_dialect=dialect,
        hibernate_version_hint=hib_ver or hib_major,
        warnings_found=warnings_found,
        statistics=stats,
        grouping=grouping,
        has_threads=has_threads,
        window_start=win_start,
        window_end=win_end,
    )
