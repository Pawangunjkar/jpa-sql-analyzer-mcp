"""
Hibernate Session Metrics, HHH000117 HQL query stats, and Statistics.logSummary() parser.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from jpa_sql_analyzer_mcp.hints import clip, plural
from jpa_sql_analyzer_mcp.logformat import TimestampedLine

_SESSION_METRICS_START_RE = re.compile(r"Session Metrics\s*\{")
_METRIC_LINE_RE = re.compile(
    r"^\s*(\d+)\s+nanoseconds spent\s+(.+?);?\s*$"
)
_ACQ_RE = re.compile(r"acquiring\s+(\d+)\s+JDBC connections")
_PREP_RE = re.compile(r"preparing\s+(\d+)\s+JDBC statements")
_EXEC_RE = re.compile(r"executing\s+(\d+)\s+JDBC statements")
_BATCH_RE = re.compile(r"executing\s+(\d+)\s+JDBC batches")
_L2C_PUT_RE = re.compile(r"performing\s+(\d+)\s+L2C puts")
_L2C_HIT_RE = re.compile(r"performing\s+(\d+)\s+L2C hits")
_L2C_MISS_RE = re.compile(r"performing\s+(\d+)\s+L2C misses")
_FLUSH_RE = re.compile(r"executing\s+(\d+)\s+flushes\s*\(flushing a total of\s+(\d+)\s+entities and\s+(\d+)\s+collections\)")
_PRE_PARTIAL_RE = re.compile(r"executing\s+(\d+)\s+pre-partial-flushes")
_PARTIAL_RE = re.compile(r"executing\s+(\d+)\s+partial-flushes\s*\(flushing a total of\s+(\d+)\s+entities and\s+(\d+)\s+collections\)")

# HHH000117: HQL: SELECT c FROM Customer c, time: 8ms, rows: 10
_HHH117_RE = re.compile(
    r"HHH000117:\s*HQL:\s*(.+?),\s*time:\s*(\d+)ms,\s*rows:\s*(\d+)\s*$"
)

# Statistics.logSummary() lines: HHH000242: Sessions opened: 33
_HHH_STAT_RE = re.compile(r"(HHH\d{6}):\s*(.+?):\s*(.+?)\s*$")


@dataclass
class SessionMetricBlock:
    line_no: int
    end_ts: Optional[datetime]
    thread: str
    connections_acquired: int = 0
    connections_ns: int = 0
    statements_prepared: int = 0
    prepare_ns: int = 0
    statements_executed: int = 0
    execute_ns: int = 0
    batches_executed: int = 0
    batch_ns: int = 0
    l2c_puts: int = 0
    l2c_hits: int = 0
    l2c_misses: int = 0
    flushes: int = 0
    flushed_entities: int = 0
    flushed_collections: int = 0
    flush_ns: int = 0
    pre_partial_flushes: int = 0
    partial_flushes: int = 0
    partial_flush_ns: int = 0

    @property
    def execute_ms(self) -> float:
        return self.execute_ns / 1_000_000.0


@dataclass(frozen=True)
class HqlStatEntry:
    line_no: int
    thread: str
    hql: str
    time_ms: int
    rows: int


@dataclass
class StatisticsAnalysis:
    session_blocks: list[SessionMetricBlock] = field(default_factory=list)
    hql_queries: list[HqlStatEntry] = field(default_factory=list)
    summary_metrics: dict[str, str] = field(default_factory=dict)

    @property
    def has_any(self) -> bool:
        return bool(self.session_blocks or self.hql_queries or self.summary_metrics)


def parse_statistics(lines: list[TimestampedLine]) -> StatisticsAnalysis:
    """Parse Hibernate Session Metrics blocks, HHH000117 per-query stats, and logSummary() blocks."""
    analysis = StatisticsAnalysis()
    n = len(lines)
    i = 0
    in_summary = False

    while i < n:
        ln = lines[i]
        txt = ln.text

        # Session Metrics { ... }
        if _SESSION_METRICS_START_RE.search(txt):
            blk = SessionMetricBlock(line_no=ln.line_no, end_ts=ln.ts, thread=ln.thread)
            j = i + 1
            while j < n:
                body = lines[j].text.strip()
                if body == "}" or body.endswith("}"):
                    j += 1
                    break
                mm = _METRIC_LINE_RE.match(body)
                if mm:
                    ns = int(mm.group(1))
                    desc = mm.group(2)
                    if m := _ACQ_RE.search(desc):
                        blk.connections_ns = ns
                        blk.connections_acquired = int(m.group(1))
                    elif m := _PREP_RE.search(desc):
                        blk.prepare_ns = ns
                        blk.statements_prepared = int(m.group(1))
                    elif m := _EXEC_RE.search(desc):
                        blk.execute_ns = ns
                        blk.statements_executed = int(m.group(1))
                    elif m := _BATCH_RE.search(desc):
                        blk.batch_ns = ns
                        blk.batches_executed = int(m.group(1))
                    elif m := _L2C_PUT_RE.search(desc):
                        blk.l2c_puts = int(m.group(1))
                    elif m := _L2C_HIT_RE.search(desc):
                        blk.l2c_hits = int(m.group(1))
                    elif m := _L2C_MISS_RE.search(desc):
                        blk.l2c_misses = int(m.group(1))
                    elif m := _FLUSH_RE.search(desc):
                        blk.flush_ns = ns
                        blk.flushes = int(m.group(1))
                        blk.flushed_entities = int(m.group(2))
                        blk.flushed_collections = int(m.group(3))
                    elif m := _PRE_PARTIAL_RE.search(desc):
                        blk.pre_partial_flushes = int(m.group(1))
                    elif m := _PARTIAL_RE.search(desc):
                        blk.partial_flush_ns = ns
                        blk.partial_flushes = int(m.group(1))
                elif not body:
                    pass
                else:
                    # Non-metric line ended block unexpectedly
                    break
                j += 1
            analysis.session_blocks.append(blk)
            i = j
            continue

        # HHH000117 per-query stats
        hm = _HHH117_RE.search(txt)
        if hm:
            analysis.hql_queries.append(
                HqlStatEntry(
                    line_no=ln.line_no,
                    thread=ln.thread,
                    hql=hm.group(1).strip(),
                    time_ms=int(hm.group(2)),
                    rows=int(hm.group(3)),
                )
            )
            i += 1
            continue

        # Statistics.logSummary() header & lines
        if "HHH000161:" in txt:
            in_summary = True
            i += 1
            continue

        if in_summary:
            sm = _HHH_STAT_RE.search(txt)
            if sm and "StatisticsImpl" in txt or (sm and sm.group(1) != "HHH000117"):
                key = sm.group(2).strip()
                val = sm.group(3).strip()
                analysis.summary_metrics[key] = val
                i += 1
                continue
            else:
                in_summary = False

        i += 1

    return analysis


def format_statistics_report(stats: StatisticsAnalysis, min_repeats: int = 5) -> str:
    """Format parsed Hibernate statistics into a readable report."""
    if not stats.has_any:
        return (
            "ℹ️ No Hibernate statistics (`Session Metrics`, `HHH000117`, or `logSummary()`) found in this evidence.\n"
            "Enable in Spring Boot with:\n"
            "  spring.jpa.properties.hibernate.generate_statistics=true\n"
            "  logging.level.org.hibernate.engine.internal.StatisticalLoggingSessionEventListener=INFO\n"
            "  logging.level.org.hibernate.stat=DEBUG"
        )

    flag_threshold = max(1, min_repeats) * 4
    lines: list[str] = []

    non_empty_blocks = [b for b in stats.session_blocks if b.statements_executed > 0 or b.flushes > 0 or b.connections_acquired > 0]
    flagged = [b for b in non_empty_blocks if b.statements_executed > flag_threshold]

    lines.append(
        f"🧭 Hibernate Statistics — {plural(len(non_empty_blocks), 'active session')}, "
        f"{plural(len(stats.hql_queries), 'HQL query metric', 'HQL query metrics')}, "
        f"{plural(len(stats.summary_metrics), 'summary counter')}"
    )

    if non_empty_blocks:
        lines.append("")
        lines.append(f"Session Metrics (flagged when statements > {flag_threshold}):")
        lines.append("  line   thread            stmts  exec_ms  batches  flushes  l2c(h/m/p)  flag")
        for b in non_empty_blocks[:25]:
            flag = "⚠️ HIGH" if b.statements_executed > flag_threshold else "ok"
            l2c = f"{b.l2c_hits}/{b.l2c_misses}/{b.l2c_puts}"
            lines.append(
                f"  {b.line_no:<5}  {clip(b.thread or 'main', 16):<16}  {b.statements_executed:>5}  "
                f"{b.execute_ms:>7.2f}  {b.batches_executed:>7}  {b.flushes:>7}  {l2c:>10}  {flag}"
            )
        if len(non_empty_blocks) > 25:
            lines.append(f"  … and {len(non_empty_blocks) - 25} more sessions")

    if flagged:
        lines.append("")
        lines.append(
            f"⚠️ {plural(len(flagged), 'session')} executed more than {flag_threshold} statements "
            "(check for N+1 or un-batched writes)."
        )

    if stats.hql_queries:
        lines.append("")
        lines.append("Per-query HQL metrics (HHH000117, sorted by time):")
        lines.append("  time_ms  rows   thread            HQL")
        for q in sorted(stats.hql_queries, key=lambda x: (-x.time_ms, -x.rows))[:20]:
            lines.append(
                f"  {q.time_ms:>7}  {q.rows:>5}  {clip(q.thread or 'main', 16):<16}  {clip(q.hql, 72)}"
            )

    if stats.summary_metrics:
        lines.append("")
        lines.append("Statistics.logSummary() counters:")
        highlight_keys = (
            "Sessions opened",
            "Sessions closed",
            "Statements prepared",
            "Entities loaded",
            "Entities inserted",
            "Entities fetched (minimize this)",
            "Collections loaded",
            "Collections fetched (minimize this)",
            "Queries executed to database",
            "Max query time",
            "Query plan cache hits",
            "Query plan cache misses",
            "Second level cache hits",
            "Second level cache misses",
        )
        shown = set()
        for k in highlight_keys:
            if k in stats.summary_metrics:
                lines.append(f"  • {k}: {stats.summary_metrics[k]}")
                shown.add(k)
        for k, v in stats.summary_metrics.items():
            if k not in shown:
                lines.append(f"  • {k}: {v}")

    return "\n".join(lines)
