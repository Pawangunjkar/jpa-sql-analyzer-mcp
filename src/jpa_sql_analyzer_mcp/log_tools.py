"""
Log analysis MCP tools: jpa_parse_sql_log, jpa_slow_queries, jpa_parse_statistics
(plus jpa_find_n_plus_one in Phase 3 and jpa_compare_runs in Phase 5).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp.evidence import load_evidence
from jpa_sql_analyzer_mcp.hints import call, clip, evidence_ref, plural
from jpa_sql_analyzer_mcp.redact import format_bind_value
from jpa_sql_analyzer_mcp.safety import _clamp, _guarded
from jpa_sql_analyzer_mcp.sqllog import SqlLogAnalysis, SqlStatement, parse_sql_log
from jpa_sql_analyzer_mcp.sqlnorm import shorten_sql_preview
from jpa_sql_analyzer_mcp.stats import format_statistics_report

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def _format_binds(stmt: SqlStatement, show_bind_values: bool) -> str:
    if not stmt.binds:
        return ""
    parts = [
        format_bind_value(
            b.value,
            b.sql_type,
            show_bind_values=show_bind_values,
            for_db_query=False,
        )
        for b in stmt.binds[:8]
    ]
    suffix = ", …" if len(stmt.binds) > 8 else ""
    return "[" + ", ".join(parts) + suffix + "]"


def _p95_or_max(samples: list[float]) -> tuple[str, float]:
    ordered = sorted(samples)
    if len(ordered) >= 20:
        idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
        return "p95", ordered[idx]
    return "max", ordered[-1]


def summarize_slow_queries(
    analysis: SqlLogAnalysis,
    threshold_ms: float,
    max_items: int,
    show_bind_values: bool,
    ev_ref: str | None,
) -> str:
    """Format slow-query ranking per fingerprint (Section 8.6)."""
    if not analysis.has_timings:
        lines = [
            f"ℹ️ No timing source in this evidence (detected: {', '.join(analysis.sources_detected)}).",
            "",
            "To capture timings, enable one of:",
            "  • Hibernate slow-query log (Spring Boot):",
            "      spring.jpa.properties.hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS=50",
            "      logging.level.org.hibernate.SQL_SLOW=INFO",
            "  • p6spy (single-line Slf4JLogger) or datasource-proxy (SLF4JQueryLoggingListener)",
            "",
            "Live evidence (appserver-mcp)",
            f"  • {call('appserver_search_log', target=None, query='SlowQuery')}",
            "",
            "Next",
            f"  1. {call('jpa_parse_sql_log', evidence=ev_ref)} — inspect statement counts without timings",
        ]
        return "\n".join(lines)

    by_fp: dict[str, list[SqlStatement]] = defaultdict(list)
    for st in analysis.active_statements:
        if st.duration_ms is not None or st.total_time_ms is not None:
            by_fp[st.norm.fingerprint].append(st)

    rows: list[dict] = []
    for fp, stmts in by_fp.items():
        # pg_stat_statements rows already store exec_count + total_time_ms + mean duration_ms
        if stmts[0].source == "pg_stat_statements":
            total_calls = sum(s.exec_count for s in stmts)
            total_ms = sum(s.total_time_ms or 0.0 for s in stmts)
            mean_ms = total_ms / max(1, total_calls)
            stat_label = "max"
            stat_val = max(s.duration_ms or 0.0 for s in stmts)
            worst = max(stmts, key=lambda s: s.duration_ms or 0.0)
        else:
            samples = [float(s.duration_ms) for s in stmts if s.duration_ms is not None]
            total_calls = len(samples)
            total_ms = sum(samples)
            mean_ms = total_ms / max(1, total_calls)
            stat_label, stat_val = _p95_or_max(samples)
            worst = max(stmts, key=lambda s: s.duration_ms or 0.0)

        rows.append(
            {
                "fp": fp,
                "count": total_calls,
                "total_ms": total_ms,
                "mean_ms": mean_ms,
                "stat_label": stat_label,
                "stat_val": stat_val,
                "worst": worst,
                "over_threshold": (worst.duration_ms or 0.0) >= threshold_ms or mean_ms >= threshold_ms,
            }
        )

    rows.sort(key=lambda r: (-r["total_ms"], -r["mean_ms"], r["fp"]))
    slow_only = [r for r in rows if r["over_threshold"]]
    shown = (slow_only or rows)[:max_items]

    src_label = analysis.timing_source or ", ".join(analysis.sources_detected)
    lines = [
        f"🐢 Slow queries — {plural(len(slow_only), 'fingerprint')} >= {threshold_ms:g} ms "
        f"(of {plural(len(rows), 'timed fingerprint')}, timing source: {src_label})",
        "",
        "  fp            calls  total_ms   mean_ms   p95/max   SQL preview",
    ]
    for r in shown:
        w: SqlStatement = r["worst"]
        p_txt = f"{r['stat_val']:.1f}({r['stat_label']})"
        preview = shorten_sql_preview(w.norm.normal_form, 62)
        lines.append(
            f"  {r['fp']:<12}  {r['count']:>5}  {r['total_ms']:>8.1f}  {r['mean_ms']:>8.2f}  "
            f"{p_txt:>10}  {clip(preview, 64)}"
        )

    top = shown[0]
    w_top: SqlStatement = top["worst"]
    lines.append("")
    lines.append(f"Worst sample ({top['fp']} — {w_top.duration_ms:.1f} ms):")
    lines.append(f"  {clip(w_top.raw_sql, 220)}")
    binds_str = _format_binds(w_top, show_bind_values)
    if binds_str:
        lines.append(f"  binds: {binds_str}")

    lines.append("")
    lines.append("Next")
    lines.append(
        f"  1. {call('jpa_explain_request', sql_or_group=top['fp'], dialect=analysis.detected_dialect, evidence=ev_ref)}"
        " — generate EXPLAIN call for db-mcp"
    )
    lines.append(
        f"  2. {call('jpa_check_indexes', repo_path=None, evidence=ev_ref)} — check predicates against entity/migration indexes"
    )
    return "\n".join(lines)


def register_log_tools(mcp: "FastMCP", ctx: "JpaContext") -> None:
    """Register log parsing, slow-query, and statistics MCP tools."""

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_parse_sql_log(
        evidence: str,
        since: str = "",
        until: str = "",
        max_groups: int = 20,
        offset: int = 0,
    ) -> str:
        """Parse SQL logs (Hibernate 5/6, show-sql, SQL_SLOW, p6spy, datasource-proxy, PG/MySQL slow, pg_stat_statements CSV) into units of work and normalized fingerprints.

        Args:
            evidence: Log text or file path inside JPA_ALLOWED_ROOTS (.log, .txt, .out, .csv, .json, .gz).
            since: Optional start bound (ISO timestamp or relative like '30m', '2h').
            until: Optional end bound (ISO timestamp or relative).
            max_groups: Maximum fingerprint groups to show (1-100, default 20).
            offset: Group offset for pagination (default 0).
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            limit = _clamp(max_groups, 1, 100, default=20)
            off = _clamp(offset, 0, 100_000, default=0)

            parsed = parse_sql_log(
                ev.text,
                since=since,
                until=until,
                unit_gap_ms=ctx.settings.unit_gap_ms,
                unit_marker=ctx.settings.unit_marker,
                default_dialect=ctx.settings.default_dialect,
            )

            active = parsed.active_statements
            src_str = " + ".join(parsed.sources_detected)
            lines = [f"{ev.note} — {src_str}"]
            if parsed.detected_dialect:
                lines[0] += f" [dialect: {parsed.detected_dialect}]"

            if not active and not parsed.statements:
                lines.extend([
                    "⚠️ No SQL statements detected in this evidence.",
                    "",
                    "Live evidence (appserver-mcp)",
                    f"  • {call('appserver_tail_log', target=None)}",
                    f"  • {call('appserver_search_log', target=None, query='org.hibernate.SQL')}",
                ])
                return "\n".join(lines)

            # Totals by kind
            kind_counts: dict[str, int] = defaultdict(int)
            for s in active:
                kind_counts[s.norm.kind] += s.exec_count
            total_execs = sum(kind_counts.values())
            kind_summary = ", ".join(f"{k}={v}" for k, v in sorted(kind_counts.items()))

            lines.append(
                f"🧭 Parsed {plural(total_execs, 'application statement')} ({kind_summary or 'none'}), "
                f"{plural(len(parsed.grouping.units), 'unit of work', 'units of work')} "
                f"[boundary: {parsed.grouping.boundary_description}, confidence: {parsed.grouping.confidence}]"
            )

            if parsed.deduplicated_count:
                lines.append(
                    f"  • De-duplicated {plural(parsed.deduplicated_count, 'duplicate execution')} "
                    f"(timings kept from {parsed.timing_source or 'proxy'})"
                )
            if parsed.grouping.noise_count:
                reasons_str = ", ".join(
                    f"{r}: {c}" for r, c in sorted(parsed.grouping.noise_reasons.items(), key=lambda kv: -kv[1])[:4]
                )
                lines.append(
                    f"  • Excluded noise: {plural(parsed.grouping.noise_count, 'statement')} ({reasons_str})"
                )
            if parsed.warnings_found:
                for w in parsed.warnings_found[:4]:
                    lines.append(f"  • ⚠️ Hibernate warning: {w}")

            # Group by fingerprint
            fp_groups: dict[str, dict] = {}
            unit_ids_by_fp: dict[str, set[str]] = defaultdict(set)
            for u in parsed.grouping.units:
                for st in u.statements:
                    unit_ids_by_fp[st.norm.fingerprint].add(u.unit_id)

            for st in active:
                fp = st.norm.fingerprint
                entry = fp_groups.get(fp)
                if entry is None:
                    entry = {
                        "fp": fp,
                        "kind": st.norm.kind,
                        "count": 0,
                        "total_ms": 0.0,
                        "timed": 0,
                        "sample": st,
                    }
                    fp_groups[fp] = entry
                entry["count"] += st.exec_count
                if st.total_time_ms is not None:
                    entry["total_ms"] += st.total_time_ms
                    entry["timed"] += st.exec_count
                elif st.duration_ms is not None:
                    entry["total_ms"] += st.duration_ms
                    entry["timed"] += 1

            ordered = sorted(
                fp_groups.values(),
                key=lambda g: (-g["count"], -g["total_ms"], g["fp"]),
            )
            page = ordered[off : off + limit]

            lines.append("")
            lines.append(f"Top fingerprints ({len(ordered)} distinct; showing {off + 1}-{off + len(page)}):")
            if parsed.has_timings:
                lines.append("  fp            kind    count  units  total_ms  mean_ms  SQL preview")
            else:
                lines.append("  fp            kind    count  units  SQL preview")

            for g in page:
                u_cnt = len(unit_ids_by_fp.get(g["fp"], set()))
                preview = shorten_sql_preview(g["sample"].norm.normal_form, 68)
                if parsed.has_timings:
                    tot = g["total_ms"]
                    mean = tot / max(1, g["timed"]) if g["timed"] else 0.0
                    lines.append(
                        f"  {g['fp']:<12}  {g['kind']:<6}  {g['count']:>5}  {u_cnt:>5}  "
                        f"{tot:>8.1f}  {mean:>7.2f}  {clip(preview, 68)}"
                    )
                else:
                    lines.append(
                        f"  {g['fp']:<12}  {g['kind']:<6}  {g['count']:>5}  {u_cnt:>5}  {clip(preview, 72)}"
                    )

            if off + len(page) < len(ordered):
                lines.append(f"  … {len(ordered) - (off + len(page))} more fingerprints (pass offset={off + len(page)})")

            ev_ref = evidence_ref(ev.source)
            lines.append("")
            lines.append("Next")
            lines.append(f"  1. {call('jpa_find_n_plus_one', evidence=ev_ref, repo_path=None)} — detect N+1 patterns")
            if parsed.has_timings:
                lines.append(f"  2. {call('jpa_slow_queries', evidence=ev_ref)} — rank slowest statements")
            if parsed.statistics.has_any:
                lines.append(f"  3. {call('jpa_parse_statistics', evidence=ev_ref)} — inspect Session Metrics")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_slow_queries(
        evidence: str,
        threshold_ms: float = 0.0,
        max_items: int = 20,
    ) -> str:
        """Rank slow SQL statements by total time and mean duration from timed logs (p6spy, datasource-proxy, SQL_SLOW, PG/MySQL slow, pg_stat_statements).

        Args:
            evidence: Log text or file path inside JPA_ALLOWED_ROOTS.
            threshold_ms: Slow-query threshold in milliseconds (0 uses JPA_SLOW_MS default).
            max_items: Maximum fingerprints to display (1-100, default 20).
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            thresh = float(threshold_ms) if threshold_ms > 0 else float(ctx.settings.slow_ms)
            limit = _clamp(max_items, 1, 100, default=20)
            parsed = parse_sql_log(
                ev.text,
                unit_gap_ms=ctx.settings.unit_gap_ms,
                unit_marker=ctx.settings.unit_marker,
                default_dialect=ctx.settings.default_dialect,
            )
            body = summarize_slow_queries(
                parsed,
                thresh,
                limit,
                ctx.settings.show_bind_values,
                evidence_ref(ev.source),
            )
            return f"{ev.note}\n{body}"

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_parse_statistics(evidence: str) -> str:
        """Parse Hibernate Session Metrics blocks, HHH000117 per-query metrics, and Statistics.logSummary() counters.

        Args:
            evidence: Log text or file path inside JPA_ALLOWED_ROOTS.
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            parsed = parse_sql_log(
                ev.text,
                unit_gap_ms=ctx.settings.unit_gap_ms,
                unit_marker=ctx.settings.unit_marker,
                default_dialect=ctx.settings.default_dialect,
            )
            report = format_statistics_report(parsed.statistics, min_repeats=ctx.settings.min_repeats)
            ev_ref = evidence_ref(ev.source)
            return (
                f"{ev.note}\n"
                f"{report}\n\n"
                "Next\n"
                f"  1. {call('jpa_parse_sql_log', evidence=ev_ref)} — inspect SQL fingerprints and units"
            )

        return await anyio.to_thread.run_sync(_work)
