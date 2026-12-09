"""
Database EXPLAIN hand-off & plan analysis MCP tools:
  - jpa_explain_request
  - jpa_analyze_plan

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp.evidence import load_evidence
from jpa_sql_analyzer_mcp.hints import call, evidence_ref, plural
from jpa_sql_analyzer_mcp.plans import analyze_plan, build_explain_request, format_plan_tree
from jpa_sql_analyzer_mcp.safety import _guarded
from jpa_sql_analyzer_mcp.sqllog import BindParam, SqlStatement, parse_sql_log
from jpa_sql_analyzer_mcp.sqlnorm import shorten_sql_preview

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_HEX_FP_RE = re.compile(r"^[0-9a-f]{6,40}$", re.IGNORECASE)


def _resolve_sql_and_binds(
    sql_or_group: str,
    evidence_input: str,
    ctx: JpaContext,
    dialect: str,
) -> tuple[str, list[BindParam], str, Optional[str]]:
    """Resolve raw SQL or a fingerprint (with evidence) plus best dialect hint."""
    target = (sql_or_group or "").strip()
    eff_dialect = (dialect or "").strip() or ctx.settings.default_dialect
    ev_note: Optional[str] = None
    binds: list[BindParam] = []

    if _HEX_FP_RE.fullmatch(target):
        if not (evidence_input or "").strip():
            raise ValueError(
                f"Fingerprint '{target}' needs `evidence` so I can resolve the SQL and bind values, "
                "or pass the full SQL statement directly."
            )
        ev = load_evidence(evidence_input, ctx)
        ev_note = evidence_ref(ev.source)
        parsed = parse_sql_log(
            ev.text,
            unit_gap_ms=ctx.settings.unit_gap_ms,
            unit_marker=ctx.settings.unit_marker,
            default_dialect=eff_dialect,
        )
        if not eff_dialect and parsed.detected_dialect:
            eff_dialect = parsed.detected_dialect
        prefix = target.lower()
        matches = [
            s
            for s in parsed.statements
            if s.norm.fingerprint.lower().startswith(prefix)
        ]
        if not matches:
            raise ValueError(
                f"No statement with fingerprint '{target}' was found in the provided evidence."
            )
        # Prefer statement with binds and highest duration
        best: SqlStatement = max(
            matches,
            key=lambda s: (1 if s.binds else 0, s.duration_ms or 0.0, -s.line_no),
        )
        sql_text = best.raw_sql
        binds = list(best.binds)
        return sql_text, binds, eff_dialect, ev_note

    if (evidence_input or "").strip() and not eff_dialect:
        ev = load_evidence(evidence_input, ctx)
        ev_note = evidence_ref(ev.source)
        parsed = parse_sql_log(
            ev.text,
            unit_gap_ms=ctx.settings.unit_gap_ms,
            unit_marker=ctx.settings.unit_marker,
            default_dialect=eff_dialect,
        )
        if parsed.detected_dialect:
            eff_dialect = parsed.detected_dialect

    return target, binds, eff_dialect, ev_note


def register_db_tools(mcp: FastMCP, ctx: JpaContext) -> None:
    """Register database EXPLAIN hand-off and plan analysis tools."""

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_explain_request(
        sql_or_group: str,
        dialect: str = "",
        analyze: bool = False,
        evidence: str = "",
    ) -> str:
        """
        Generate exact db-mcp (`db_query`) EXPLAIN and index-lookup calls for a SQL query or fingerprint.

        Args:
            sql_or_group: Raw SQL statement OR a fingerprint prefix from jpa_parse_sql_log / jpa_analyze.
            dialect: Target DB dialect ('postgresql', 'mysql', 'mariadb', 'sqlite', 'oracle', 'sqlserver'). Empty auto-detects or defaults to postgresql.
            analyze: When True on a SELECT statement, emit EXPLAIN ANALYZE (actually executes the SELECT!). Ignored/refused on writes.
            evidence: Optional SQL log text or file path inside JPA_ALLOWED_ROOTS used to resolve a fingerprint and extract real bind values.
        """
        def _run() -> str:
            if not (sql_or_group or "").strip():
                return "❌ Pass a SQL statement or fingerprint in `sql_or_group`."
            try:
                sql_text, binds, eff_dialect, ev_note = _resolve_sql_and_binds(
                    sql_or_group, evidence, ctx, dialect
                )
            except ValueError as exc:
                return f"❌ {exc}"

            req = build_explain_request(
                sql_text,
                binds=binds,
                dialect=eff_dialect,
                analyze=analyze,
                db_session=ctx.settings.db_session,
            )

            lines: list[str] = [
                f"🧮 EXPLAIN request ({req.dialect}, {req.kind.upper()})",
                f"SQL: {shorten_sql_preview(req.parameterized_sql, 120)}",
            ]
            if req.analyze_refused_reason:
                lines.append(f"⚠️ {req.analyze_refused_reason}")
            for note in req.notes:
                if note != req.analyze_refused_reason:
                    lines.append(f"ℹ️ {note}")

            if req.manual_statements:
                lines.append("")
                lines.append(f"Manual SQL statements ({req.dialect} — run in your SQL client):")
                for stmt in req.manual_statements:
                    lines.append(f"  {stmt}")
            else:
                lines.append("")
                lines.append("Database evidence (db-mcp)")
                if req.needs_db_status:
                    lines.append(f"  • {call('db_status')}")
                if req.explain_call:
                    lines.append(f"  • {req.explain_call}")
                for ic in req.index_calls:
                    lines.append(f"  • {ic}")

            lines.append("")
            lines.append("Next")
            lines.append(
                f"  1. {call('jpa_analyze_plan', plan='<db_query output>', dialect=req.dialect, sql=req.parameterized_sql)}"
            )
            if ev_note:
                lines.append(
                    f"  2. {call('jpa_check_indexes', repo_path='<repo path>', evidence=ev_note, sql=req.parameterized_sql)}"
                )
            else:
                lines.append(
                    f"  2. {call('jpa_check_indexes', repo_path='<repo path>', sql=req.parameterized_sql)}"
                )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_run)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_analyze_plan(
        plan: str,
        dialect: str = "",
        sql: str = "",
    ) -> str:
        """
        Analyze an execution plan (raw text/JSON or db-mcp `db_query` JSON output) for scan and index issues.

        Args:
            plan: Execution plan text/JSON, db-mcp `db_query` JSON output, or a file path inside JPA_ALLOWED_ROOTS.
            dialect: Optional dialect override ('postgresql', 'mysql', 'sqlite', 'oracle', 'sqlserver'). Auto-detected from plan when omitted.
            sql: Optional SQL statement corresponding to the plan for predicate/ORDER BY index suggestions.
        """
        def _run() -> str:
            if not (plan or "").strip():
                return "❌ Pass execution plan output (or a path inside JPA_ALLOWED_ROOTS) in `plan`."
            eff_dialect = (dialect or "").strip() or ctx.settings.default_dialect
            ev = load_evidence(plan, ctx)
            res = analyze_plan(ev.text, dialect=eff_dialect, sql=sql)
            ev_note = evidence_ref(ev.source)

            header = f"🧮 Execution plan analysis — {res.dialect} ({res.source_format})"
            lines: list[str] = [header]
            if ev.note:
                lines.append(ev.note)

            if res.is_measured:
                timing_parts: list[str] = []
                if res.planning_time_ms is not None:
                    timing_parts.append(f"planning={res.planning_time_ms:.2f}ms")
                if res.execution_time_ms is not None:
                    timing_parts.append(f"execution={res.execution_time_ms:.2f}ms")
                tinfo = f" ({', '.join(timing_parts)})" if timing_parts else ""
                lines.append(f"ℹ️ Measured runtime metrics{tinfo}")
            else:
                lines.append("ℹ️ Estimated plan only (planner estimates, not measured runtime metrics).")

            for note in res.notes:
                if not note.startswith("Estimated plan only"):
                    lines.append(f"ℹ️ {note}")

            if res.root_nodes:
                lines.append("")
                lines.append("Plan tree")
                for tline in format_plan_tree(res.root_nodes, is_measured=res.is_measured):
                    lines.append(f"  {tline}")

            lines.append("")
            if res.findings:
                lines.append(f"Findings ({plural(len(res.findings), 'hit')})")
                for f in res.findings:
                    est = f"est={f.estimated_rows:,}" if f.estimated_rows is not None else ""
                    act = f"actual={f.actual_rows:,}" if (res.is_measured and f.actual_rows is not None) else ""
                    meta = ", ".join(x for x in (est, act) if x)
                    suffix = f" ({meta})" if meta else ""
                    lines.append(f"  ⚠️ {f.rule_id} [{f.severity}] {f.reason}{suffix}")
            else:
                lines.append("Findings: ✅ No plan anti-patterns flagged.")

            if res.suggested_indexes:
                lines.append("")
                lines.append("Suggested indexes (add to migration, never run via db_execute)")
                for ddl in res.suggested_indexes:
                    lines.append(f"  {ddl}")

            lines.append("")
            lines.append("Next")
            step = 1
            if res.findings:
                lines.append(f"  {step}. {call('jpa_explain_rule', rule_id=res.findings[0].rule_id)}")
                step += 1
            if sql.strip():
                lines.append(f"  {step}. {call('jpa_check_indexes', repo_path='<repo path>', sql=sql.strip())}")
                step += 1
            if ev_note and not res.findings and step == 1:
                lines.append(f"  {step}. {call('jpa_explain_request', sql_or_group=sql.strip() or '<sql>', dialect=res.dialect, analyze=True)}")
            if step == 1:
                lines.append(f"  1. {call('jpa_check_environment')}")

            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_run)
