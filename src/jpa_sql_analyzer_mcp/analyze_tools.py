"""
End-to-end JPA analysis (`jpa_analyze`) and Markdown report generation (`jpa_report`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import anyio
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp.entities import RepoModel, scan_repository
from jpa_sql_analyzer_mcp.evidence import load_evidence
from jpa_sql_analyzer_mcp.fixes import FixRecommendation, generate_fixes_for_analysis
from jpa_sql_analyzer_mcp.hints import call, evidence_ref, plural
from jpa_sql_analyzer_mcp.mapping_tools import check_indexes_for_queries
from jpa_sql_analyzer_mcp.migrations import SchemaIndexModel, collect_schema_indexes
from jpa_sql_analyzer_mcp.patterns import NPlusOnePattern, PatternAnalysis, analyze_patterns
from jpa_sql_analyzer_mcp.plans import build_explain_request
from jpa_sql_analyzer_mcp.redact import format_bind_value
from jpa_sql_analyzer_mcp.rules import IndexFinding, MatchedRule, Signals, evaluate_rules
from jpa_sql_analyzer_mcp.safety import _guarded
from jpa_sql_analyzer_mcp.sqllog import SqlLogAnalysis, SqlStatement, parse_sql_log
from jpa_sql_analyzer_mcp.sqlnorm import NormalizedSql, shorten_sql_preview

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_ANALYSIS_BUDGET_S = 60.0


def _source_name_short(source: str) -> str:
    if source in ("<inline>", "<pasted>", ""):
        return "inline log"
    return Path(source).name or source


def _pick_slowest_summary(log: SqlLogAnalysis) -> Optional[dict[str, Any]]:
    if not log.has_timings:
        return None
    by_fp: dict[str, list[SqlStatement]] = defaultdict(list)
    for st in log.active_statements:
        if st.duration_ms is not None or st.total_time_ms is not None:
            by_fp[st.norm.fingerprint].append(st)
    if not by_fp:
        return None
    ranked: list[dict[str, Any]] = []
    for fp, stmts in by_fp.items():
        if stmts[0].source == "pg_stat_statements":
            cnt = sum(s.exec_count for s in stmts)
            tot = sum(s.total_time_ms or 0.0 for s in stmts)
        else:
            samples = [float(s.duration_ms) for s in stmts if s.duration_ms is not None]
            cnt = len(samples)
            tot = sum(samples)
        mean = tot / max(1, cnt)
        ranked.append({"fp": fp, "count": cnt, "total_ms": tot, "mean_ms": mean, "stmt": stmts[0]})
    ranked.sort(key=lambda r: (-r["total_ms"], -r["mean_ms"]))
    return ranked[0] if ranked else None


def _select_top_statements_for_explain(
    log: SqlLogAnalysis,
    pat: PatternAnalysis,
    limit: int = 2,
) -> list[SqlStatement]:
    """Select top 2 distinct SELECT statements (prioritizing top N+1 child & slowest SELECT)."""
    picked: list[SqlStatement] = []
    seen_fps: set[str] = set()

    def _add(st: Optional[SqlStatement]) -> None:
        if st is None or len(picked) >= limit:
            return
        if st.norm.kind != "select" or st.norm.is_noise:
            return
        fp = st.norm.fingerprint
        if fp in seen_fps:
            return
        # Prefer an instance with bind values if available
        with_binds = [
            s for s in log.active_statements
            if s.norm.fingerprint == fp and s.binds
        ]
        chosen = max(with_binds, key=lambda s: s.duration_ms or 0.0) if with_binds else st
        seen_fps.add(fp)
        picked.append(chosen)

    for p in pat.n_plus_one:
        _add(p.child_stmt)
        if len(picked) >= limit:
            return picked
        _add(p.parent_stmt)

    # Next: slowest timed SELECTs
    timed = sorted(
        [s for s in log.active_statements if s.norm.kind == "select" and (s.total_time_ms or s.duration_ms) is not None],
        key=lambda s: -(s.total_time_ms if s.total_time_ms is not None else (s.duration_ms or 0.0)),
    )
    for st in timed:
        _add(st)
        if len(picked) >= limit:
            return picked

    # Fallback: most frequent SELECTs
    freq: dict[str, list[SqlStatement]] = defaultdict(list)
    for st in log.active_statements:
        if st.norm.kind == "select":
            freq[st.norm.fingerprint].append(st)
    for _fp, stmts in sorted(freq.items(), key=lambda kv: -len(kv[1])):
        _add(stmts[0])
        if len(picked) >= limit:
            break
    return picked


def run_full_analysis(
    ctx: JpaContext,
    evidence: str,
    repo_path: str = "",
    dialect: str = "",
) -> str:
    """Execute the 7-step jpa_analyze pipeline, store result on ctx.last_analysis, and render text."""
    t_start = time.monotonic()
    ev = load_evidence(evidence, ctx)
    ev_ref = evidence_ref(ev.source)

    parsed = parse_sql_log(
        ev.text,
        unit_gap_ms=ctx.settings.unit_gap_ms,
        unit_marker=ctx.settings.unit_marker,
        default_dialect=dialect or ctx.settings.default_dialect,
    )
    pat = analyze_patterns(
        parsed,
        repo_model=None,
        min_repeats=ctx.settings.min_repeats,
        large_result=ctx.settings.large_result,
    )

    repo_model: Optional[RepoModel] = None
    schema_model: Optional[SchemaIndexModel] = None
    idx_findings: list[IndexFinding] = []
    budget_note = ""

    if repo_path.strip() and (time.monotonic() - t_start) < _ANALYSIS_BUDGET_S:
        repo_model = scan_repository(repo_path, ctx)
        # Re-run pattern mapping enriched with RepoModel
        pat = analyze_patterns(
            parsed,
            repo_model=repo_model,
            min_repeats=ctx.settings.min_repeats,
            large_result=ctx.settings.large_result,
        )
        if (time.monotonic() - t_start) < _ANALYSIS_BUDGET_S:
            schema_model = collect_schema_indexes(repo_path, repo_model, ctx)
            unique_queries: list[NormalizedSql] = []
            seen_qfps: set[str] = set()
            for st in parsed.active_statements:
                if st.norm.fingerprint not in seen_qfps:
                    seen_qfps.add(st.norm.fingerprint)
                    unique_queries.append(st.norm)
            eff_dialect_for_idx = (
                dialect.strip()
                or ctx.settings.default_dialect
                or parsed.detected_dialect
                or repo_model.config.dialect
                or "postgresql"
            )
            idx_findings = check_indexes_for_queries(
                repo_model, schema_model, unique_queries[:30], dialect=eff_dialect_for_idx
            )
    elif repo_path.strip():
        budget_note = "⚠️ Analysis budget (60s) reached before migration/index scan."

    eff_dialect = (
        dialect.strip()
        or ctx.settings.default_dialect
        or parsed.detected_dialect
        or (repo_model.config.dialect if repo_model else "")
        or "postgresql"
    )

    sig = Signals(
        raw_text=ev.text,
        log_analysis=parsed,
        patterns=pat,
        repo_model=repo_model,
        schema_indexes=schema_model,
        index_findings=idx_findings,
        dialect=eff_dialect,
    )
    matched_rules: list[MatchedRule] = evaluate_rules(sig)
    fixes: list[FixRecommendation] = generate_fixes_for_analysis(
        pat,
        repo_model=repo_model,
        schema_model=schema_model,
        index_findings=idx_findings,
        dialect=eff_dialect,
    )

    slowest = _pick_slowest_summary(parsed)
    top_explain_stmts = _select_top_statements_for_explain(parsed, pat, limit=2)

    db_calls: list[str] = []
    if top_explain_stmts:
        need_status = not bool(ctx.settings.db_session.strip())
        if need_status:
            db_calls.append(call("db_status"))
        seen_idx_calls: set[str] = set()
        for st in top_explain_stmts:
            req = build_explain_request(
                st.raw_sql,
                binds=list(st.binds),
                dialect=eff_dialect,
                analyze=False,
                db_session=ctx.settings.db_session,
            )
            if req.explain_call:
                db_calls.append(req.explain_call)
            for ic in req.index_calls:
                if ic not in seen_idx_calls:
                    seen_idx_calls.add(ic)
                    db_calls.append(ic)
        if not top_explain_stmts or all(
            not build_explain_request(st.raw_sql, dialect=eff_dialect).explain_call for st in top_explain_stmts
        ):
            pass

    # Save snapshot for jpa_report
    norm_appendix: list[dict[str, str]] = []
    seen_app_fps: set[str] = set()
    for st in parsed.active_statements:
        if st.norm.fingerprint not in seen_app_fps:
            seen_app_fps.add(st.norm.fingerprint)
            binds_str = ", ".join(
                format_bind_value(b.value, b.sql_type, show_bind_values=ctx.settings.show_bind_values)
                for b in st.binds[:6]
            )
            norm_appendix.append({
                "fp": st.norm.fingerprint,
                "kind": st.norm.kind,
                "sql": st.norm.normal_form,
                "binds": binds_str,
            })

    ctx.last_analysis = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "source": str(ev.source),
        "sources_detected": list(parsed.sources_detected),
        "dialect": eff_dialect,
        "unit_count": len(parsed.grouping.units),
        "boundary_kind": parsed.grouping.boundary_kind,
        "active_statement_count": len(parsed.active_statements),
        "repo_path": repo_path.strip(),
        "patterns": pat,
        "matched_rules": matched_rules,
        "fixes": fixes,
        "index_findings": idx_findings,
        "slowest": slowest,
        "db_calls": db_calls,
        "appendix": norm_appendix[:25],
    }

    # --- Render output following Section 12.1 structure ---
    src_summary = " + ".join(parsed.sources_detected)
    unit_phrase = plural(len(parsed.grouping.units), "unit of work", "units of work")
    lines: list[str] = [
        f"🧭 JPA analysis — {_source_name_short(ev.source)} ({src_summary}, {unit_phrase})",
    ]
    if ev.note and ev.note.startswith("⚠️"):
        lines.append(ev.note)
    if budget_note:
        lines.append(budget_note)
    if parsed.deduplicated_count:
        lines.append(f"ℹ️ Deduplicated {plural(parsed.deduplicated_count, 'overlapping log statement')} across loggers.")

    if not parsed.active_statements:
        lines.extend([
            "",
            "⚠️ No application SQL statements found in the provided evidence.",
            "",
            "Live evidence (appserver-mcp)",
            f"  • {call('appserver_search_log', target=None, query='org.hibernate.SQL')}",
            "",
            "Next",
            f"  1. {call('jpa_check_environment')}",
        ])
        return "\n".join(lines)

    # Findings block
    lines.append("")
    lines.append("Findings")
    any_finding = False
    for p in pat.n_plus_one[:4]:
        any_finding = True
        unit_lbl = f"{p.origin or p.unit_id}" + (f" [{p.thread}]" if p.thread else "")
        time_part = f" in {p.unit_time_ms:.1f} ms" if p.unit_time_ms is not None else ""
        lines.append(f"  🔁 {p.rule_id}  {p.kind_label}  ({p.confidence})")
        lines.append(f"     {unit_lbl}: {p.total_selects_display} selects{time_part}")
        if p.parent_stmt:
            lines.append(f"     parent  {shorten_sql_preview(p.parent_stmt.norm.normal_form, 110)}")
        bind_note = f" ({p.distinct_binds} distinct bind values)" if p.distinct_binds else " (no bind TRACE)"
        lines.append(
            f"     child   {shorten_sql_preview(p.child_stmt.norm.normal_form, 100)}   ×{p.child_count}{bind_note}"
        )
        for nc in p.nested_children:
            lines.append(
                f"     nested  {nc.rule_id}: {shorten_sql_preview(nc.child_stmt.norm.normal_form, 96)}   ×{nc.child_count}"
            )
        if p.association:
            a = p.association
            def_note = " (default)" if a.fetch_is_default else ""
            lines.append(
                f"     mapping {a.parent_entity}.{a.attr_name}  @{a.kind} {a.java_type_display}  "
                f"fetch={a.fetch}{def_note}  {Path(a.file).name}:{a.line}"
            )
        elif p.unmapped_reason:
            lines.append(f"     mapping unresolved ({p.unmapped_reason})")
        if p.starting_methods:
            m0 = p.starting_methods[0]
            lines.append(
                f"     started by {m0.repo_name}.{m0.method_name}  {Path(m0.file).name}:{m0.line} ({m0.reason})"
            )

    for mb in pat.mitigated_batches[:2]:
        any_finding = True
        lbl = f"{mb.association.parent_entity}.{mb.association.attr_name}" if mb.association else "collection"
        lines.append(
            f"  ℹ️ Mitigated by batch fetching: {lbl} (batch size {mb.max_batch_size}, {plural(mb.batch_executions, 'IN-list batch')})"
        )

    for rq in pat.repeated_queries[:2]:
        any_finding = True
        lines.append(
            f"  🔁 QRY-001  Repeated identical query ×{rq.repeat_count} in {rq.origin or rq.unit_id}: "
            f"{shorten_sql_preview(rq.stmt.norm.normal_form, 80)}"
        )

    for w in pat.unbatched_writes[:2]:
        any_finding = True
        lines.append(f"  🔁 {w.rule_id}  {w.reason}")

    emitted_rule_ids: set[str] = set()
    for warn in pat.pagination_in_memory[:2]:
        any_finding = True
        emitted_rule_ids.add("FETCH-001")
        lines.append(f"  ⚠️ FETCH-001  {warn}")

    for bag in pat.multiple_bag_errors[:2]:
        any_finding = True
        emitted_rule_ids.add("FETCH-002")
        lines.append(f"  ⚠️ FETCH-002  {bag}")

    if slowest:
        any_finding = True
        lines.append(
            f"  🐢 slowest: {shorten_sql_preview(slowest['stmt'].norm.normal_form, 90)}   "
            f"total {slowest['total_ms']:.1f} ms, mean {slowest['mean_ms']:.2f} ms, {plural(slowest['count'], 'execution')}"
        )
    else:
        lines.append("  ℹ️ No timing source in this evidence (timings require p6spy, datasource-proxy, SQL_SLOW, or DB logs).")

    # Config & Fetch static hits
    for mr in matched_rules:
        if mr.rule.id in emitted_rule_ids:
            continue
        if mr.rule.category in ("config",) or (mr.rule.category == "fetch" and mr.rule.id in ("FETCH-001", "FETCH-002", "FETCH-003", "FETCH-004", "FETCH-005", "FETCH-006")):
            any_finding = True
            emitted_rule_ids.add(mr.rule.id)
            ev_txt = mr.match.evidence[0] if mr.match.evidence else mr.rule.title
            lines.append(f"  ⚙️  {mr.rule.id}  {ev_txt}")

    if not any_finding:
        lines.append("  ✅ No N+1, repeated, un-batched write, or config anti-patterns triggered.")

    # Fix block
    lines.append("")
    lines.append("Fix")
    primary_fixes = [f for f in fixes if f.fix_id != "FIX-CREATE-INDEX"]
    if primary_fixes:
        top_fix = primary_fixes[0]
        for cl in top_fix.code_lines:
            lines.append(f"  {cl}")
        lines.append(f"  Expected: {top_fix.expected_count}")
        if top_fix.caveats:
            lines.append(f"  Caveat: {top_fix.caveats[0]}")
        for extra in primary_fixes[1:3]:
            lines.append("")
            lines.append(f"  [{extra.rule_id}] {extra.title} ({extra.target_location}):")
            for cl in extra.code_lines[:4]:
                lines.append(f"    {cl}")
            lines.append(f"    Expected: {extra.expected_count}")
    else:
        lines.append("  ✅ No code/configuration changes required for the analyzed SQL.")

    # Index check block
    lines.append("")
    lines.append("Index check")
    if not repo_path.strip():
        lines.append("  ℹ️ Pass repo_path=<application root> to check predicates and FKs against entity & Flyway/Liquibase indexes.")
    elif idx_findings:
        for idxf in idx_findings[:5]:
            cols = ", ".join(idxf.columns)
            lines.append(f"  {idxf.table}.{cols}  {idxf.reason} — {idxf.rule_id} ({eff_dialect})")
            if idxf.migration_hint:
                for ml in idxf.migration_hint.splitlines():
                    lines.append(f"    {ml}")
            elif idxf.suggested_ddl:
                lines.append(f"    {idxf.suggested_ddl}")
    else:
        lines.append("  ✅ All scanned hot predicates and FKs appear covered by entity/migration indexes.")

    # Database evidence block (COMPLETE SQL!)
    if db_calls:
        lines.append("")
        lines.append("Database evidence (db-mcp)")
        for dbc in db_calls:
            lines.append(f"  • {dbc}")

    # Next block
    lines.append("")
    lines.append("Next")
    next_idx = 1
    if db_calls and top_explain_stmts:
        lines.append(
            f"  {next_idx}. {call('jpa_analyze_plan', plan='<db_query output>', dialect=eff_dialect, sql=build_explain_request(top_explain_stmts[0].raw_sql, dialect=eff_dialect).parameterized_sql)}"
        )
        next_idx += 1
    lines.append(
        f"  {next_idx}. {call('jpa_compare_runs', before=ev_ref, after='<log after applying fix>')}"
    )
    next_idx += 1
    lines.append(f"  {next_idx}. {call('jpa_report', title='JPA Performance Analysis')}")

    return "\n".join(lines)


def _render_markdown_report(ctx: JpaContext, title: str = "") -> str:
    """Build structured Markdown report from ctx.last_analysis and optional ctx.last_comparison."""
    snap = ctx.last_analysis
    cmp_snap = ctx.last_comparison
    heading = (title or "").strip() or "JPA SQL Performance Analysis Report"
    ts_utc = snap["timestamp_utc"] if snap else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines: list[str] = [
        f"# {heading}",
        "",
        f"*Generated:* {ts_utc}",
        "",
        "## Summary",
        "",
    ]
    if snap:
        lines.extend([
            f"- **Source:** `{snap['source']}` ({' + '.join(snap['sources_detected'])})",
            f"- **Dialect:** `{snap['dialect']}`",
            f"- **Units of work:** {snap['unit_count']} (boundary: `{snap['boundary_kind']}`)",
            f"- **Application SQL statements:** {snap['active_statement_count']}",
        ])
        if snap.get("repo_path"):
            lines.append(f"- **Repository:** `{snap['repo_path']}`")
        if snap.get("slowest"):
            sl = snap["slowest"]
            lines.append(
                f"- **Slowest SQL fingerprint:** `{sl['fp']}` (total {sl['total_ms']:.1f} ms, "
                f"mean {sl['mean_ms']:.2f} ms across {sl['count']} calls)"
            )
    else:
        lines.append("- No full `jpa_analyze` snapshot in this session (showing latest comparison).")

    # Findings by severity with evidence
    lines.extend(["", "## Findings by Severity", ""])
    if snap:
        pat: PatternAnalysis = snap["patterns"]
        idx_findings: list[IndexFinding] = snap.get("index_findings") or []
        matched_rules: list[MatchedRule] = snap.get("matched_rules") or []

        sev_items: list[tuple[str, str, str, list[str]]] = []
        for p in pat.n_plus_one:
            sev = "high" if p.confidence == "high" else "medium"
            ev_lines = [
                f"Unit `{p.origin or p.unit_id}` — `{p.total_selects_display}` selects"
                + (f" in {p.unit_time_ms:.1f} ms" if p.unit_time_ms is not None else ""),
                f"Child `{shorten_sql_preview(p.child_stmt.norm.normal_form, 100)}` ×{p.child_count}",
            ]
            if p.association:
                ev_lines.append(
                    f"Mapping `{p.association.parent_entity}.{p.association.attr_name}` ({p.association.kind}, fetch={p.association.fetch})"
                )
            sev_items.append((sev, f"{p.rule_id} — {p.kind_label}", ", ".join(p.reasons), ev_lines))

        for w in pat.unbatched_writes:
            sev_items.append(("high" if w.rule_id == "QRY-005" else "medium", f"{w.rule_id} — Un-batched writes", w.reason, []))

        for rq in pat.repeated_queries:
            sev_items.append(("medium", f"QRY-001 — Repeated identical query (×{rq.repeat_count})", shorten_sql_preview(rq.stmt.norm.normal_form, 100), []))

        for idxf in idx_findings:
            sev_items.append((idxf.severity, f"{idxf.rule_id} — Index gap on `{idxf.table}({', '.join(idxf.columns)})`", idxf.reason, []))

        for mr in matched_rules:
            if mr.rule.category in ("config", "fetch"):
                sev_items.append((mr.confidence, f"{mr.rule.id} — {mr.rule.title}", mr.match.evidence[0] if mr.match.evidence else mr.rule.what_it_matches, []))

        sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sev_items.sort(key=lambda it: (sev_order.get(it[0], 9), it[1]))

        if not sev_items:
            lines.append("No performance anti-patterns detected.")
        else:
            for sev, hdr, detail, ev_lines in sev_items:
                lines.append(f"- **[{sev.upper()}] {hdr}:** {detail}")
                for el in ev_lines:
                    lines.append(f"  - {el}")
    else:
        lines.append("_Run `jpa_analyze` to populate entity, query, and index findings._")

    # Fixes with code & Expected statement counts
    lines.extend(["", "## Recommended Fixes & Expected Statement Counts", ""])
    fixes: list[FixRecommendation] = (snap.get("fixes") or []) if snap else []
    if not fixes:
        lines.append("No fixes generated.")
    else:
        for i, fx in enumerate(fixes, start=1):
            lines.append(f"### {i}. [{fx.rule_id}] {fx.title} (`{fx.target_location}`)")
            lines.append("")
            lines.append(f"- **Expected statement count:** {fx.expected_count}")
            lines.append("")
            lines.append("```java")
            lines.extend(fx.code_lines)
            lines.append("```")
            for cav in fx.caveats:
                lines.append(f"- **Caveat:** {cav}")
            lines.append("")

    # Database checks to run
    lines.extend(["## Database Checks to Run (db-mcp)", ""])
    db_calls: list[str] = (snap.get("db_calls") or []) if snap else []
    if db_calls:
        for dc in db_calls:
            lines.append(f"- `{dc}`")
    else:
        lines.append("_No SQL statements selected for EXPLAIN hand-off._")

    # Before/After comparison if jpa_compare_runs ran
    if cmp_snap:
        lines.extend([
            "",
            "## Before / After Comparison (`jpa_compare_runs`)",
            "",
            f"- **Total SQL statements:** {cmp_snap['before_count']} → {cmp_snap['after_count']} ({cmp_snap['delta']:+d}, {cmp_snap['pct']:+.1f}%)",
            "",
            "| Unit / Scope | Before | After | Delta |",
            "| --- | ---: | ---: | ---: |",
        ])
        for ur in cmp_snap.get("units", [])[:20]:
            d_u = ur["after"] - ur["before"]
            lines.append(f"| `{ur['unit']}` | {ur['before']} | {ur['after']} | {d_u:+d} |")

    # Appendix: normalized SQL
    appendix = (snap.get("appendix") or []) if snap else []
    lines.extend(["", "## Appendix — Normalised SQL (Redacted)", ""])
    if not appendix:
        lines.append("_No statements captured._")
    else:
        lines.append("| Fingerprint | Kind | Sample Binds | Normalised SQL |")
        lines.append("| --- | --- | --- | --- |")
        for row in appendix:
            sql_safe = row["sql"].replace("|", "\\|")
            binds_safe = (row["binds"] or "—").replace("|", "\\|")
            lines.append(f"| `{row['fp']}` | `{row['kind']}` | `{binds_safe}` | `{sql_safe}` |")

    return "\n".join(lines) + "\n"


def register_analyze_tools(mcp: FastMCP, ctx: JpaContext) -> None:
    """Register jpa_analyze and jpa_report."""

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_analyze(
        evidence: str,
        repo_path: str = "",
        dialect: str = "",
    ) -> str:
        """
        Run the complete end-to-end JPA SQL analysis: log parsing, units of work, N+1/slow/repeated/batch detection,
        entity & repository mapping, migration index checks, concrete fixes, and exact db-mcp EXPLAIN calls.

        Args:
            evidence: SQL log text or file path inside JPA_ALLOWED_ROOTS.
            repo_path: Optional application repository directory inside JPA_ALLOWED_ROOTS for code/migration mapping.
            dialect: Optional database dialect ('postgresql', 'mysql', 'mariadb', 'sqlite', 'oracle', 'sqlserver').
        """
        return await anyio.to_thread.run_sync(lambda: run_full_analysis(ctx, evidence, repo_path, dialect))

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_report(title: str = "", save: bool = False) -> str:
        """
        Render the last jpa_analyze (and optional jpa_compare_runs) result as a Markdown report.

        Args:
            title: Optional Markdown report heading and filename slug.
            save: When True, writes `<JPA_REPORT_DIR>/<UTC>-<slug>.md` and returns the saved path along with the report.
        """
        def _run() -> str:
            if ctx.last_analysis is None and ctx.last_comparison is None:
                return (
                    "⚠️ No analysis or run comparison has been performed in this session yet.\n\n"
                    "Next\n"
                    f"  1. {call('jpa_analyze', evidence='<log path>', repo_path='<repo path>')}"
                )
            md = _render_markdown_report(ctx, title=title)
            saved_line = ""
            if save:
                slug_raw = (title or "jpa-analysis").strip().lower()
                slug = re.sub(r"[^a-z0-9]+", "-", slug_raw).strip("-") or "jpa-analysis"
                utc_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                report_dir = ctx.settings.report_dir.resolve()
                report_dir.mkdir(parents=True, exist_ok=True)
                target = (report_dir / f"{utc_stamp}-{slug}.md").resolve()
                if not target.is_relative_to(report_dir):
                    return "❌ Invalid report target path."
                target.write_text(md, encoding="utf-8")
                saved_line = f"✅ Saved Markdown report to {target}\n\n"
            return saved_line + md

        return await anyio.to_thread.run_sync(_run)
