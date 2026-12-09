"""
Fix & rule-explanation MCP tools:
  - jpa_suggest_fix
  - jpa_explain_rule

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp.entities import scan_repository
from jpa_sql_analyzer_mcp.evidence import load_evidence
from jpa_sql_analyzer_mcp.fixes import FixRecommendation, generate_fixes_for_analysis
from jpa_sql_analyzer_mcp.hints import call, evidence_ref, plural
from jpa_sql_analyzer_mcp.mapping_tools import check_indexes_for_queries
from jpa_sql_analyzer_mcp.migrations import collect_schema_indexes
from jpa_sql_analyzer_mcp.patterns import analyze_patterns
from jpa_sql_analyzer_mcp.rules import lookup_rule
from jpa_sql_analyzer_mcp.safety import _guarded
from jpa_sql_analyzer_mcp.sqllog import parse_sql_log

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def format_fix_block(fix: FixRecommendation, index: int = 1) -> list[str]:
    """Render one FixRecommendation cleanly for tool responses."""
    lines = [
        f"  {index}. [{fix.rule_id} / {fix.fix_id}] {fix.title}  ({fix.target_location})"
    ]
    for cl in fix.code_lines:
        lines.append(f"     {cl}")
    lines.append(f"     Expected: {fix.expected_count}")
    for cav in fix.caveats:
        lines.append(f"     Caveat: {cav}")
    return lines


def register_fix_tools(mcp: FastMCP, ctx: JpaContext) -> None:
    """Register jpa_suggest_fix and jpa_explain_rule."""

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_suggest_fix(
        evidence: str,
        repo_path: str,
        pattern: str = "",
    ) -> str:
        """
        Generate concrete JPA/Hibernate code, configuration, and migration fixes (top 3, or filtered by rule id / fingerprint).

        Args:
            evidence: SQL log text or file path inside JPA_ALLOWED_ROOTS.
            repo_path: Application repository root directory inside JPA_ALLOWED_ROOTS.
            pattern: Optional rule id (e.g. 'NPLUS-001') or SQL fingerprint prefix from jpa_parse_sql_log / jpa_analyze.
        """
        def _run() -> str:
            ev = load_evidence(evidence, ctx)
            ev_ref = evidence_ref(ev.source)
            parsed = parse_sql_log(
                ev.text,
                unit_gap_ms=ctx.settings.unit_gap_ms,
                unit_marker=ctx.settings.unit_marker,
                default_dialect=ctx.settings.default_dialect,
            )
            repo_model = scan_repository(repo_path, ctx)
            schema_model = collect_schema_indexes(repo_path, repo_model, ctx)
            pat = analyze_patterns(
                parsed,
                repo_model,
                min_repeats=ctx.settings.min_repeats,
                large_result=ctx.settings.large_result,
            )
            seen_queries = []
            seen_fps: set[str] = set()
            for st in parsed.active_statements:
                if st.norm.fingerprint not in seen_fps:
                    seen_fps.add(st.norm.fingerprint)
                    seen_queries.append(st.norm)
            dialect = ctx.settings.default_dialect or parsed.detected_dialect or repo_model.config.dialect or "postgresql"
            idx_findings = check_indexes_for_queries(
                repo_model, schema_model, seen_queries[:30], dialect=dialect
            )

            all_fixes = generate_fixes_for_analysis(
                pat,
                repo_model=repo_model,
                schema_model=schema_model,
                index_findings=idx_findings,
                dialect=dialect,
                target_pattern=pattern,
            )

            shown = all_fixes if pattern.strip() else all_fixes[:3]
            lines: list[str] = [
                f"🛠️ Suggested fixes — {ev.note}" + (f" (filter: {pattern.strip()})" if pattern.strip() else ""),
            ]
            if not shown:
                lines.append(
                    f"✅ No matching fixable patterns found"
                    + (f" for '{pattern.strip()}'." if pattern.strip() else ".")
                )
            else:
                lines.append(f"Showing {plural(len(shown), 'fix', 'fixes')} (never modifies source files):")
                for i, fix in enumerate(shown, start=1):
                    lines.append("")
                    lines.extend(format_fix_block(fix, index=i))

            lines.append("")
            lines.append("Next")
            if pat.n_plus_one:
                fp = pat.n_plus_one[0].child_stmt.norm.fingerprint
                lines.append(
                    f"  1. {call('jpa_explain_request', sql_or_group=fp, dialect=dialect, evidence=ev_ref)}"
                )
            lines.append(
                f"  2. {call('jpa_compare_runs', before=ev_ref, after='<log after applying fix>')}"
            )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_run)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_explain_rule(rule_id: str) -> str:
        """
        Return the full documentation card for a JPA SQL Analyzer rule id, or the closest 5 rule ids if unknown.

        Args:
            rule_id: Rule identifier (e.g. 'NPLUS-001', 'FETCH-002', 'IDX-001', 'PLAN-001') or keyword.
        """
        def _run() -> str:
            rule, suggestions = lookup_rule(rule_id)
            if rule is None:
                lines = [
                    f"ℹ️ Rule '{rule_id}' not found. Closest 5 rules:",
                    *[f"  • {s}" for s in suggestions],
                    "",
                    "Next",
                    f"  1. {call('jpa_explain_rule', rule_id=suggestions[0].split(' ', 1)[0])}" if suggestions else f"  1. {call('jpa_check_environment')}",
                ]
                return "\n".join(lines)

            lines = [
                f"ℹ️ Rule {rule.id} — {rule.title}  [{rule.category}]",
                f"Matches: {rule.what_it_matches}",
                f"Explanation: {rule.explanation}",
                f"Hibernate / DB versions: {rule.hibernate_versions}",
                f"Fix id: {rule.fix_id}",
                f"Reference: {rule.reference_url}",
                "",
                "How to confirm:",
                *[f"  • {c}" for c in rule.confirm],
                "How to refute:",
                *[f"  • {r}" for r in rule.refute],
                "",
                "Next",
            ]
            for i, step in enumerate(rule.next_steps[:3], start=1):
                lines.append(f"  {i}. {step}")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_run)
