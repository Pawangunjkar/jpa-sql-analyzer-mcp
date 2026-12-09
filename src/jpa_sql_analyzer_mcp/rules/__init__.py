"""
JPA/Hibernate SQL performance rule catalogue, Signals container, evaluation engine,
fuzzy rule lookup, and Markdown resource rendering (`jpa://rules`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from jpa_sql_analyzer_mcp.entities import RepoModel
from jpa_sql_analyzer_mcp.migrations import SchemaIndexModel
from jpa_sql_analyzer_mcp.patterns import PatternAnalysis
from jpa_sql_analyzer_mcp.redact import redact_text
from jpa_sql_analyzer_mcp.sqllog import SqlLogAnalysis

VALID_CATEGORIES = ("nplus", "fetch", "query", "index", "plan", "config")
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class IndexFinding:
    rule_id: str  # IDX-001..005
    severity: str  # high, medium, info
    table: str
    columns: tuple[str, ...]
    reason: str
    suggested_ddl: str = ""
    migration_hint: str = ""


@dataclass(frozen=True)
class PlanFinding:
    rule_id: str  # PLAN-001..006
    severity: str
    relation: str
    node_type: str
    reason: str
    estimated_rows: Optional[int] = None
    actual_rows: Optional[int] = None


@dataclass(frozen=True)
class Match:
    confidence: str  # "high" | "medium" | "low"
    evidence: tuple[str, ...]
    extracted: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    what_it_matches: str
    explanation: str
    hibernate_versions: str
    reference_url: str
    fix_id: str
    confirm: tuple[str, ...]
    refute: tuple[str, ...]
    next_steps: tuple[str, ...]
    match: Callable[["Signals"], Optional[Match]]
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class MatchedRule:
    rule: Rule
    match: Match

    @property
    def confidence(self) -> str:
        return self.match.confidence


@dataclass
class Signals:
    raw_text: str = ""
    log_analysis: Optional[SqlLogAnalysis] = None
    patterns: Optional[PatternAnalysis] = None
    repo_model: Optional[RepoModel] = None
    schema_indexes: Optional[SchemaIndexModel] = None
    index_findings: list[IndexFinding] = field(default_factory=list)
    plan_findings: list[PlanFinding] = field(default_factory=list)
    dialect: str = ""


def quote_evidence(*items: str, limit: int = 3) -> tuple[str, ...]:
    out: list[str] = []
    for item in items:
        cleaned = redact_text((item or "").strip())
        if cleaned and cleaned not in out:
            out.append(cleaned[:300])
        if len(out) >= limit:
            break
    return tuple(out)


def _load_all_rules() -> tuple[Rule, ...]:
    from jpa_sql_analyzer_mcp.rules import config, fetch, index, nplus, plan, query

    rules: list[Rule] = []
    for mod in (nplus, fetch, query, index, plan, config):
        rules.extend(mod.RULES)
    return tuple(rules)


ALL_RULES: Optional[tuple[Rule, ...]] = None


def get_rules() -> tuple[Rule, ...]:
    global ALL_RULES
    if ALL_RULES is None:
        ALL_RULES = _load_all_rules()
    return ALL_RULES


def evaluate_rules(sig: Signals) -> list[MatchedRule]:
    """Evaluate every catalogue rule against `sig` and sort by confidence then ID."""
    hits: list[MatchedRule] = []
    for rule in get_rules():
        m = rule.match(sig)
        if m is not None:
            hits.append(MatchedRule(rule=rule, match=m))
    hits.sort(key=lambda mr: (_CONFIDENCE_ORDER.get(mr.confidence, 9), mr.rule.id))
    return hits


def lookup_rule(query: str) -> tuple[Optional[Rule], list[str]]:
    """Return exact/alias rule match or closest 5 rule suggestions."""
    q = (query or "").strip()
    if not q:
        return None, [f"{r.id} ({r.title})" for r in get_rules()[:5]]
    ql = q.lower()
    rules = get_rules()

    for r in rules:
        if ql == r.id.lower() or any(ql == al.lower() for al in r.aliases):
            return r, []
    for r in rules:
        if ql in r.title.lower() or ql in r.what_it_matches.lower():
            return r, []

    searchable: dict[str, str] = {}
    for r in rules:
        searchable[r.id] = r.id
        searchable[r.title] = r.id
        for al in r.aliases:
            searchable[al] = r.id

    close = difflib.get_close_matches(q, list(searchable.keys()), n=8, cutoff=0.3)
    seen: set[str] = set()
    suggestions: list[str] = []
    for c in close:
        rid = searchable[c]
        if rid not in seen:
            seen.add(rid)
            r_obj = next(r for r in rules if r.id == rid)
            suggestions.append(f"{r_obj.id} — {r_obj.title}")
        if len(suggestions) >= 5:
            break
    if len(suggestions) < 5:
        scored = sorted(
            rules,
            key=lambda r: -max(
                difflib.SequenceMatcher(None, ql, cand.lower()).ratio()
                for cand in (r.id, r.title, *r.aliases)
            ),
        )
        for r_obj in scored:
            if r_obj.id not in seen:
                seen.add(r_obj.id)
                suggestions.append(f"{r_obj.id} — {r_obj.title}")
            if len(suggestions) >= 5:
                break
    return None, suggestions[:5]


def render_rules_markdown() -> str:
    """Generate Markdown catalogue for the `jpa://rules` resource directly from RULES."""
    rules = get_rules()
    by_cat: dict[str, list[Rule]] = {}
    for r in rules:
        by_cat.setdefault(r.category, []).append(r)

    lines = ["# JPA SQL Analyzer Rule Catalogue", ""]
    for cat in VALID_CATEGORIES:
        cat_rules = by_cat.get(cat)
        if not cat_rules:
            continue
        lines.append(f"## {cat.title()} ({len(cat_rules)} rules)")
        lines.append("")
        for r in cat_rules:
            lines.append(f"### {r.id} — {r.title}")
            lines.append(f"- **Matches:** {r.what_it_matches}")
            lines.append(f"- **Explanation:** {r.explanation}")
            lines.append(f"- **Hibernate versions:** {r.hibernate_versions}")
            lines.append(f"- **Fix:** `{r.fix_id}`")
            lines.append(f"- **Reference:** {r.reference_url}")
            lines.append("")
    return "\n".join(lines)
