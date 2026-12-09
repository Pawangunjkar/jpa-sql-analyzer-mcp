"""
JPA/Hibernate SQL anti-pattern detector: N+1 (collection, to-one, inverse 1:1,
element collection, nested trees), batch-fetch mitigation, repeated identical queries,
un-batched writes, count queries, pagination-over-fetch, and large results.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from jpa_sql_analyzer_mcp.entities import EntityAssociation, EntityInfo, RepoMethod, RepoModel, RepositoryInfo
from jpa_sql_analyzer_mcp.naming import to_snake_case
from jpa_sql_analyzer_mcp.sqllog import SqlLogAnalysis, SqlStatement
from jpa_sql_analyzer_mcp.units import UnitOfWork


@dataclass
class AssociationMatch:
    parent_entity: str
    attr_name: str
    kind: str  # ManyToOne, OneToOne, OneToMany, ManyToMany, ElementCollection
    fetch: str
    fetch_is_default: bool
    collection_kind: str
    target_entity: str
    file: str
    line: int
    java_type_display: str


@dataclass
class RepoMethodMatch:
    repo_name: str
    method_name: str
    file: str
    line: int
    is_paged: bool
    reason: str


@dataclass
class NPlusOnePattern:
    rule_id: str  # NPLUS-001..006
    kind_label: str
    unit_id: str
    thread: str
    origin: str
    parent_stmt: Optional[SqlStatement]
    child_stmt: SqlStatement
    child_count: int
    distinct_binds: int
    unit_time_ms: Optional[float]
    child_total_ms: Optional[float]
    confidence: str
    reasons: list[str]
    association: Optional[AssociationMatch] = None
    starting_methods: list[RepoMethodMatch] = field(default_factory=list)
    unmapped_reason: str = ""
    nested_children: list["NPlusOnePattern"] = field(default_factory=list)
    also_in_units: list[str] = field(default_factory=list)

    @property
    def total_selects_display(self) -> str:
        if self.nested_children:
            extra = " + ".join(str(c.child_count) for c in self.nested_children)
            return f"1 + {self.child_count} + {extra}"
        return f"1 + {self.child_count}"


@dataclass
class MitigatedBatchFetch:
    unit_id: str
    origin: str
    parent_stmt: Optional[SqlStatement]
    child_stmt: SqlStatement
    batch_executions: int
    max_batch_size: int
    association: Optional[AssociationMatch] = None


@dataclass
class RepeatedQueryFinding:
    unit_id: str
    origin: str
    stmt: SqlStatement
    repeat_count: int
    bind_summary: str


@dataclass
class UnbatchedWriteFinding:
    unit_id: str
    origin: str
    stmt: SqlStatement
    write_count: int
    table_name: str
    entity_name: str
    id_strategy: str
    rule_id: str  # QRY-004 or QRY-005
    reason: str


@dataclass
class PatternAnalysis:
    n_plus_one: list[NPlusOnePattern] = field(default_factory=list)
    mitigated_batches: list[MitigatedBatchFetch] = field(default_factory=list)
    repeated_queries: list[RepeatedQueryFinding] = field(default_factory=list)
    unbatched_writes: list[UnbatchedWriteFinding] = field(default_factory=list)
    count_queries: list[tuple[str, SqlStatement, int]] = field(default_factory=list)  # (unit_id, stmt, count)
    pagination_in_memory: list[str] = field(default_factory=list)
    multiple_bag_errors: list[str] = field(default_factory=list)
    large_results: list[tuple[SqlStatement, int]] = field(default_factory=list)
    large_in_lists: list[tuple[SqlStatement, int]] = field(default_factory=list)


def _bind_tuple(stmt: SqlStatement) -> tuple[Optional[str], ...]:
    return tuple(b.value for b in stmt.binds)


def _table_bare(tbl: str) -> str:
    return (tbl or "").lower().split(".")[-1]


def _single_parent_predicate(stmt: SqlStatement) -> tuple[str, str, bool]:
    """Return (table, col, is_single_row_pred) if statement selects by one equality or 1-arg IN predicate."""
    if stmt.norm.kind != "select" or stmt.norm.is_count_query or not stmt.norm.tables:
        return "", "", False
    primary_tbl = _table_bare(stmt.norm.tables[0][0])
    eq_preds = [p for p in stmt.norm.predicates if p.op == "="]
    if len(eq_preds) == 1:
        p = eq_preds[0]
        return _table_bare(p.table or primary_tbl), p.column, True
    in_preds = [p for p in stmt.norm.predicates if p.op == "in"]
    if len(in_preds) == 1 and stmt.norm.in_list_arities and max(stmt.norm.in_list_arities) == 1:
        p = in_preds[0]
        return _table_bare(p.table or primary_tbl), p.column, True
    return "", "", False


def _batch_in_predicate(stmt: SqlStatement) -> tuple[str, str, int]:
    """Return (table, col, max_arity) if statement is an IN (?+) batch fetch."""
    if stmt.norm.kind != "select" or not stmt.norm.tables:
        return "", "", 0
    in_preds = [p for p in stmt.norm.predicates if p.op == "in"]
    if in_preds and stmt.norm.in_list_arities and max(stmt.norm.in_list_arities) >= 2:
        p = in_preds[0]
        primary_tbl = _table_bare(stmt.norm.tables[0][0])
        return _table_bare(p.table or primary_tbl), p.column, max(stmt.norm.in_list_arities)
    return "", "", 0


def _association_java_type(ent: EntityInfo, attr_name: str, asoc: EntityAssociation) -> str:
    if asoc.kind in ("OneToMany", "ManyToMany", "ElementCollection"):
        if asoc.collection_kind == "set":
            return f"Set<{asoc.target_entity}>"
        if asoc.collection_kind == "map":
            return f"Map<..., {asoc.target_entity}>"
        return f"List<{asoc.target_entity}>"
    return asoc.target_entity


def _map_association(
    parent_table: str,
    child_table: str,
    pred_col: str,
    repo_model: Optional[RepoModel],
) -> tuple[Optional[AssociationMatch], str, str]:
    """Map (parent_table, child_table, pred_col) to (AssociationMatch, rule_id_hint, unmapped_reason)."""
    if repo_model is None:
        if pred_col == "id":
            return None, "NPLUS-002", "No repo_path provided to resolve to-one entity mapping"
        return None, "NPLUS-001", "No repo_path provided to resolve collection/FK entity mapping"

    p_ent = repo_model.entity_by_table(parent_table) if parent_table else None
    c_ent = repo_model.entity_by_table(child_table)

    # 1. Collection / @ElementCollection / inverse @OneToOne where child predicate matches FK to parent
    if p_ent is not None:
        # Check ElementCollection on p_ent whose collection_table == child_table
        for asoc in p_ent.associations:
            if asoc.kind == "ElementCollection":
                ct = asoc.collection_table or f"{p_ent.table_name}_{to_snake_case(asoc.attr_name)}"
                if ct == child_table:
                    return (
                        AssociationMatch(
                            parent_entity=p_ent.name,
                            attr_name=asoc.attr_name,
                            kind="ElementCollection",
                            fetch=asoc.fetch,
                            fetch_is_default=asoc.fetch_is_default,
                            collection_kind=asoc.collection_kind,
                            target_entity=asoc.target_entity,
                            file=p_ent.file,
                            line=asoc.line,
                            java_type_display=_association_java_type(p_ent, asoc.attr_name, asoc),
                        ),
                        "NPLUS-005",
                        "",
                    )

        # Check @OneToOne(mappedBy=...) on p_ent pointing to c_ent
        if c_ent is not None:
            for asoc in p_ent.associations:
                if asoc.kind == "OneToOne" and asoc.mapped_by and asoc.target_entity == c_ent.name:
                    return (
                        AssociationMatch(
                            parent_entity=p_ent.name,
                            attr_name=asoc.attr_name,
                            kind="OneToOne",
                            fetch=asoc.fetch,
                            fetch_is_default=asoc.fetch_is_default,
                            collection_kind="",
                            target_entity=c_ent.name,
                            file=p_ent.file,
                            line=asoc.line,
                            java_type_display=c_ent.name,
                        ),
                        "NPLUS-004",
                        "",
                    )

            # Check @OneToMany on p_ent pointing to c_ent where c_ent.<mappedBy>.join_column == pred_col
            for asoc in p_ent.associations:
                if asoc.kind == "OneToMany" and asoc.target_entity == c_ent.name:
                    owner_col = ""
                    if asoc.mapped_by:
                        for c_asoc in c_ent.associations:
                            if c_asoc.attr_name == asoc.mapped_by:
                                owner_col = c_asoc.join_column
                                break
                    if owner_col == pred_col or pred_col == f"{p_ent.table_name}_id":
                        return (
                            AssociationMatch(
                                parent_entity=p_ent.name,
                                attr_name=asoc.attr_name,
                                kind="OneToMany",
                                fetch=asoc.fetch,
                                fetch_is_default=asoc.fetch_is_default,
                                collection_kind=asoc.collection_kind,
                                target_entity=c_ent.name,
                                file=p_ent.file,
                                line=asoc.line,
                                java_type_display=_association_java_type(p_ent, asoc.attr_name, asoc),
                            ),
                            "NPLUS-001",
                            "",
                        )

            # Check @ManyToOne / owning @OneToOne on p_ent pointing to c_ent (where child selects c_ent by id)
            if pred_col == c_ent.id_column or pred_col == "id":
                for asoc in p_ent.associations:
                    if asoc.kind in ("ManyToOne", "OneToOne") and not asoc.mapped_by and asoc.target_entity == c_ent.name:
                        rule = "NPLUS-002" if (asoc.fetch == "EAGER" and asoc.fetch_is_default) else "NPLUS-003"
                        return (
                            AssociationMatch(
                                parent_entity=p_ent.name,
                                attr_name=asoc.attr_name,
                                kind=asoc.kind,
                                fetch=asoc.fetch,
                                fetch_is_default=asoc.fetch_is_default,
                                collection_kind="",
                                target_entity=c_ent.name,
                                file=p_ent.file,
                                line=asoc.line,
                                java_type_display=c_ent.name,
                            ),
                            rule,
                            "",
                        )

    # 2. Fallback: look directly on c_ent for a @ManyToOne matching pred_col (must match parent_table when known)
    if c_ent is not None:
        for asoc in c_ent.associations:
            if asoc.kind in ("ManyToOne", "OneToOne") and asoc.join_column == pred_col:
                target = repo_model.entity_by_name(asoc.target_entity)
                if target and (not parent_table or _table_bare(target.table_name) == _table_bare(parent_table)):
                    for p_asoc in target.associations:
                        if p_asoc.target_entity == c_ent.name and p_asoc.kind in ("OneToMany", "OneToOne"):
                            rid = "NPLUS-004" if p_asoc.kind == "OneToOne" else "NPLUS-001"
                            return (
                                AssociationMatch(
                                    parent_entity=target.name,
                                    attr_name=p_asoc.attr_name,
                                    kind=p_asoc.kind,
                                    fetch=p_asoc.fetch,
                                    fetch_is_default=p_asoc.fetch_is_default,
                                    collection_kind=p_asoc.collection_kind,
                                    target_entity=c_ent.name,
                                    file=target.file,
                                    line=p_asoc.line,
                                    java_type_display=_association_java_type(target, p_asoc.attr_name, p_asoc),
                                ),
                                rid,
                                "",
                            )

    return None, ("NPLUS-002" if pred_col == "id" else "NPLUS-001"), f"Could not resolve {child_table}.{pred_col} to an entity field"


def find_starting_repository_methods(
    parent_stmt: Optional[SqlStatement],
    repo_model: Optional[RepoModel],
) -> list[RepoMethodMatch]:
    """Match a parent SELECT statement to candidate Spring Data repository methods."""
    if parent_stmt is None or repo_model is None or not parent_stmt.norm.tables:
        return []
    ptbl = _table_bare(parent_stmt.norm.tables[0][0])
    p_ent = repo_model.entity_by_table(ptbl)
    if p_ent is None:
        return []

    pred_cols = {p.column.lower() for p in parent_stmt.norm.predicates if _table_bare(p.table or ptbl) == ptbl}
    comment = (parent_stmt.origin or parent_stmt.norm.origin_comment or "").lower()
    candidates: list[tuple[int, RepoMethodMatch]] = []

    for repo in repo_model.repositories:
        if repo.entity_name != p_ent.name:
            continue
        for m in repo.methods:
            score = 0
            reasons: list[str] = []
            # Skip methods that already fix the problem via EntityGraph or JOIN FETCH unless pagination warning
            if m.entity_graph_paths and "join" not in parent_stmt.norm.normal_form:
                continue
            if m.query_value and "join fetch" in m.query_value.lower() and "join" not in parent_stmt.norm.normal_form:
                continue

            if comment and m.query_value and m.query_value.lower()[:30] in comment:
                score += 50
                reasons.append("Hibernate SQL comment matches @Query")
            if m.has_pageable != parent_stmt.norm.is_paged:
                # A Pageable finder always adds LIMIT/OFFSET (fetch first) to its SQL, and an unpaged one never does.
                continue
            score += 20
            if m.has_pageable:
                reasons.append("paged")

            # Derived method predicate match (`findByStatus` -> `status`)
            m_lower = m.name.lower()
            matched_preds = [c for c in pred_cols if c.replace("_", "") in m_lower]
            if matched_preds:
                score += 25 * len(matched_preds)
                reasons.append(f"predicate ({', '.join(matched_preds)})")
            elif not pred_cols and not m.query_value and m_lower.startswith("findall"):
                score += 15
                reasons.append("unfiltered findAll")

            query_match = False
            if m.query_value and not m.native_query:
                ql = m.query_value.lower()
                if pred_cols and all(c.replace("_", "") in ql or c in ql for c in pred_cols):
                    score += 15
                    query_match = True
                    reasons.append("@Query predicate match")

            # Paging alone is not evidence: a derived finder must name the filtered columns
            # (`findByOrderNumber` cannot have produced `where status = ?`), and every match needs one real signal.
            has_signal = bool(matched_preds) or query_match or "comment matches" in " ".join(reasons) or (
                "unfiltered findAll" in reasons
            )
            if not m.query_value and "by" in m_lower and pred_cols and not matched_preds:
                continue
            if score > 0 and has_signal:
                candidates.append(
                    (
                        score,
                        RepoMethodMatch(
                            repo_name=repo.name,
                            method_name=f"{m.name}({m.params})",
                            file=repo.file,
                            line=m.line,
                            is_paged=m.has_pageable,
                            reason="; ".join(reasons) or "entity match",
                        ),
                    )
                )

        # Fallback: inherited JpaRepository.findAll() if no explicit method scored
        if not candidates and not pred_cols:
            candidates.append(
                (
                    5,
                    RepoMethodMatch(
                        repo_name=repo.name,
                        method_name="findAll(Pageable)" if parent_stmt.norm.is_paged else "findAll()",
                        file=repo.file,
                        line=repo.line,
                        is_paged=parent_stmt.norm.is_paged,
                        reason="inherited JpaRepository method (no WHERE predicate)",
                    ),
                )
            )

    # Not a repository method: look for JPQL in the code (`em.createQuery("... from Order o where o.status = ...")`).
    if not candidates:
        pred_attrs = []
        for col in pred_cols:
            attr = next((a.name for a in p_ent.attributes if a.column_name.lower() == col), "")
            pred_attrs.append((attr or col.replace("_", "")).lower())
        for call_site in repo_model.jpa_calls:
            if call_site.kind not in ("EntityManager.createQuery", "@NamedQuery"):
                continue
            detail = call_site.detail.lower()
            if f"from {p_ent.name.lower()} " not in detail:
                continue
            if pred_attrs and not all(f".{a}" in detail for a in pred_attrs):
                continue
            candidates.append(
                (
                    10,
                    RepoMethodMatch(
                        repo_name=Path(call_site.file).stem,
                        method_name=call_site.kind.split(".")[-1].lstrip("@"),
                        file=call_site.file,
                        line=call_site.line,
                        is_paged=parent_stmt.norm.is_paged,
                        reason="JPQL in code matches the entity"
                        + (f" and predicate ({', '.join(sorted(pred_attrs))})" if pred_attrs else ""),
                    ),
                )
            )

    candidates.sort(key=lambda pair: -pair[0])
    return [m for _, m in candidates[:3]]


def _plausible_parent(
    candidate_parent: SqlStatement,
    child_table: str,
    pred_col: str,
    repo_model: Optional[RepoModel],
) -> bool:
    """Return True if candidate_parent's table plausibly owns or references child_table."""
    if not candidate_parent.norm.tables:
        return False
    ptbl = _table_bare(candidate_parent.norm.tables[0][0])
    if ptbl == child_table:
        return False

    if repo_model is not None:
        assoc, _, _ = _map_association(ptbl, child_table, pred_col, repo_model)
        if assoc is not None:
            return True

    # Structural fallback without repo_model
    if pred_col == f"{ptbl}_id" or pred_col.startswith(f"{ptbl}_"):
        return True
    if pred_col == "id":
        return True
    if child_table.startswith(f"{ptbl}_"):
        return True
    return False


def analyze_patterns(
    log_analysis: SqlLogAnalysis,
    repo_model: Optional[RepoModel] = None,
    *,
    min_repeats: int = 5,
    large_result: int = 1000,
) -> PatternAnalysis:
    """Detect N+1, batch-fetch mitigations, repeated identical queries, un-batched writes, and fetch warnings."""
    result = PatternAnalysis()

    # Log-level warnings
    for w in log_analysis.warnings_found:
        if "HHH000104" in w or "HHH90003004" in w:
            result.pagination_in_memory.append(w)
        if "MultipleBagFetchException" in w:
            result.multiple_bag_errors.append(w)

    # Code-level FETCH-001 check
    if repo_model is not None:
        for repo in repo_model.repositories:
            for m in repo.methods:
                if "FETCH-001" in m.risks:
                    tag = f"{repo.name}.{m.name} ({repo.file}:{m.line}) uses JOIN FETCH with Pageable"
                    if tag not in result.pagination_in_memory:
                        result.pagination_in_memory.append(tag)

    # Map Session Metrics blocks by thread/line for write-batching check
    metrics_blocks = list(log_analysis.statistics.session_blocks)

    for unit in log_analysis.grouping.units:
        stmts = unit.statements
        by_fp: dict[str, list[SqlStatement]] = defaultdict(list)
        for st in stmts:
            by_fp[st.norm.fingerprint].append(st)

        # 1. N+1 & Batch-fetch mitigation inside this unit
        unit_nplus: list[NPlusOnePattern] = []
        child_fps_claimed: set[str] = set()

        for fp, group in by_fp.items():
            sample = group[0]
            # Check batch-fetch mitigation first: IN (?+) executed >= 2 times
            btbl, bcol, max_bs = _batch_in_predicate(sample)
            if btbl and len(group) >= 2:
                first_ln = group[0].line_no
                parent_cand = None
                for prev in reversed(stmts):
                    if prev.line_no < first_ln and prev.norm.kind == "select" and not prev.norm.is_count_query:
                        if _plausible_parent(prev, btbl, bcol, repo_model):
                            parent_cand = prev
                            break
                ptbl = _table_bare(parent_cand.norm.tables[0][0]) if parent_cand and parent_cand.norm.tables else ""
                assoc, _, _ = _map_association(ptbl, btbl, bcol, repo_model)
                result.mitigated_batches.append(
                    MitigatedBatchFetch(
                        unit_id=unit.unit_id,
                        origin=unit.origin,
                        parent_stmt=parent_cand,
                        child_stmt=sample,
                        batch_executions=len(group),
                        max_batch_size=max_bs,
                        association=assoc,
                    )
                )
                continue

            ctbl, pcol, is_single = _single_parent_predicate(sample)
            if not is_single or len(group) < min_repeats:
                continue

            # Check binds
            bind_tuples = [_bind_tuple(s) for s in group if s.binds]
            distinct_binds = len(set(bind_tuples)) if bind_tuples else 0
            if bind_tuples and distinct_binds < max(2, min(min_repeats, len(group) // 2 + 1)):
                # Same binds repeated -> handled as QRY-001 repeated identical query, not N+1
                continue

            first_ln = group[0].line_no
            parent_cand = None
            for prev in reversed(stmts):
                if prev.line_no < first_ln and prev.norm.kind == "select" and not prev.norm.is_count_query and prev.norm.fingerprint != fp:
                    if _plausible_parent(prev, ctbl, pcol, repo_model):
                        parent_cand = prev
                        break

            # Fallback: any preceding non-count SELECT on a different table in the unit
            if parent_cand is None:
                for prev in reversed(stmts):
                    if prev.line_no < first_ln and prev.norm.kind == "select" and not prev.norm.is_count_query and prev.norm.tables:
                        if _table_bare(prev.norm.tables[0][0]) != ctbl:
                            parent_cand = prev
                            break

            if parent_cand is None:
                continue

            ptbl = _table_bare(parent_cand.norm.tables[0][0])
            assoc, rule_id, unmapped_reason = _map_association(ptbl, ctbl, pcol, repo_model)

            reasons: list[str] = []
            if bind_tuples:
                reasons.append(f"{distinct_binds} distinct bind values across {len(group)} executions")
            else:
                reasons.append(f"{len(group)} repeated single-key selects (no bind TRACE)")
            if assoc is not None:
                reasons.append(f"mapped to {assoc.parent_entity}.{assoc.attr_name} (@{assoc.kind})")
            reasons.append(f"unit boundary: {unit.boundary_kind} ({unit.confidence})")

            if bind_tuples and distinct_binds >= min_repeats and assoc is not None and unit.confidence == "high":
                conf = "high"
            elif bind_tuples and distinct_binds >= min_repeats and unit.confidence in ("high", "medium"):
                conf = "high" if repo_model is None else "medium"
            elif unit.confidence == "low" and not bind_tuples:
                conf = "low"
            else:
                conf = "medium"

            child_times = [s.duration_ms for s in group if s.duration_ms is not None]
            child_total = round(sum(child_times), 3) if child_times else None
            methods = find_starting_repository_methods(parent_cand, repo_model)

            kind_lbl = {
                "NPLUS-001": "Lazy collection loaded per row",
                "NPLUS-002": "To-one association loaded per row (EAGER default)",
                "NPLUS-003": "Lazy to-one proxy initialized in loop",
                "NPLUS-004": "Inverse @OneToOne(mappedBy) loaded per row",
                "NPLUS-005": "Element collection loaded per row",
            }.get(rule_id, "N+1 query pattern")

            unit_nplus.append(
                NPlusOnePattern(
                    rule_id=rule_id,
                    kind_label=kind_lbl,
                    unit_id=unit.unit_id,
                    thread=unit.thread,
                    origin=unit.origin,
                    parent_stmt=parent_cand,
                    child_stmt=sample,
                    child_count=len(group),
                    distinct_binds=distinct_binds,
                    unit_time_ms=unit.total_time_ms,
                    child_total_ms=child_total,
                    confidence=conf,
                    reasons=reasons,
                    association=assoc,
                    starting_methods=methods,
                    unmapped_reason=unmapped_reason,
                )
            )
            child_fps_claimed.add(fp)

        # Link two-level nested N+1 patterns into one tree (e.g., orders -> order_item -> product)
        by_child_fp = {p.child_stmt.norm.fingerprint: p for p in unit_nplus}
        nested_merged: set[str] = set()
        for pat in unit_nplus:
            if pat.parent_stmt and pat.parent_stmt.norm.fingerprint in by_child_fp:
                parent_pat = by_child_fp[pat.parent_stmt.norm.fingerprint]
                if parent_pat is not pat:
                    parent_pat.nested_children.append(pat)
                    parent_pat.rule_id = "NPLUS-006"
                    parent_pat.kind_label = "Nested N+1 (multi-level association traversal)"
                    nested_merged.add(pat.child_stmt.norm.fingerprint)

        for pat in unit_nplus:
            if pat.child_stmt.norm.fingerprint in nested_merged:
                continue
            # The same parent -> child pattern in several units is one problem: report it once, listing the units.
            key = (
                pat.rule_id,
                pat.parent_stmt.norm.fingerprint if pat.parent_stmt else "",
                pat.child_stmt.norm.fingerprint,
            )
            same = next(
                (
                    q for q in result.n_plus_one
                    if (q.rule_id, q.parent_stmt.norm.fingerprint if q.parent_stmt else "", q.child_stmt.norm.fingerprint) == key
                ),
                None,
            )
            if same is not None:
                same.also_in_units.append(pat.origin or pat.unit_id)
                continue
            result.n_plus_one.append(pat)

        # 2. Repeated identical queries (same fingerprint + same binds >= 3 times)
        for fp, group in by_fp.items():
            if len(group) < 3 or group[0].norm.kind != "select":
                continue
            bind_counts: Counter[tuple[Optional[str], ...]] = Counter()
            for s in group:
                if s.binds:
                    bind_counts[_bind_tuple(s)] += 1
            for bt, cnt in bind_counts.items():
                if cnt >= 3:
                    bind_str = ", ".join("null" if v is None else str(v) for v in bt)
                    result.repeated_queries.append(
                        RepeatedQueryFinding(
                            unit_id=unit.unit_id,
                            origin=unit.origin,
                            stmt=group[0],
                            repeat_count=cnt,
                            bind_summary=bind_str,
                        )
                    )

        # 3. Un-batched writes (>= 10 inserts or updates of same fingerprint with no batching evidence)
        unit_has_batch_metrics = any(
            mb.thread == unit.thread and mb.batches_executed > 0 and mb.line_no >= stmts[0].line_no and mb.line_no <= stmts[-1].line_no + 20
            for mb in metrics_blocks
        )
        for fp, group in by_fp.items():
            kind = group[0].norm.kind
            if kind not in ("insert", "update") or len(group) < 10:
                continue
            if any(s.is_batch for s in group) or unit_has_batch_metrics:
                continue
            tbl = _table_bare(group[0].norm.tables[0][0]) if group[0].norm.tables else ""
            ent = repo_model.entity_by_table(tbl) if (repo_model and tbl) else None
            id_strat = ent.id_strategy if ent else "UNKNOWN"
            ent_name = ent.name if ent else tbl

            if kind == "insert" and id_strat == "IDENTITY":
                result.unbatched_writes.append(
                    UnbatchedWriteFinding(
                        unit_id=unit.unit_id,
                        origin=unit.origin,
                        stmt=group[0],
                        write_count=len(group),
                        table_name=tbl,
                        entity_name=ent_name,
                        id_strategy=id_strat,
                        rule_id="QRY-005",
                        reason=f"{len(group)} individual inserts; {ent_name} uses GenerationType.IDENTITY which disables Hibernate JDBC insert batching",
                    )
                )
            else:
                # If repo explicitly sets jdbc.batch_size > 1 on a non-IDENTITY entity and we have no proxy/metrics batching evidence,
                # org.hibernate.SQL still prints N individual lines; note that!
                if repo_model and (repo_model.config.jdbc_batch_size or 0) > 1 and not any(
                    s.source in ("p6spy", "datasource_proxy") for s in group
                ):
                    continue
                result.unbatched_writes.append(
                    UnbatchedWriteFinding(
                        unit_id=unit.unit_id,
                        origin=unit.origin,
                        stmt=group[0],
                        write_count=len(group),
                        table_name=tbl,
                        entity_name=ent_name,
                        id_strategy=id_strat,
                        rule_id="QRY-004",
                        reason=f"{len(group)} un-batched {kind}s into {tbl} in one unit (hibernate.jdbc.batch_size unset or 0 JDBC batches observed)",
                    )
                )

        # 4. Spring Data count queries alongside a paged query
        has_paged = any(s.norm.is_paged for s in stmts)
        if has_paged:
            cnt_stmts = [s for s in stmts if s.norm.is_count_query]
            if cnt_stmts:
                result.count_queries.append((unit.unit_id, cnt_stmts[0], len(cnt_stmts)))

    # 5. Large results & large IN-lists across all active statements
    seen_large_fp: set[str] = set()
    seen_in_fp: set[str] = set()
    for st in log_analysis.active_statements:
        if not st.norm.is_paged and st.row_count is not None and st.row_count > large_result:
            if st.norm.fingerprint not in seen_large_fp:
                seen_large_fp.add(st.norm.fingerprint)
                result.large_results.append((st, st.row_count))
        if st.norm.in_list_arities and max(st.norm.in_list_arities) >= 100:
            if st.norm.fingerprint not in seen_in_fp:
                seen_in_fp.add(st.norm.fingerprint)
                result.large_in_lists.append((st, max(st.norm.in_list_arities)))

    result.unbatched_writes.sort(key=lambda w: (0 if w.rule_id == "QRY-005" else 1, -w.write_count, w.table_name))
    return result
