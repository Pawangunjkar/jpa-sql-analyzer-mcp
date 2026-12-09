"""
Concrete JPA/Hibernate performance fix generator (code snippets, expected query counts,
and caveats tailored to pagination, bags, entity mappings, and migrations).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from jpa_sql_analyzer_mcp.entities import EntityInfo, RepoModel
from jpa_sql_analyzer_mcp.mapping_tools import _build_index_ddl
from jpa_sql_analyzer_mcp.migrations import SchemaIndexModel
from jpa_sql_analyzer_mcp.patterns import NPlusOnePattern, PatternAnalysis, UnbatchedWriteFinding
from jpa_sql_analyzer_mcp.rules import IndexFinding


@dataclass
class FixRecommendation:
    fix_id: str
    rule_id: str
    title: str
    target_location: str
    code_lines: list[str]
    expected_count: str
    caveats: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _short_file(path_str: str) -> str:
    if not path_str:
        return ""
    return Path(path_str).name


def _parent_bag_count(entity: Optional[EntityInfo]) -> int:
    if entity is None:
        return 0
    return sum(
        1
        for a in entity.associations
        if a.kind in ("OneToMany", "ManyToMany", "ElementCollection") and a.collection_kind == "bag"
    )


def _parent_collection_count(entity: Optional[EntityInfo]) -> int:
    if entity is None:
        return 0
    return sum(
        1
        for a in entity.associations
        if a.kind in ("OneToMany", "ManyToMany", "ElementCollection")
    )


def _pascal(name: str) -> str:
    if not name:
        return "Association"
    return name[0].upper() + name[1:]


def _resolve_repo_method(repo_model: Optional[RepoModel], match) -> tuple[str, str, str]:
    """Return (bare_method_name, return_type, params) from RepoModel + RepoMethodMatch."""
    if match is None:
        return "findByCriteria", "", ""
    bare = match.method_name.split("(", 1)[0].strip() or match.method_name
    if repo_model is not None:
        for repo in repo_model.repositories:
            if repo.name == match.repo_name:
                for rm in repo.methods:
                    rm_bare = rm.name.split("(", 1)[0].strip()
                    if (rm.name == match.method_name or rm_bare == bare) and rm.line == match.line:
                        return rm_bare, rm.return_type, rm.params
                for rm in repo.methods:
                    rm_bare = rm.name.split("(", 1)[0].strip()
                    if rm.name == match.method_name or rm_bare == bare:
                        return rm_bare, rm.return_type, rm.params
    return bare, "", ""


def _is_jpql_site(match) -> bool:
    """The query starts in code (`em.createQuery` / `@NamedQuery`), not in a Spring Data repository method."""
    return bool(match and match.method_name in ("createQuery", "NamedQuery"))


def _jpql_fetch_graph_lines(match, repo_model: Optional[RepoModel], entity: str, paths: list[str]) -> list[str]:
    """Fetch-graph hint for a JPQL query in code: keeps the query (and its WHERE clause) exactly as it is."""
    boot = (repo_model.config.spring_boot_version if repo_model else "") or ""
    hint_ns = "javax" if boot.startswith(("1.", "2.")) else "jakarta"
    snippet = ""
    if repo_model is not None:
        try:
            src_lines = (Path(repo_model.repo_root) / match.file).read_text(encoding="utf-8", errors="replace").splitlines()
            snippet = src_lines[match.line - 1].strip() if 0 < match.line <= len(src_lines) else ""
        except OSError:
            snippet = ""
    lines = [f"{_short_file(match.file)}:{match.line} (JPQL in code, not a repository method)"]
    if snippet:
        lines.append(f"  {snippet}")
    lines.append(f"+ EntityGraph<{entity}> graph = em.createEntityGraph({entity}.class);")
    nested = {pth.split(".", 1)[0] for pth in paths if "." in pth}
    for pth in paths:
        if "." in pth:
            head, tail = pth.split(".", 1)
            lines.append(f'+ graph.addSubgraph("{head}").addAttributeNodes("{tail}");')
        elif pth not in nested:
            lines.append(f'+ graph.addAttributeNodes("{pth}");')
    lines.append(f'+ // on the same query: .setHint("{hint_ns}.persistence.fetchgraph", graph)')
    return lines


def generate_nplus_fix(
    pattern: NPlusOnePattern,
    repo_model: Optional[RepoModel] = None,
    *,
    unit_is_read_only: bool = True,
) -> FixRecommendation:
    """Generate a tailored JPA fix for an N+1 pattern, respecting pagination and bag rules."""
    assoc = pattern.association
    method = pattern.starting_methods[0] if pattern.starting_methods else None
    parent_entity_name = assoc.parent_entity if assoc else "Parent"
    attr_name = assoc.attr_name if assoc else "items"
    parent_ent = repo_model.entity_by_name(parent_entity_name) if repo_model and assoc else None
    bag_count = _parent_bag_count(parent_ent)
    col_count = _parent_collection_count(parent_ent)

    resolved_name, resolved_ret, method_params = _resolve_repo_method(repo_model, method)
    is_paged = bool(
        (method and (method.is_paged or "Page<" in resolved_ret or "Slice<" in resolved_ret))
        or (pattern.parent_stmt and pattern.parent_stmt.norm.is_paged)
    )

    entity_loc = f"{_short_file(assoc.file)}:{assoc.line}" if assoc else "<Entity>.java"
    repo_loc = f"{_short_file(method.file)}:{method.line}" if method else f"{parent_entity_name}Repository.java"
    method_name = resolved_name
    method_ret = resolved_ret or f"List<{parent_entity_name}>"
    n_parents = max(1, pattern.child_count)

    # Check if inverse one-to-one (NPLUS-004)
    if pattern.rule_id == "NPLUS-004":
        target_name = assoc.target_entity if assoc else "Profile"
        code = [
            f"Option A (shared primary key with @MapsId on {target_name}, making inverse side lazy-capable):",
            f"  // In {target_name}.java",
            "  @Id",
            "  private Long id;",
            "  @OneToOne(fetch = FetchType.LAZY) @MapsId",
            f"  private {parent_entity_name} {parent_entity_name.lower()};",
            "",
            "Option B (query owning side directly or enable Hibernate bytecode enhancement):",
            f"  // Maven: hibernate-enhance-maven-plugin + @LazyToOne(LazyToOneOption.NO_PROXY) on {entity_loc}",
        ]
        return FixRecommendation(
            fix_id="FIX-INVERSE-ONE-TO-ONE",
            rule_id="NPLUS-004",
            title=f"Avoid implicit eager load on inverse @OneToOne(mappedBy) ({parent_entity_name}.{attr_name})",
            target_location=entity_loc,
            code_lines=code,
            expected_count=f"1 query (or 0 extra selects when unread) instead of {pattern.total_selects_display}",
            caveats=[
                "Without bytecode enhancement, Hibernate ignores fetch=LAZY on the non-owning (mappedBy) @OneToOne side (Hibernate 5 & 6) because it must check whether a child row exists before creating a null vs proxy.",
            ],
        )

    # Check to-one EAGER default (NPLUS-002)
    if pattern.rule_id == "NPLUS-002":
        annot = f"@{assoc.kind}" if assoc else "@ManyToOne"
        code = [
            f"{entity_loc}",
            f"  {annot}",
            f"+ {annot}(fetch = FetchType.LAZY)",
            f"  private {assoc.target_entity if assoc else 'Target'} {attr_name};",
            "",
            f"// Where {attr_name} IS needed, fetch explicitly on {repo_loc}:",
        ] + (
            _jpql_fetch_graph_lines(method, repo_model, parent_entity_name, [attr_name])
            if _is_jpql_site(method)
            else [
                f'+ @EntityGraph(attributePaths = {{"{attr_name}"}})',
                f"  {method_ret} {method_name}({method_params});",
            ]
        )
        caveats = [
            "Any code path outside a @Transactional boundary that previously relied on the EAGER load will throw LazyInitializationException once open-in-view=false.",
        ]
        if is_paged:
            caveats.append("Because the parent query is paged, @EntityGraph on a @ManyToOne/@OneToOne IS safe (does not multiply rows), whereas collection JOIN FETCH would paginate in memory (FETCH-001).")
        return FixRecommendation(
            fix_id="FIX-NPLUS-TO-ONE-EAGER",
            rule_id="NPLUS-002",
            title=f"Switch {parent_entity_name}.{attr_name} from EAGER default to LAZY and fetch on demand",
            target_location=entity_loc,
            code_lines=code,
            expected_count=f"1 join select (was {pattern.total_selects_display})",
            caveats=caveats,
        )

    # Check nested N+1 (NPLUS-006)
    if pattern.rule_id == "NPLUS-006" and pattern.nested_children:
        c1 = pattern.nested_children[0]
        attr2 = c1.association.attr_name if c1.association else "child"
        path1 = attr_name
        path2 = f"{attr_name}.{attr2}"
        if is_paged:
            batches_1 = max(1, math.ceil(n_parents / 50))
            batches_2 = max(1, math.ceil(max(1, c1.child_count) / 50))
            code = [
                "The outer query is paged, so JOIN FETCH would page in memory (FETCH-001). Use batch fetching:",
                "  application.properties:",
                "+ spring.jpa.properties.hibernate.default_batch_fetch_size=50",
                "  or use two queries (page of IDs, then @EntityGraph on IN list):",
                f'+ @EntityGraph(attributePaths = {{"{path1}", "{path2}"}})',
                f"  List<{parent_entity_name}> findAllWithDetailsByIdIn(Collection<Long> ids);",
            ]
            exp = f"1 + {batches_1} + {batches_2} selects with batch size 50 (or 2 queries with ID pagination) — was {pattern.total_selects_display}"
        else:
            if _is_jpql_site(method):
                code = _jpql_fetch_graph_lines(method, repo_model, parent_entity_name, [path1, path2])
            else:
                code = [
                    f"{repo_loc}",
                    f'+ @EntityGraph(attributePaths = {{"{path1}", "{path2}"}})',
                    f"  {method_ret} {method_name}({method_params});",
                ]
            exp = f"1 select (was {pattern.total_selects_display})"
        caveats = [
            "Ensure second-hop to-one associations are FetchType.LAZY so other callers do not pay for unused joins.",
        ]
        path_is_bag = bool(assoc and assoc.kind in ("OneToMany", "ManyToMany", "ElementCollection"))
        if bag_count >= 2 and path_is_bag:
            caveats.append(
                f"FETCH-002: {parent_entity_name} has {bag_count} lazy List/Collection bags — fetching >1 bag throws MultipleBagFetchException; keep <=1 bag in the EntityGraph or switch collections to Set."
            )
        return FixRecommendation(
            fix_id="FIX-NESTED-NPLUS",
            rule_id="NPLUS-006",
            title=f"Eliminate nested N+1 ({parent_entity_name} -> {path1} -> {attr2})",
            target_location=repo_loc if not is_paged else entity_loc,
            code_lines=code,
            expected_count=exp,
            caveats=caveats,
        )

    # Paged collection N+1 -> NEVER suggest JOIN FETCH!
    is_collection = (assoc is None) or (assoc.kind in ("OneToMany", "ManyToMany", "ElementCollection"))
    if is_paged and is_collection:
        batches = max(1, math.ceil(n_parents / 50))
        field_decl = (
            f"private {assoc.java_type_display} {attr_name};"
            if assoc
            else f"private List<Object> {attr_name};"
        )
        entity_assoc = (
            next((ea for ea in parent_ent.associations if ea.attr_name == attr_name), None)
            if parent_ent and assoc
            else None
        )
        mapped_by_val = entity_assoc.mapped_by if entity_assoc else ""
        annot_line = f"@OneToMany" if not assoc else (
            f"@{assoc.kind}(mappedBy = \"{mapped_by_val}\")" if mapped_by_val else f"@{assoc.kind}"
        )
        code = [
            f"The query is paged, so JOIN FETCH would page in memory (FETCH-001). Use batch fetching:",
            f"  {entity_loc}",
            f"    {annot_line}",
            f"  + @BatchSize(size = 50)",
            f"    {field_decl}",
            "  or application.properties:",
            "  + spring.jpa.properties.hibernate.default_batch_fetch_size=50",
            "",
            "  Alternative (two-query pattern when you want exact 2 queries instead of IN batches):",
            f"    1) Page<Long> findIds(Pageable pageable); // IDs only",
            f"    2) @EntityGraph(attributePaths = {{\"{attr_name}\"}})",
            f"       List<{parent_entity_name}> findWith{_pascal(attr_name)}ByIdIn(Collection<Long> ids);",
        ]
        caveats = [
            "JOIN FETCH + Pageable loads all rows into JVM memory and triggers HHH000104 (Hibernate 5) / HHH90003004 (Hibernate 6); batch fetching avoids in-memory pagination.",
            "Set spring.jpa.properties.hibernate.query.in_clause_parameter_padding=true if IN-list padding helps SQL plan cache reuse.",
        ]
        return FixRecommendation(
            fix_id="FIX-PAGED-COLLECTION",
            rule_id=pattern.rule_id,
            title=f"Batch-fetch paged collection {parent_entity_name}.{attr_name} (never JOIN FETCH)",
            target_location=entity_loc,
            code_lines=code,
            expected_count=f"1 + {batches} selects for {n_parents} parent rows with batch size 50 (was {pattern.total_selects_display})",
            caveats=caveats,
        )

    # Unpaged collection or to-one lazy proxy N+1 -> EntityGraph or JOIN FETCH (+ DTO hint)
    if _is_jpql_site(method):
        code = _jpql_fetch_graph_lines(method, repo_model, parent_entity_name, [attr_name])
    else:
        code = [
            f"{repo_loc}",
            f'+ @EntityGraph(attributePaths = {{"{attr_name}"}})',
            f"  {method_ret} {method_name}({method_params});",
            "",
            "  or explicit JPQL JOIN FETCH (keep the method's own WHERE conditions):",
            f'+ @Query("select distinct o from {parent_entity_name} o left join fetch o.{attr_name} where /* same conditions as {method_name} */")',
            f"  {method_ret} {method_name}With{_pascal(attr_name)}({method_params});",
        ]
    if unit_is_read_only and is_collection:
        code.extend([
            "",
            "  or for read-only list screens, use a Spring Data interface projection:",
            f"  public interface {parent_entity_name}Summary {{ Long getId(); /* only needed columns */ }}",
        ])

    caveats: list[str] = []
    if bag_count >= 2:
        caveats.append(
            f"FETCH-002 (multiple bags): {parent_entity_name} declares {bag_count} List/Collection associations. "
            "Do NOT fetch more than one bag in the same query (MultipleBagFetchException); use Set, fetch the second bag in a separate query, or use @BatchSize."
        )
    if col_count >= 2:
        caveats.append(
            f"FETCH-003: Fetching {col_count} collections in one SQL query causes a Cartesian row explosion even with Set — keep collection fetches to one per query."
        )
    if method and "Page<" in method_ret:
        caveats.append(
            "If switching a @Query to JOIN FETCH on a Page<...> method, provide an explicit `countQuery` without JOIN FETCH (otherwise Hibernate fails parsing the count query)."
        )
    if not caveats:
        caveats.append("Unpaged query only: never add Pageable together with collection JOIN FETCH (FETCH-001).")

    return FixRecommendation(
        fix_id="FIX-NPLUS-COLLECTION" if is_collection else "FIX-NPLUS-TO-ONE-LAZY",
        rule_id=pattern.rule_id,
        title=f"Fetch {parent_entity_name}.{attr_name} with @EntityGraph or JOIN FETCH",
        target_location=repo_loc,
        code_lines=code,
        expected_count=f"1 select (was {pattern.total_selects_display})",
        caveats=caveats,
    )


def generate_unbatched_write_fix(
    finding: UnbatchedWriteFinding,
    repo_model: Optional[RepoModel] = None,
) -> FixRecommendation:
    """Generate JDBC batching and IDENTITY->SEQUENCE fixes for un-batched writes."""
    code = [
        "application.properties:",
        "+ spring.jpa.properties.hibernate.jdbc.batch_size=50",
        "+ spring.jpa.properties.hibernate.order_inserts=true",
        "+ spring.jpa.properties.hibernate.order_updates=true",
    ]
    caveats = [
        "All inserts/updates of the same entity must run in one transaction without per-row flush() calls.",
    ]
    loc = "application.properties"
    if finding.rule_id == "QRY-005" or finding.id_strategy.upper() == "IDENTITY":
        ent = repo_model.entity_by_name(finding.entity_name) if repo_model and finding.entity_name else None
        ent_loc = f"{_short_file(ent.file)}:{ent.line}" if ent else f"{finding.entity_name or 'Entity'}.java"
        tbl = finding.table_name or "table_name"
        code.extend([
            "",
            f"// {ent_loc} — GenerationType.IDENTITY disables JDBC insert batching in Hibernate:",
            "  @Id",
            "- @GeneratedValue(strategy = GenerationType.IDENTITY)",
            f'+ @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "{tbl}_seq_gen")',
            f'+ @SequenceGenerator(name = "{tbl}_seq_gen", sequenceName = "{tbl}_seq", allocationSize = 50)',
        ])
        caveats.extend([
            "Switching IDENTITY -> SEQUENCE requires a DB schema migration creating the sequence aligned with MAX(id) + 1 (not supported identically on MySQL < MariaDB 10.3; PostgreSQL/Oracle/SQL Server support sequences).",
            "Do not use TableGenerator under high concurrency.",
        ])
        loc = ent_loc

    batch_calls = max(1, math.ceil(finding.write_count / 50))
    return FixRecommendation(
        fix_id="FIX-BATCH-WRITES",
        rule_id=finding.rule_id,
        title=f"Enable JDBC batching ({finding.write_count} un-batched {finding.stmt.norm.kind.upper()}s on {finding.table_name})",
        target_location=loc,
        code_lines=code,
        expected_count=f"{batch_calls} JDBC batch round-trips (batch_size=50) instead of {finding.write_count} individual round-trips",
        caveats=caveats,
    )


def generate_index_fix(
    idx_finding: IndexFinding,
    schema_model: Optional[SchemaIndexModel],
    dialect: str,
) -> FixRecommendation:
    """Generate migration-ready CREATE INDEX DDL (and next Flyway filename / Liquibase snippet)."""
    eff_dialect = dialect or "postgresql"
    ddl = idx_finding.suggested_ddl
    mig_hint = idx_finding.migration_hint
    if not ddl and schema_model is not None and idx_finding.rule_id in ("IDX-001", "IDX-002", "IDX-005"):
        ddl, mig_hint = _build_index_ddl(idx_finding.table, list(idx_finding.columns), eff_dialect, schema_model)

    code_lines: list[str] = []
    if mig_hint:
        code_lines.append(mig_hint)
    elif ddl:
        code_lines.append(ddl)
    elif idx_finding.rule_id == "IDX-003":
        col = idx_finding.columns[0] if idx_finding.columns else "col"
        code_lines.extend([
            f"// {idx_finding.table}.{col}: leading '%' defeats standard B-tree indexes.",
            f"-- PostgreSQL option: pg_trgm GIN index for substring LIKE '%term%':",
            f"CREATE EXTENSION IF NOT EXISTS pg_trgm;",
            f"CREATE INDEX idx_{idx_finding.table}_{col}_trgm ON {idx_finding.table} USING gin ({col} gin_trgm_ops);",
        ])
    elif idx_finding.rule_id == "IDX-004":
        col = idx_finding.columns[0] if idx_finding.columns else "col"
        code_lines.extend([
            f"-- Expression index matching the predicate function (e.g. lower({col})):",
            f"CREATE INDEX idx_{idx_finding.table}_lower_{col} ON {idx_finding.table} (lower({col}));",
        ])

    caveats: list[str] = []
    if eff_dialect == "postgresql" and "CONCURRENTLY" in "\n".join(code_lines):
        caveats.append(
            "CREATE INDEX CONCURRENTLY cannot run inside a transaction block; in Flyway place it in its own migration file with `-- flyway:executeInTransaction=false`."
        )
    caveats.append("Verify selectivity with EXPLAIN via db-mcp; never execute DDL through db_execute (apply through Flyway/Liquibase migrations).")

    return FixRecommendation(
        fix_id="FIX-CREATE-INDEX",
        rule_id=idx_finding.rule_id,
        title=f"Index {idx_finding.table} ({', '.join(idx_finding.columns)})",
        target_location=f"{idx_finding.table}.{'.'.join(idx_finding.columns)}",
        code_lines=code_lines,
        expected_count="Turns table scan into index lookup (verify via jpa_explain_request -> db_query -> jpa_analyze_plan)",
        caveats=caveats,
    )


def generate_fixes_for_analysis(
    patterns: PatternAnalysis,
    repo_model: Optional[RepoModel] = None,
    schema_model: Optional[SchemaIndexModel] = None,
    index_findings: Optional[list[IndexFinding]] = None,
    *,
    dialect: str = "postgresql",
    target_pattern: str = "",
) -> list[FixRecommendation]:
    """Generate top concrete FixRecommendations, optionally filtered by rule id or fingerprint."""
    fixes: list[FixRecommendation] = []
    flt = (target_pattern or "").strip().lower()

    for p in patterns.n_plus_one:
        fp = p.child_stmt.norm.fingerprint.lower()
        pfp = p.parent_stmt.norm.fingerprint.lower() if p.parent_stmt else ""
        if flt and flt not in (p.rule_id.lower(),) and not fp.startswith(flt) and not pfp.startswith(flt):
            continue
        fixes.append(generate_nplus_fix(p, repo_model))

    for w in patterns.unbatched_writes:
        wfp = w.stmt.norm.fingerprint.lower()
        if flt and flt != w.rule_id.lower() and not wfp.startswith(flt):
            continue
        fixes.append(generate_unbatched_write_fix(w, repo_model))

    for rq in patterns.repeated_queries:
        rfp = rq.stmt.norm.fingerprint.lower()
        if flt and flt != "qry-001" and not rfp.startswith(flt):
            continue
        fixes.append(
            FixRecommendation(
                fix_id="FIX-REPEATED-QUERY",
                rule_id="QRY-001",
                title=f"Hoist repeated identical query ({rq.repeat_count}x in {rq.origin or rq.unit_id})",
                target_location=rq.origin or rq.unit_id,
                code_lines=[
                    "// Load once before the loop instead of calling the repository inside the loop:",
                    "var cachedValue = repository.find...(...); // reuse across iterations",
                    "// Or prefetch a Set<ID> with repository.findAllById(ids)",
                ],
                expected_count=f"1 select instead of {rq.repeat_count} identical selects in one unit of work",
                caveats=[
                    "Do NOT turn on Hibernate second-level cache (@Cacheable) blindly: reserve L2 cache strictly for low-churn reference tables, as transactional entities risk stale reads and cache invalidation overhead.",
                ],
            )
        )

    if patterns.count_queries and (not flt or flt in ("qry-006", "fix-count-slice")):
        _uid, cst, cnt = patterns.count_queries[0]
        tbl = cst.norm.tables[0][0] if cst.norm.tables else "entity"
        fixes.append(
            FixRecommendation(
                fix_id="FIX-COUNT-SLICE",
                rule_id="QRY-006",
                title=f"Replace Page<...> with Slice<...> if total pages are not needed ({tbl})",
                target_location="Repository.java",
                code_lines=[
                    "- Page<Order> findByStatus(String status, Pageable pageable);",
                    "+ Slice<Order> findByStatus(String status, Pageable pageable);",
                ],
                expected_count=f"Eliminates {cnt} count(*) query(s) per paged endpoint call",
                caveats=["Use Slice only for infinite scroll / prev-next UIs that do not display totalPages / totalElements."],
            )
        )

    for idxf in index_findings or []:
        if flt and flt not in (idxf.rule_id.lower(), idxf.table.lower()):
            continue
        if idxf.rule_id in ("IDX-001", "IDX-002", "IDX-003", "IDX-004", "IDX-005"):
            fixes.append(generate_index_fix(idxf, schema_model, dialect))

    # Open-in-view recommendation when explicitly unset or enabled alongside N+1
    if repo_model and repo_model.config.open_in_view in (None, True) and (
        not flt or flt in ("cfg-001", "fix-osiv", "open-in-view")
    ):
        ctrl_hints = [
            f"{c.controller}.{c.method} -> {c.return_type} ({_short_file(c.file)}:{c.line})"
            for c in repo_model.controller_entity_returns[:5]
        ]
        caveats = [
            "Turning open-in-view=false exposes lazy reads executed in Jackson serialization or views as LazyInitializationException — fix fetch plans or return DTOs first.",
        ]
        if ctrl_hints:
            caveats.append("Controllers returning JPA entities directly: " + "; ".join(ctrl_hints))
        fixes.append(
            FixRecommendation(
                fix_id="FIX-OSIV",
                rule_id="CFG-001",
                title="Disable spring.jpa.open-in-view after fixing controller/view lazy access",
                target_location="application.properties",
                code_lines=["spring.jpa.open-in-view=false"],
                expected_count="Releases DB connections right after @Transactional service methods instead of holding connections across HTTP response serialization",
                caveats=caveats,
            )
        )

    seen_fixes: set[tuple[str, str, str]] = set()
    unique_fixes: list[FixRecommendation] = []
    for fx in fixes:
        k = (fx.rule_id, fx.fix_id, fx.target_location)
        if k not in seen_fixes:
            seen_fixes.add(k)
            unique_fixes.append(fx)
    return unique_fixes
