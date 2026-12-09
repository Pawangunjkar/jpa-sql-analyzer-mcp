"""
Mapping & index-checking MCP tools: jpa_scan_entities, jpa_map_query, jpa_check_indexes.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp.entities import EntityInfo, RepoModel, scan_repository
from jpa_sql_analyzer_mcp.evidence import load_evidence
from jpa_sql_analyzer_mcp.hints import call, clip, evidence_ref, plural
from jpa_sql_analyzer_mcp.migrations import KnownIndex, SchemaIndexModel, collect_schema_indexes
from jpa_sql_analyzer_mcp.naming import resolve_join_table_name, to_snake_case
from jpa_sql_analyzer_mcp.patterns import find_starting_repository_methods
from jpa_sql_analyzer_mcp.rules import IndexFinding, Signals, evaluate_rules
from jpa_sql_analyzer_mcp.safety import _guarded
from jpa_sql_analyzer_mcp.sqllog import SqlStatement, parse_sql_log
from jpa_sql_analyzer_mcp.sqlnorm import NormalizedSql, normalize_sql

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from jpa_sql_analyzer_mcp.context import JpaContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_PG_INDEXDEF_COLS_RE = re.compile(r"\(([^)]+)\)\s*$")


def _parse_db_indexes(raw_db_indexes: str) -> list[KnownIndex]:
    """Parse optional db-mcp JSON output (pg_indexes / information_schema.statistics / pragma_index_list)."""
    txt = (raw_db_indexes or "").strip()
    if not txt:
        return []

    rows: list[dict] = []
    try:
        parsed = json.loads(txt)
        if isinstance(parsed, dict) and isinstance(parsed.get("rows"), list):
            rows = [r for r in parsed["rows"] if isinstance(r, dict)]
        elif isinstance(parsed, list):
            rows = [r for r in parsed if isinstance(r, dict)]
    except ValueError:
        rows = []

    out: list[KnownIndex] = []
    if rows:
        # MySQL information_schema.statistics: group by (table_name, index_name) ordered by seq_in_index
        mysql_groups: dict[tuple[str, str], list[tuple[int, str, bool]]] = {}
        for r in rows:
            rl = {str(k).lower(): v for k, v in r.items()}
            if "indexdef" in rl and "tablename" in rl or ("indexdef" in rl and "indexname" in rl):
                idef = str(rl.get("indexdef", ""))
                iname = str(rl.get("indexname", "")).lower()
                tbl = str(rl.get("tablename", "")).lower()
                if not tbl:
                    tm = re.search(r"\bON\s+(?:[A-Za-z0-9_]+\.)?\"?([A-Za-z0-9_]+)\"?", idef, re.IGNORECASE)
                    tbl = tm.group(1).lower() if tm else ""
                cm = _PG_INDEXDEF_COLS_RE.search(idef)
                if tbl and cm:
                    cols = tuple(c.strip().strip('"').split()[0].lower() for c in cm.group(1).split(",") if c.strip())
                    if cols:
                        out.append(KnownIndex(iname or "db_idx", tbl, cols, "UNIQUE INDEX" in idef.upper(), "db-mcp", "db-mcp"))
            elif "column_name" in rl and "index_name" in rl:
                tbl = str(rl.get("table_name", "")).lower()
                iname = str(rl.get("index_name", "")).lower()
                seq = int(rl.get("seq_in_index", 1) or 1)
                col = str(rl.get("column_name", "")).lower()
                uniq = str(rl.get("non_unique", "1")) in ("0", "false", "False")
                mysql_groups.setdefault((tbl, iname), []).append((seq, col, uniq))
        for (tbl, iname), parts in mysql_groups.items():
            parts.sort(key=lambda x: x[0])
            cols = tuple(p[1] for p in parts if p[1])
            if cols:
                out.append(KnownIndex(iname, tbl or "unknown", cols, parts[0][2], "db-mcp", "db-mcp"))
    else:
        # Plain text fallback (`CREATE INDEX ... ON tbl (cols)`)
        for ln in txt.splitlines():
            m = re.search(r"INDEX\s+(\S+)\s+ON\s+(\S+)\s*\(([^)]+)\)", ln, re.IGNORECASE)
            if m:
                tbl = m.group(2).split(".")[-1].strip('"').lower()
                cols = tuple(c.strip().strip('"').lower() for c in m.group(3).split(",") if c.strip())
                if cols:
                    out.append(KnownIndex(m.group(1).lower(), tbl, cols, "UNIQUE" in ln.upper(), "db-mcp", "db-mcp"))
    return out


def _build_index_ddl(table: str, cols: list[str], dialect: str, schema_model: SchemaIndexModel, idx_name_hint: str = "", version: int = 0) -> tuple[str, str]:
    col_part = "_".join(cols)
    idx_name = idx_name_hint or f"idx_{table}_{col_part}"
    cols_sql = ", ".join(cols)
    if dialect == "postgresql":
        ddl = f"CREATE INDEX CONCURRENTLY {idx_name} ON {table} ({cols_sql});"
    else:
        ddl = f"CREATE INDEX {idx_name} ON {table} ({cols_sql});"

    if schema_model.migration_tool == "liquibase":
        col_xml = "\n".join(f'            <column name="{c}"/>' for c in cols)
        mig = (
            f'<changeSet id="add-{idx_name}" author="jpa-sql-analyzer">\n'
            f'    <createIndex indexName="{idx_name}" tableName="{table}">\n'
            f'{col_xml}\n'
            f'    </createIndex>\n'
            f'</changeSet>'
        )
    else:
        next_ver = version or schema_model.highest_flyway_version + 1
        fname = f"V{next_ver}__add_index_{table}_{col_part}.sql"
        if dialect == "postgresql":
            mig = f"{fname} (add `-- flyway:executeInTransaction=false` at top for CONCURRENTLY):\n      {ddl}"
        else:
            mig = f"{fname}:\n      {ddl}"
    return ddl, mig


def check_indexes_for_queries(
    repo_model: RepoModel,
    schema_model: SchemaIndexModel,
    queries: list[NormalizedSql],
    *,
    dialect: str = "",
    extra_db_indexes: Optional[list[KnownIndex]] = None,
) -> list[IndexFinding]:
    """Check FKs and query predicates/ORDER BY columns against entity, migration, and DB indexes."""
    # Merge extra_db_indexes into a copy view of indexes_by_table
    merged_by_table: dict[str, list[KnownIndex]] = {k: list(v) for k, v in schema_model.indexes_by_table.items()}
    for dix in extra_db_indexes or []:
        tbl = dix.table or ""
        if not tbl and len({q.tables[0][0].split(".")[-1] for q in queries if q.tables}) == 1:
            tbl = next(q.tables[0][0].split(".")[-1] for q in queries if q.tables)
        if tbl:
            merged_by_table.setdefault(tbl, []).append(dix)

    # Each suggested Flyway migration needs its own version (V3, V4, ...): Flyway refuses duplicates.
    _versions = iter(range(schema_model.highest_flyway_version + 1, schema_model.highest_flyway_version + 10_000))

    def _next_version() -> int:
        return next(_versions)

    merged_schema = SchemaIndexModel(
        indexes_by_table=merged_by_table,
        foreign_keys_by_table=schema_model.foreign_keys_by_table,
        highest_flyway_version=schema_model.highest_flyway_version,
        migration_tool=schema_model.migration_tool,
        migration_files=schema_model.migration_files,
    )

    findings: list[IndexFinding] = []
    seen_keys: set[tuple[str, str, tuple[str, ...]]] = set()
    eff_dialect = dialect or repo_model.config.dialect or "postgresql"

    def _add(f: IndexFinding) -> None:
        key = (f.rule_id, f.table, f.columns)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    # 1. IDX-001: Unindexed FK columns (skip MySQL/InnoDB which auto-indexes FKs)
    if eff_dialect not in ("mysql", "mariadb"):
        # Prioritize tables actually touched by queries if queries are supplied, else all tables
        touched_tables = {
            t[0].lower().split(".")[-1]
            for q in queries
            for t in q.tables
        }
        for tbl, fk_list in sorted(merged_schema.foreign_keys_by_table.items()):
            if touched_tables and tbl not in touched_tables:
                continue
            for fk in fk_list:
                if merged_schema.covers_columns(tbl, [fk.column]) is None:
                    ddl, mig = _build_index_ddl(tbl, [fk.column], eff_dialect, merged_schema, version=_next_version())
                    _add(
                        IndexFinding(
                            rule_id="IDX-001",
                            severity="high",
                            table=tbl,
                            columns=(fk.column,),
                            reason=f"no index in migrations/entities ({fk.location} defines FK to {fk.ref_table}.{fk.ref_column} only)",
                            suggested_ddl=ddl,
                            migration_hint=mig,
                        )
                    )

    # 2. Query-level checks: IDX-002, IDX-003, IDX-004, IDX-005
    for q in queries:
        if q.kind != "select" or q.is_noise or not q.tables:
            continue
        tbl_default = q.tables[0][0].lower().split(".")[-1]

        # Group equality/IN columns per table
        eq_cols_by_table: dict[str, list[str]] = {}
        for pred in q.predicates:
            ptbl = (pred.table or tbl_default).lower().split(".")[-1]
            if pred.op == "like" and pred.has_leading_wildcard:
                _add(
                    IndexFinding(
                        rule_id="IDX-003",
                        severity="medium",
                        table=ptbl,
                        columns=(pred.column,),
                        reason=f"leading-wildcard LIKE on {ptbl}.{pred.column} cannot use a B-tree index",
                    )
                )
            elif pred.op == "func":
                _add(
                    IndexFinding(
                        rule_id="IDX-004",
                        severity="medium",
                        table=ptbl,
                        columns=(pred.column,),
                        reason=f"function {pred.function_name}({pred.column}) bypasses plain B-tree index on {ptbl}.{pred.column}",
                        suggested_ddl=f"CREATE INDEX idx_{ptbl}_{pred.function_name}_{pred.column} ON {ptbl} ({pred.function_name}({pred.column}));",
                    )
                )
            elif pred.op in ("=", "in"):
                eq_cols_by_table.setdefault(ptbl, [])
                if pred.column not in eq_cols_by_table[ptbl]:
                    eq_cols_by_table[ptbl].append(pred.column)

        for ptbl, eq_cols in eq_cols_by_table.items():
            # Skip if already reported as IDX-001 on single FK col
            if len(eq_cols) == 1 and ("IDX-001", ptbl, (eq_cols[0],)) in seen_keys:
                continue
            cov = merged_schema.covers_any_prefix_for_set(ptbl, eq_cols)
            if cov is None:
                ddl, mig = _build_index_ddl(ptbl, eq_cols, eff_dialect, merged_schema, version=_next_version())
                _add(
                    IndexFinding(
                        rule_id="IDX-002",
                        severity="high",
                        table=ptbl,
                        columns=tuple(eq_cols),
                        reason=f"equality predicate ({', '.join(eq_cols)}) has no index starting with those columns (leftmost-prefix rule)",
                        suggested_ddl=ddl,
                        migration_hint=mig,
                    )
                )
            elif len(eq_cols) > 1 and not all(c in cov.columns[: len(eq_cols)] for c in eq_cols):
                # Partial prefix match only
                ddl, mig = _build_index_ddl(ptbl, eq_cols, eff_dialect, merged_schema, version=_next_version())
                _add(
                    IndexFinding(
                        rule_id="IDX-002",
                        severity="medium",
                        table=ptbl,
                        columns=tuple(eq_cols),
                        reason=f"existing index {cov.name}({', '.join(cov.columns)}) only covers a subset of ({', '.join(eq_cols)})",
                        suggested_ddl=ddl,
                        migration_hint=mig,
                    )
                )

        # IDX-005: ORDER BY ... LIMIT without supporting index
        if q.is_paged and q.order_by:
            ob_tbl = (q.order_by[0][0] or tbl_default).lower().split(".")[-1]
            ob_cols = [c for _, c, _ in q.order_by]
            eq_for_tbl = eq_cols_by_table.get(ob_tbl, [])
            want_cols = eq_for_tbl + [c for c in ob_cols if c not in eq_for_tbl]
            if merged_schema.covers_columns(ob_tbl, want_cols) is None:
                ddl, mig = _build_index_ddl(ob_tbl, want_cols, eff_dialect, merged_schema, version=_next_version())
                _add(
                    IndexFinding(
                        rule_id="IDX-005",
                        severity="medium",
                        table=ob_tbl,
                        columns=tuple(want_cols),
                        reason=f"paged ORDER BY {', '.join(ob_cols)} has no index covering ({', '.join(want_cols)})",
                        suggested_ddl=ddl,
                        migration_hint=mig,
                    )
                )

    return findings


def _format_entity_details(ent: EntityInfo) -> list[str]:
    lines = [
        f"  • {ent.name} -> table `{ent.table_name}` ({ent.file}:{ent.line}) "
        f"[id={ent.id_strategy}, access={ent.access_type}]"
    ]
    if ent.lombok_unsafe_lazy:
        lines.append(
            f"    ⚠️ FETCH-005: Lombok {', '.join('@' + l for l in ent.lombok_annotations)} may touch lazy associations"
        )
    if ent.table_indexes:
        idx_str = ", ".join(f"{ix.name or 'idx'}({', '.join(ix.columns)})" for ix in ent.table_indexes)
        lines.append(f"    @Table indexes: {idx_str}")
    for asoc in ent.associations:
        def_str = " (default)" if asoc.fetch_is_default else ""
        bag_str = f" [{asoc.collection_kind}]" if asoc.collection_kind else ""
        bs_str = f" @BatchSize({asoc.batch_size})" if asoc.batch_size else ""
        jc_str = f" fk={asoc.join_column}" if asoc.join_column else (f" mappedBy={asoc.mapped_by}" if asoc.mapped_by else "")
        eager_warn = " ⚠️ FETCH-004" if (asoc.kind in ("ManyToOne", "OneToOne") and asoc.fetch == "EAGER" and asoc.fetch_is_default) else ""
        lines.append(
            f"    - {asoc.attr_name}: @{asoc.kind}{bag_str} -> {asoc.target_entity}  "
            f"fetch={asoc.fetch}{def_str}{jc_str}{bs_str}  ({ent.file}:{asoc.line}){eager_warn}"
        )
    return lines


def register_mapping_tools(mcp: "FastMCP", ctx: "JpaContext") -> None:
    """Register entity scanning, query-to-code mapping, and index-checking MCP tools."""

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_scan_entities(repo_path: str, entity: str = "") -> str:
        """Scan JPA entities, associations (explicit/default fetch, bags vs sets), Spring Data repositories, and JPA configuration.

        Args:
            repo_path: Repository folder inside JPA_ALLOWED_ROOTS.
            entity: Optional entity class or table name filter.
        """
        def _work() -> str:
            model = scan_repository(repo_path, ctx)
            cfg = model.config
            ef = entity.strip().lower()

            ents = [
                e
                for e in model.entities
                if not ef or ef in e.name.lower() or ef in e.table_name.lower()
            ]

            lines = [
                f"🗂️ Entity & repository scan — {model.repo_root} "
                f"({plural(len(model.entities), 'entity', 'entities')}, {plural(len(model.repositories), 'repository', 'repositories')})"
            ]
            if model.warnings:
                for w in model.warnings:
                    lines.append(f"  ⚠️ {w}")

            lines.append("")
            lines.append("Configuration:")
            lines.append(
                f"  • Spring Boot: {cfg.spring_boot_version or 'unknown'}  |  Hibernate: {cfg.hibernate_version or 'unknown'}  |  "
                f"dialect: {cfg.dialect or 'auto/unset'}"
            )
            osiv_txt = "unset (Spring Boot default: true ⚠️)" if cfg.open_in_view is None else str(cfg.open_in_view).lower()
            lines.append(f"  • open-in-view: {osiv_txt}")
            lines.append(
                f"  • default_batch_fetch_size: {cfg.default_batch_fetch_size if cfg.default_batch_fetch_size is not None else 'unset'}  |  "
                f"jdbc.batch_size: {cfg.jdbc_batch_size if cfg.jdbc_batch_size is not None else 'unset'}  |  "
                f"order_inserts: {cfg.order_inserts if cfg.order_inserts is not None else 'unset'}  |  "
                f"order_updates: {cfg.order_updates if cfg.order_updates is not None else 'unset'}"
            )
            lines.append(
                f"  • physical_naming_strategy: {cfg.physical_naming_strategy or f'default ({cfg.naming_mode})'}"
            )

            lines.append("")
            lines.append(f"Entities ({len(ents)} shown):")
            for ent in ents:
                lines.extend(_format_entity_details(ent))

            risky_methods = [
                (repo, m)
                for repo in model.repositories
                for m in repo.methods
                if m.risks or m.has_pageable or m.entity_graph_paths
            ]
            if risky_methods:
                lines.append("")
                lines.append("Repositories (notable / risky methods):")
                for repo, m in risky_methods[:25]:
                    tags: list[str] = []
                    if m.has_pageable:
                        tags.append("paged")
                    if m.entity_graph_paths:
                        tags.append(f"@EntityGraph({', '.join(m.entity_graph_paths)})")
                    if m.risks:
                        tags.append(f"⚠️ {', '.join(m.risks)}")
                    lines.append(
                        f"  • {repo.name}.{m.name}({m.params}) -> {m.return_type}  [{'; '.join(tags)}]  ({repo.file}:{m.line})"
                    )

            sig = Signals(repo_model=model)
            rule_hits = [mr for mr in evaluate_rules(sig) if mr.rule.category in ("fetch", "config")]
            if rule_hits:
                lines.append("")
                lines.append("Static FETCH / CFG rule hits:")
                for mr in rule_hits:
                    ev0 = mr.match.evidence[0] if mr.match.evidence else ""
                    lines.append(f"  • {mr.rule.id} ({mr.confidence}): {mr.rule.title} — {ev0}")

            lines.append("")
            lines.append("Next")
            lines.append(f"  1. {call('jpa_check_indexes', repo_path=repo_path)} — inspect entity & migration indexes")
            lines.append(f"  2. {call('jpa_analyze', evidence=None, repo_path=repo_path)} — correlate with SQL logs")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_map_query(sql: str, repo_path: str) -> str:
        """Map SQL tables, predicate columns, and joins back to JPA entities, attributes, associations, and candidate repository methods.

        Args:
            sql: SQL statement text to map.
            repo_path: Repository folder inside JPA_ALLOWED_ROOTS.
        """
        def _work() -> str:
            model = scan_repository(repo_path, ctx)
            norm = normalize_sql(sql)
            if not norm.tables:
                return f"❌ Could not extract any SQL table from: {sql[:120]}"

            lines = [
                f"🗂️ SQL to JPA code mapping — {norm.kind.upper()} ({norm.fingerprint})",
                f"  normal form: {norm.normal_form}",
                "",
                "Tables -> Entities:",
            ]

            tbl_to_ent: dict[str, EntityInfo] = {}
            for tbl, alias in norm.tables:
                bare = tbl.split(".")[-1]
                ent = model.entity_by_table(bare)
                if ent:
                    tbl_to_ent[bare] = ent
                    lines.append(f"  • `{bare}` (alias `{alias or '-'}`) -> `{ent.fqcn}` ({ent.file}:{ent.line})")
                else:
                    # Check ElementCollection / JoinTable
                    matched_assoc = ""
                    for e in model.entities:
                        for a in e.associations:
                            ct = a.collection_table or (f"{e.table_name}_{to_snake_case(a.attr_name)}" if a.kind == "ElementCollection" else "")
                            if bare in (ct, a.join_table):
                                matched_assoc = f"`{e.name}.{a.attr_name}` (@{a.kind} at {e.file}:{a.line})"
                                break
                    lines.append(f"  • `{bare}` -> {matched_assoc or 'unmapped table'}")

            if norm.predicates or norm.order_by:
                lines.append("")
                lines.append("Columns -> Attributes / Associations:")
                for pred in norm.predicates:
                    ptbl = (pred.table or norm.tables[0][0]).split(".")[-1]
                    ent = tbl_to_ent.get(ptbl)
                    mapped = "unmapped"
                    if ent:
                        for at in ent.attributes:
                            if at.column_name == pred.column:
                                mapped = f"`{ent.name}.{at.name}` ({at.java_type}, {ent.file}:{at.line})"
                                break
                        if mapped == "unmapped":
                            for asoc in ent.associations:
                                if asoc.join_column == pred.column:
                                    mapped = f"`{ent.name}.{asoc.attr_name}` (@{asoc.kind} -> {asoc.target_entity}, {ent.file}:{asoc.line})"
                                    break
                    lines.append(f"  • {ptbl}.{pred.column} ({pred.op}) -> {mapped}")

                for otbl, ocol, odir in norm.order_by:
                    ptbl = (otbl or norm.tables[0][0]).split(".")[-1]
                    ent = tbl_to_ent.get(ptbl)
                    mapped = next((f"`{ent.name}.{at.name}`" for at in ent.attributes if at.column_name == ocol), "unmapped") if ent else "unmapped"
                    lines.append(f"  • ORDER BY {ptbl}.{ocol} {odir.upper()} -> {mapped}")

            if norm.joins:
                lines.append("")
                lines.append("Joins -> Associations:")
                for j in norm.joins:
                    lt = tbl_to_ent.get(j.left_table)
                    rt = tbl_to_ent.get(j.right_table)
                    desc = f"{j.left_table}.{j.left_col} = {j.right_table}.{j.right_col}"
                    if lt and rt:
                        for asoc in lt.associations:
                            if asoc.target_entity == rt.name:
                                desc += f" -> `{lt.name}.{asoc.attr_name}` (@{asoc.kind}, fetch={asoc.fetch})"
                                break
                    lines.append(f"  • {desc}")

            dummy_stmt = SqlStatement(
                line_no=1,
                ts=None,
                thread="",
                mdc_id="",
                source="sql",
                raw_sql=sql,
                norm=norm,
                origin=norm.origin_comment,
            )
            methods = find_starting_repository_methods(dummy_stmt, model)
            if methods:
                lines.append("")
                lines.append("Candidate repository methods:")
                for m in methods:
                    lines.append(f"  • {m.repo_name}.{m.method_name} ({m.file}:{m.line}) — {m.reason}")

            lines.append("")
            lines.append("Next")
            lines.append(f"  1. {call('jpa_check_indexes', repo_path=repo_path, sql=sql)} — verify indexes for these predicates")
            lines.append(f"  2. {call('jpa_explain_request', sql_or_group=sql, dialect=model.config.dialect)} — generate EXPLAIN call for db-mcp")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def jpa_check_indexes(
        repo_path: str,
        evidence: str = "",
        sql: str = "",
        db_indexes: str = "",
    ) -> str:
        """Check hot query predicates, ORDER BY columns, and foreign keys against indexes in entities, Flyway/Liquibase migrations, and optional db-mcp index output.

        Args:
            repo_path: Repository folder inside JPA_ALLOWED_ROOTS.
            evidence: Optional SQL log text or path to extract hot queries from.
            sql: Optional single SQL statement to check.
            db_indexes: Optional JSON or text output from db-mcp pg_indexes / information_schema.statistics / pragma_index_list.
        """
        def _work() -> str:
            model = scan_repository(repo_path, ctx)
            schema_model = collect_schema_indexes(repo_path, model, ctx)
            extra_db = _parse_db_indexes(db_indexes)

            queries: list[NormalizedSql] = []
            dialect = ctx.settings.default_dialect or model.config.dialect
            ev_src = ""
            if evidence.strip():
                ev = load_evidence(evidence, ctx)
                ev_src = ev.source
                parsed_log = parse_sql_log(
                    ev.text,
                    unit_gap_ms=ctx.settings.unit_gap_ms,
                    unit_marker=ctx.settings.unit_marker,
                    default_dialect=dialect,
                )
                dialect = dialect or parsed_log.detected_dialect
                seen_fp: set[str] = set()
                for st in parsed_log.active_statements:
                    if st.norm.fingerprint not in seen_fp:
                        seen_fp.add(st.norm.fingerprint)
                        queries.append(st.norm)
            if sql.strip():
                queries.append(normalize_sql(sql))

            findings = check_indexes_for_queries(
                model,
                schema_model,
                queries,
                dialect=dialect,
                extra_db_indexes=extra_db,
            )

            eff_dialect = dialect or "postgresql"
            total_idx = sum(len(v) for v in schema_model.indexes_by_table.values()) + len(extra_db)
            lines = [
                f"📇 Index check — {model.repo_root} (migration tool: {schema_model.migration_tool}, "
                f"{plural(total_idx, 'known index', 'known indexes')}, dialect: {eff_dialect})"
            ]
            if schema_model.migration_files:
                lines.append(f"  migrations: {', '.join(schema_model.migration_files[:8])}" + (" …" if len(schema_model.migration_files) > 8 else ""))

            if not findings:
                lines.append("  ✅ All checked foreign keys and query predicates are covered by known indexes.")
            else:
                lines.append("")
                lines.append(f"Findings ({len(findings)}):")
                for f in findings:
                    lines.append(f"  • {f.rule_id} ({f.severity})  {f.table}.{', '.join(f.columns)}  — {f.reason}")
                    if f.migration_hint:
                        lines.append(f"    {f.migration_hint}")
                    elif f.suggested_ddl:
                        lines.append(f"    DDL: {f.suggested_ddl}")

            # Suggest db-mcp index verification calls for checked tables
            tables_for_db = sorted({f.table for f in findings}) or sorted(schema_model.indexes_by_table.keys())[:3]
            if tables_for_db and not extra_db:
                sess = ctx.settings.db_session or None
                lines.append("")
                lines.append("Database evidence (db-mcp)")
                for tbl in tables_for_db[:3]:
                    if eff_dialect in ("mysql", "mariadb"):
                        q_idx = (
                            "select index_name, column_name, seq_in_index, non_unique "
                            "from information_schema.statistics "
                            "where table_schema = database() and table_name = :t "
                            "order by index_name, seq_in_index"
                        )
                    elif eff_dialect == "sqlite":
                        q_idx = f"select * from pragma_index_list('{tbl}')"
                    else:
                        q_idx = "select indexname, indexdef from pg_indexes where schemaname = current_schema() and tablename = :t"
                    pjson = "{}" if eff_dialect == "sqlite" else json.dumps({"t": tbl})
                    lines.append(f"  • {call('db_query', sql=q_idx, params_json=pjson, session_name=sess)}")

            lines.append("")
            lines.append("Next")
            real_q = next(
                (q for q in queries if q.kind == "select" and q.tables and not q.normal_form.startswith("select next value for")),
                queries[0] if queries else None,
            )
            if real_q:
                lines.append(
                    f"  1. {call('jpa_explain_request', sql_or_group=sql.strip() or real_q.normal_form, dialect=eff_dialect, evidence=evidence_ref(ev_src) if ev_src else None)}"
                    " — check query plan via db-mcp"
                )
            lines.append(
                f"  {sum(1 for x in lines if x.startswith('  1. ')) + 1 if real_q else 1}. "
                f"{call('jpa_scan_entities', repo_path=repo_path)} — review entity mappings and fetch types"
            )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)
