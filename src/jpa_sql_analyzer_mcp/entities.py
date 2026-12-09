"""
Pure-Python JPA entity, association, Spring Data repository, and JPA configuration scanner
with Boot BOM lookup and disk caching.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from jpa_sql_analyzer_mcp.naming import (
    classify_naming_strategy,
    resolve_join_column_name,
    resolve_join_table_name,
    resolve_physical_name,
    to_snake_case,
)
from jpa_sql_analyzer_mcp.safety import SafetyError, resolve_allowed, run_git, walk_allowed

if TYPE_CHECKING:
    from jpa_sql_analyzer_mcp.context import JpaContext

_SRC_EXTS = frozenset({".java", ".kt"})
_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;?", re.MULTILINE)
_CLASS_HEADER_RE = re.compile(
    r"\b(?:public\s+|protected\s+|private\s+|abstract\s+|final\s+|sealed\s+|open\s+|data\s+)*"
    r"(class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)(?:[^{;]*?)\{",
    re.DOTALL,
)
_EXTENDS_RE = re.compile(r"\bextends\s+([A-Za-z0-9_<>,.\s]+?)(?:\bimplements\b|\{|$)")
_REPO_BASE_RE = re.compile(
    r"\b(?:JpaRepository|CrudRepository|PagingAndSortingRepository|ListCrudRepository|"
    r"ListPagingAndSortingRepository|Repository|ReactiveCrudRepository)\s*<\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([^>]+)\s*>"
)

_COLLECTION_RAW_TYPES = frozenset({"List", "Collection", "Set", "SortedSet", "NavigableSet", "Map", "SortedMap"})
_BAG_RAW_TYPES = frozenset({"List", "Collection"})
_SET_RAW_TYPES = frozenset({"Set", "SortedSet", "NavigableSet"})

_PROP_REF_RE = re.compile(r"\$\{([^}]+)\}")


@dataclass
class EntityIndexDecl:
    name: str
    columns: list[str]
    unique: bool
    line: int


@dataclass
class EntityAttribute:
    name: str
    java_type: str
    raw_type: str
    element_type: str
    column_name: str
    nullable: bool = True
    unique: bool = False
    is_id: bool = False
    is_version: bool = False
    is_lob: bool = False
    enumerated: str = ""
    line: int = 0


@dataclass
class EntityAssociation:
    attr_name: str
    kind: str  # ManyToOne, OneToOne, OneToMany, ManyToMany, ElementCollection
    target_entity: str
    fetch: str  # EAGER or LAZY
    fetch_is_default: bool
    mapped_by: str = ""
    optional: bool = True
    cascade: str = ""
    orphan_removal: bool = False
    join_column: str = ""
    referenced_column: str = "id"
    join_table: str = ""
    join_columns: list[str] = field(default_factory=list)
    inverse_join_columns: list[str] = field(default_factory=list)
    collection_table: str = ""
    order_by: str = ""
    order_column: str = ""
    batch_size: int = 0
    fetch_mode: str = ""
    lazy_to_one: str = ""
    collection_kind: str = ""  # bag, set, map, list_ordered, ""
    line: int = 0


@dataclass
class EntityInfo:
    name: str
    fqcn: str
    package: str
    file: str
    line: int
    kind: str  # entity, mapped_superclass, embeddable
    table_name: str
    schema: str = ""
    extends_class: str = ""
    access_type: str = "field"
    id_strategy: str = "NONE"
    id_column: str = "id"
    sequence_name: str = ""
    allocation_size: int = 50
    inheritance_strategy: str = ""
    id_class: str = ""
    entity_batch_size: int = 0
    is_immutable: bool = False
    is_cacheable: bool = False
    named_entity_graphs: dict[str, list[str]] = field(default_factory=dict)
    table_indexes: list[EntityIndexDecl] = field(default_factory=list)
    unique_constraints: list[list[str]] = field(default_factory=list)
    lombok_annotations: list[str] = field(default_factory=list)
    lombok_unsafe_lazy: bool = False
    attributes: list[EntityAttribute] = field(default_factory=list)
    associations: list[EntityAssociation] = field(default_factory=list)


@dataclass
class RepoMethod:
    name: str
    return_type: str
    params: str
    has_pageable: bool
    has_sort: bool
    has_limit: bool
    query_value: str = ""
    native_query: bool = False
    count_query: str = ""
    entity_graph_paths: list[str] = field(default_factory=list)
    entity_graph_name: str = ""
    entity_graph_type: str = ""
    has_modifying: bool = False
    has_lock: bool = False
    line: int = 0
    risks: list[str] = field(default_factory=list)


@dataclass
class RepositoryInfo:
    name: str
    fqcn: str
    file: str
    line: int
    entity_name: str
    id_type: str
    methods: list[RepoMethod] = field(default_factory=list)


@dataclass
class JpaCallSite:
    kind: str  # EntityManager.createQuery, createNamedQuery, NamedQuery, CriteriaBuilder, JPAQuery
    file: str
    line: int
    detail: str


@dataclass
class ControllerEntityReturn:
    controller: str
    method: str
    return_type: str
    file: str
    line: int


@dataclass
class JpaConfig:
    spring_boot_version: str = ""
    hibernate_version: str = ""
    open_in_view: Optional[bool] = None  # None means unset (Spring Boot default: True)
    default_batch_fetch_size: Optional[int] = None
    jdbc_batch_size: Optional[int] = None
    order_inserts: Optional[bool] = None
    order_updates: Optional[bool] = None
    generate_statistics: Optional[bool] = None
    fail_on_pagination_over_collection_fetch: Optional[bool] = None
    in_clause_parameter_padding: Optional[bool] = None
    physical_naming_strategy: str = ""
    implicit_naming_strategy: str = ""
    naming_mode: str = "snake_case"
    naming_unknown_custom: bool = False
    show_sql: Optional[bool] = None
    dialect: str = ""
    flyway_locations: list[str] = field(default_factory=list)
    liquibase_change_log: str = ""
    config_files: list[str] = field(default_factory=list)


@dataclass
class RepoModel:
    repo_root: str
    cache_key: str
    config: JpaConfig
    entities: list[EntityInfo] = field(default_factory=list)
    repositories: list[RepositoryInfo] = field(default_factory=list)
    jpa_calls: list[JpaCallSite] = field(default_factory=list)
    controller_entity_returns: list[ControllerEntityReturn] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def entity_by_name(self, name: str) -> Optional[EntityInfo]:
        nl = (name or "").lower()
        for e in self.entities:
            if e.name.lower() == nl or e.fqcn.lower() == nl:
                return e
        return None

    def entity_by_table(self, table: str) -> Optional[EntityInfo]:
        tl = (table or "").lower().split(".")[-1]
        for e in self.entities:
            if e.table_name.lower() == tl:
                return e
            if self.config.naming_unknown_custom and to_snake_case(e.name) == tl:
                return e
        return None


def _strip_comments_keep_lines(src: str) -> str:
    """Replace // and /* ... */ comments with spaces while keeping newlines and string literals intact."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_line = False
    in_block = False
    in_str = False
    str_ch = ""
    in_triple = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif in_triple:
            out.append(ch)
            if src[i : i + 3] == '"""':
                out.append('""')
                in_triple = False
                i += 3
            else:
                i += 1
        elif in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
            elif ch == str_ch:
                in_str = False
                i += 1
            else:
                i += 1
        else:
            if src[i : i + 3] == '"""':
                in_triple = True
                out.append('"""')
                i += 3
            elif ch == "/" and nxt == "/":
                in_line = True
                out.append("  ")
                i += 2
            elif ch == "/" and nxt == "*":
                in_block = True
                out.append("  ")
                i += 2
            elif ch in ('"', "'"):
                in_str = True
                str_ch = ch
                out.append(ch)
                i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def _line_no_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Return content inside (...) starting at `open_idx` and the index after `)`."""
    depth = 0
    in_str = False
    str_ch = ""
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


def _extract_annotations_before(text: str, end_pos: int) -> list[tuple[str, str, int]]:
    """Collect consecutive `@Name(...)` annotations immediately preceding a class, field, or method."""
    # Walk backwards over whitespace and annotations/modifiers from end_pos
    start = end_pos
    # Limit lookback to 3000 chars or previous `;` or `{` or `}` at same level
    floor = max(0, end_pos - 3000)
    # Find nearest unmatched `;`, `{`, `}` outside parens/strings before end_pos?
    # Simpler: scan from floor to end_pos tracking top-level `;` / `{` / `}` outside annotations
    in_str = False
    str_ch = ""
    p_depth = 0
    last_boundary = floor
    i = floor
    while i < end_pos:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < end_pos:
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
        elif ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif p_depth == 0 and ch in (";", "{", "}"):
            last_boundary = i + 1
        i += 1

    chunk = text[last_boundary:end_pos]
    annots: list[tuple[str, str, int]] = []
    pos = 0
    while pos < len(chunk):
        at = chunk.find("@", pos)
        if at == -1:
            break
        # Ignore @interface
        m_name = re.match(r"@([A-Za-z_][A-Za-z0-9_.]*)", chunk[at:])
        if not m_name:
            pos = at + 1
            continue
        name = m_name.group(1).rsplit(".", 1)[-1]
        after = at + len(m_name.group(0))
        while after < len(chunk) and chunk[after].isspace():
            after += 1
        args = ""
        if after < len(chunk) and chunk[after] == "(":
            args, after = _extract_balanced_parens(chunk, after)
        annots.append((name, args, _line_no_at(text, last_boundary + at)))
        pos = after
    return annots


def _parse_annot_kv(args: str) -> dict[str, str]:
    """Split top-level `key = val` pairs inside annotation arguments; positional arg becomes `_default`."""
    if not args.strip():
        return {}
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    str_ch = ""
    i = 0
    n = len(args)
    while i < n:
        ch = args[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(args[i + 1])
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
            cur.append(ch)
        elif ch in ("(", "{", "["):
            depth += 1
            cur.append(ch)
        elif ch in (")", "}", "]"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        parts.append("".join(cur).strip())

    kv: dict[str, str] = {}
    for p in parts:
        if not p:
            continue
        if "=" in p and not p.startswith(('"', "{", "@")):
            # Ensure '=' is outside strings/parens
            eq_idx = p.find("=")
            k = p[:eq_idx].strip()
            v = p[eq_idx + 1 :].strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                kv[k] = v
                continue
        kv.setdefault("_default", p)
    return kv


def _unquote_java_str(raw: str) -> str:
    s = (raw or "").strip()
    if s.startswith('"""') and s.endswith('"""') and len(s) >= 6:
        return s[3:-3].strip()
    # Handle concatenated literals "a" + "b"
    if '"' in s:
        lits = re.findall(r'"((?:\\.|[^"\\])*)"', s)
        if lits:
            return "".join(lits)
    return s.strip('"').strip("'")


def _split_java_string_array(raw: str) -> list[str]:
    if not raw:
        return []
    return re.findall(r'"((?:\\.|[^"\\])*)"', raw)


def _split_type_raw_elem(java_type: str) -> tuple[str, str]:
    t = " ".join((java_type or "").split())
    m = re.match(r"^(?:[A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*<\s*([^<>]+?)\s*>$", t)
    if m:
        raw = m.group(1)
        inner = m.group(2).split(",")[-1].strip()
        elem = inner.rsplit(".", 1)[-1].lstrip("? extends ").lstrip("? super ").strip()
        return raw, elem
    raw = t.rsplit(".", 1)[-1]
    return raw, ""


def _strip_leading_annotations(decl: str) -> str:
    """Strip leading `@Name(...)` annotations from a member declaration so type/name parsing is clean."""
    i = 0
    n = len(decl)
    while i < n:
        while i < n and decl[i].isspace():
            i += 1
        if i < n and decl[i] == "@":
            m_name = re.match(r"@([A-Za-z_][A-Za-z0-9_.]*)", decl[i:])
            if not m_name:
                break
            i += len(m_name.group(0))
            while i < n and decl[i].isspace():
                i += 1
            if i < n and decl[i] == "(":
                _, i = _extract_balanced_parens(decl, i)
            continue
        break
    return decl[i:].strip()


def _split_top_level_equals(expr: str) -> str:
    """Return the LHS before the first top-level `=` (outside parens, brackets, and quotes)."""
    depth = 0
    in_str = False
    str_ch = ""
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == str_ch:
                in_str = False
        elif ch in ('"', "'"):
            in_str = True
            str_ch = ch
        elif ch in ("(", "[", "<"):
            depth += 1
        elif ch in (")", "]", ">"):
            depth = max(0, depth - 1)
        elif ch == "=" and depth == 0:
            return expr[:i].strip()
        i += 1
    return expr.strip()


def _parse_class_body_members(body: str, base_offset: int, full_text: str, naming_mode: str) -> tuple[list[EntityAttribute], list[EntityAssociation], str]:
    """Scan top-level fields and getter methods inside an entity class body."""
    attributes: list[EntityAttribute] = []
    associations: list[EntityAssociation] = []
    field_access_hits = 0
    prop_access_hits = 0

    # Walk top-level declarations (depth == 0 inside class body)
    i = 0
    n = len(body)
    depth = 0
    in_str = False
    str_ch = ""
    stmt_start = 0

    def _handle_member(decl: str, decl_pos: int) -> None:
        nonlocal field_access_hits, prop_access_hits
        stripped = decl.strip()
        if not stripped:
            return
        # Skip inner class / static block / constructor
        if re.search(r"\b(?:class|interface|enum|record)\s+", stripped):
            return

        is_method = "(" in stripped and stripped.endswith("{")
        if is_method:
            sig_clean = _strip_leading_annotations(stripped)
            # Only look at getter methods (no-arg `getFoo()` / `isFoo()`) for property access
            m_get = re.search(r"\b(?:public|protected|private)?\s*([A-Za-z0-9_<>,.\[\]\s?]+?)\s+(get[A-Z][A-Za-z0-9_]*|is[A-Z][A-Za-z0-9_]*)\s*\(\s*\)", sig_clean)
            if not m_get:
                return
            java_type = " ".join(m_get.group(1).split())
            mname = m_get.group(2)
            attr_name = (mname[3:] if mname.startswith("get") else mname[2:])
            attr_name = attr_name[0].lower() + attr_name[1:]
        else:
            # Field declaration: `[mods] Type name [= init];`
            cleaned_decl = _strip_leading_annotations(stripped)
            no_init = _split_top_level_equals(cleaned_decl.rstrip(";").strip())
            m_fld = re.search(r"([A-Za-z0-9_<>,.\[\]\s?]+?)\s+([A-Za-z_][A-Za-z0-9_]*)$", no_init)
            if not m_fld:
                return
            prefix_tokens = m_fld.group(1).split()
            mods = {"private", "protected", "public", "final", "transient", "volatile", "static"}
            if "static" in prefix_tokens:
                return
            type_tokens = [t for t in prefix_tokens if t not in mods and not t.startswith("@")]
            if not type_tokens:
                return
            java_type = " ".join(type_tokens)
            attr_name = m_fld.group(2)

        # Extract annotations attached to this member (exclude trailing ';' / '{' so boundary check doesn't skip the declaration)
        decl_end = base_offset + decl_pos + len(decl.rstrip(";{ \t\r\n"))
        annots = _extract_annotations_before(full_text, decl_end)
        annot_map: dict[str, tuple[str, int]] = {}
        for aname, aargs, aln in annots:
            annot_map[aname] = (aargs, aln)

        if "Transient" in annot_map:
            return
        if not annot_map and is_method:
            return

        if annot_map:
            if is_method:
                prop_access_hits += 1
            else:
                field_access_hits += 1

        raw_type, elem_type = _split_type_raw_elem(java_type)
        member_line = _line_no_at(full_text, base_offset + decl_pos)
        for _, aln in annot_map.values():
            member_line = min(member_line, aln) if member_line else aln

        # Check association annotations
        assoc_kind = ""
        for k in ("ManyToOne", "OneToOne", "OneToMany", "ManyToMany", "ElementCollection"):
            if k in annot_map:
                assoc_kind = k
                break

        if assoc_kind:
            aargs, _ = annot_map[assoc_kind]
            akv = _parse_annot_kv(aargs)
            fetch_raw = akv.get("fetch", "")
            if "LAZY" in fetch_raw:
                fetch = "LAZY"
                fetch_default = False
            elif "EAGER" in fetch_raw:
                fetch = "EAGER"
                fetch_default = False
            else:
                fetch = "EAGER" if assoc_kind in ("ManyToOne", "OneToOne") else "LAZY"
                fetch_default = True

            mapped_by = _unquote_java_str(akv.get("mappedBy", ""))
            optional = akv.get("optional", "true").lower() != "false"
            orphan = akv.get("orphanRemoval", "false").lower() == "true"
            cascade = akv.get("cascade", "")

            target_ent = _unquote_java_str(akv.get("targetEntity", "")) or (elem_type or raw_type)
            if target_ent.endswith(".class"):
                target_ent = target_ent[:-6]

            # JoinColumn / JoinColumns
            jc_name = ""
            ref_col = "id"
            if "JoinColumn" in annot_map:
                jkv = _parse_annot_kv(annot_map["JoinColumn"][0])
                jc_name = _unquote_java_str(jkv.get("name", ""))
                ref_col = _unquote_java_str(jkv.get("referencedColumnName", "")) or "id"

            # JoinTable / CollectionTable
            jt_name = ""
            j_cols: list[str] = []
            inv_cols: list[str] = []
            if "JoinTable" in annot_map:
                jtkv = _parse_annot_kv(annot_map["JoinTable"][0])
                jt_name = _unquote_java_str(jtkv.get("name", ""))
                j_cols = re.findall(r'name\s*=\s*"([^"]+)"', jtkv.get("joinColumns", ""))
                inv_cols = re.findall(r'name\s*=\s*"([^"]+)"', jtkv.get("inverseJoinColumns", ""))

            ct_name = ""
            if "CollectionTable" in annot_map:
                ctkv = _parse_annot_kv(annot_map["CollectionTable"][0])
                ct_name = _unquote_java_str(ctkv.get("name", ""))
                if not jc_name:
                    m_jc = re.search(r'name\s*=\s*"([^"]+)"', ctkv.get("joinColumns", ""))
                    if m_jc:
                        jc_name = m_jc.group(1)

            order_by = _unquote_java_str(_parse_annot_kv(annot_map["OrderBy"][0]).get("_default", "")) if "OrderBy" in annot_map else ""
            order_col = _unquote_java_str(_parse_annot_kv(annot_map["OrderColumn"][0]).get("name", "")) if "OrderColumn" in annot_map else ""

            bs = 0
            if "BatchSize" in annot_map:
                bkv = _parse_annot_kv(annot_map["BatchSize"][0])
                bs_raw = bkv.get("size", bkv.get("_default", "0"))
                if bs_raw.isdigit():
                    bs = int(bs_raw)

            fetch_mode = annot_map["Fetch"][0] if "Fetch" in annot_map else ""
            lazy_to_one = annot_map["LazyToOne"][0] if "LazyToOne" in annot_map else ""

            coll_kind = ""
            if assoc_kind in ("OneToMany", "ManyToMany", "ElementCollection"):
                if raw_type in _SET_RAW_TYPES:
                    coll_kind = "set"
                elif raw_type == "Map":
                    coll_kind = "map"
                elif "OrderColumn" in annot_map:
                    coll_kind = "list_ordered"
                elif raw_type in _BAG_RAW_TYPES:
                    coll_kind = "bag"

            if assoc_kind in ("ManyToOne", "OneToOne") and not mapped_by:
                jc_name = resolve_join_column_name(attr_name, jc_name, ref_col, naming_mode=naming_mode)
            elif assoc_kind == "ElementCollection" and jc_name:
                jc_name = jc_name.lower()

            associations.append(
                EntityAssociation(
                    attr_name=attr_name,
                    kind=assoc_kind,
                    target_entity=target_ent,
                    fetch=fetch,
                    fetch_is_default=fetch_default,
                    mapped_by=mapped_by,
                    optional=optional,
                    cascade=cascade,
                    orphan_removal=orphan,
                    join_column=jc_name,
                    referenced_column=ref_col.lower(),
                    join_table=jt_name.lower(),
                    join_columns=[c.lower() for c in j_cols],
                    inverse_join_columns=[c.lower() for c in inv_cols],
                    collection_table=ct_name.lower(),
                    order_by=order_by,
                    order_column=order_col,
                    batch_size=bs,
                    fetch_mode=fetch_mode,
                    lazy_to_one=lazy_to_one,
                    collection_kind=coll_kind,
                    line=member_line,
                )
            )
            return

        # Scalar / ID attribute
        col_name = ""
        nullable = True
        unique = False
        if "Column" in annot_map:
            ckv = _parse_annot_kv(annot_map["Column"][0])
            col_name = _unquote_java_str(ckv.get("name", ""))
            nullable = ckv.get("nullable", "true").lower() != "false"
            unique = ckv.get("unique", "false").lower() == "true"

        phys_col = resolve_physical_name(attr_name, col_name, naming_mode=naming_mode)
        attributes.append(
            EntityAttribute(
                name=attr_name,
                java_type=java_type,
                raw_type=raw_type,
                element_type=elem_type,
                column_name=phys_col,
                nullable=nullable,
                unique=unique,
                is_id=("Id" in annot_map or "EmbeddedId" in annot_map),
                is_version=("Version" in annot_map),
                is_lob=("Lob" in annot_map),
                enumerated=annot_map["Enumerated"][0] if "Enumerated" in annot_map else "",
                line=member_line,
            )
        )

    p_depth = 0
    while i < n:
        ch = body[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
            i += 1
            continue
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "{" and p_depth == 0:
            if depth == 0:
                header_slice = body[stmt_start : i + 1]
                _handle_member(header_slice, stmt_start)
            depth += 1
        elif ch == "}" and p_depth == 0:
            depth = max(0, depth - 1)
            if depth == 0:
                stmt_start = i + 1
        elif ch == ";" and depth == 0 and p_depth == 0:
            _handle_member(body[stmt_start : i + 1], stmt_start)
            stmt_start = i + 1
        i += 1

    access = "property" if prop_access_hits > field_access_hits else "field"
    return attributes, associations, access


def _extract_id_generation(full_text: str) -> tuple[str, str, int]:
    """Return (strategy, sequence_name, allocation_size) from @GeneratedValue / @SequenceGenerator."""
    strategy = "NONE"
    seq_name = ""
    alloc = 50
    gm = re.search(r"@GeneratedValue\s*(?:\(([^)]*)\))?", full_text)
    if gm:
        args = gm.group(1) or ""
        if "IDENTITY" in args:
            strategy = "IDENTITY"
        elif "SEQUENCE" in args:
            strategy = "SEQUENCE"
        elif "TABLE" in args:
            strategy = "TABLE"
        elif "UUID" in args:
            strategy = "UUID"
        else:
            strategy = "AUTO"
    sm = re.search(r"@SequenceGenerator\s*\(([^)]*)\)", full_text)
    if sm:
        skv = _parse_annot_kv(sm.group(1))
        seq_name = _unquote_java_str(skv.get("sequenceName", skv.get("name", "")))
        al_raw = skv.get("allocationSize", "50")
        if al_raw.isdigit():
            alloc = int(al_raw)
    return strategy, seq_name, alloc


def _parse_repository_methods(body: str, base_offset: int, full_text: str) -> list[RepoMethod]:
    methods: list[RepoMethod] = []
    # Match interface method signatures ending in `;` (skipping `default` bodies)
    i = 0
    n = len(body)
    depth = 0
    in_str = False
    str_ch = ""
    stmt_start = 0

    while i < n:
        ch = body[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                stmt_start = i + 1
        elif ch == ";" and depth == 0:
            decl = body[stmt_start:i].strip()
            if "(" in decl and ")" in decl:
                # Find signature `ReturnType methodName(params)`
                last_paren = decl.rfind(")")
                open_paren = -1
                pd = 0
                for idx in range(last_paren, -1, -1):
                    if decl[idx] == ")":
                        pd += 1
                    elif decl[idx] == "(":
                        pd -= 1
                        if pd == 0:
                            open_paren = idx
                            break
                if open_paren > 0:
                    before_p = decl[:open_paren].strip()
                    params = " ".join(decl[open_paren + 1 : last_paren].split())
                    m_sig = re.search(r"([A-Za-z0-9_<>,.\[\]\s?]+?)\s+([A-Za-z_][A-Za-z0-9_]*)$", before_p)
                    if m_sig:
                        ret_raw = " ".join(t for t in m_sig.group(1).split() if not t.startswith("@") and t != "default")
                        mname = m_sig.group(2)
                        annots = _extract_annotations_before(full_text, base_offset + i)
                        annot_map = {an: (aa, aln) for an, aa, aln in annots}
                        mln = _line_no_at(full_text, base_offset + decl.find(mname) + stmt_start) if mname in decl else _line_no_at(full_text, base_offset + stmt_start)

                        q_val = ""
                        nat_q = False
                        cnt_q = ""
                        if "Query" in annot_map:
                            qkv = _parse_annot_kv(annot_map["Query"][0])
                            q_val = _unquote_java_str(qkv.get("value", qkv.get("_default", "")))
                            nat_q = qkv.get("nativeQuery", "false").lower() == "true"
                            cnt_q = _unquote_java_str(qkv.get("countQuery", ""))

                        eg_paths: list[str] = []
                        eg_name = ""
                        eg_type = ""
                        if "EntityGraph" in annot_map:
                            ekv = _parse_annot_kv(annot_map["EntityGraph"][0])
                            eg_paths = _split_java_string_array(ekv.get("attributePaths", ""))
                            eg_name = _unquote_java_str(ekv.get("value", ekv.get("_default", "")))
                            eg_type = ekv.get("type", "")

                        has_pageable = "Pageable" in params
                        has_sort = "Sort" in params
                        has_limit = "Limit" in params

                        risks: list[str] = []
                        if q_val and "join fetch" in q_val.lower() and has_pageable:
                            risks.append("FETCH-001")
                        if q_val and q_val.lower().count("join fetch") >= 2:
                            risks.append("FETCH-003")
                        if q_val and "distinct" in q_val.lower() and "join fetch" in q_val.lower():
                            risks.append("FETCH-006")
                        if "Page<" in ret_raw or ret_raw.startswith("Page<"):
                            risks.append("QRY-006")

                        methods.append(
                            RepoMethod(
                                name=mname,
                                return_type=ret_raw,
                                params=params,
                                has_pageable=has_pageable,
                                has_sort=has_sort,
                                has_limit=has_limit,
                                query_value=q_val,
                                native_query=nat_q,
                                count_query=cnt_q,
                                entity_graph_paths=eg_paths,
                                entity_graph_name=eg_name,
                                entity_graph_type=eg_type,
                                has_modifying=("Modifying" in annot_map),
                                has_lock=("Lock" in annot_map),
                                line=mln,
                                risks=risks,
                            )
                        )
            stmt_start = i + 1
        i += 1
    return methods


def _parse_properties_text(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", "!")):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            props[k.strip()] = v.strip()
        elif ":" in s:
            k, v = s.split(":", 1)
            props[k.strip()] = v.strip()
    return props


def _parse_yaml_flat(text: str) -> dict[str, str]:
    """Minimal indentation-based YAML flattener for Spring Boot application.yml."""
    props: dict[str, str] = {}
    stack: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if stripped.startswith("- "):
            if stack:
                parent_key = ".".join(p for _, p in stack)
                existing = props.get(parent_key, "")
                val = stripped[2:].strip().strip('"').strip("'")
                props[parent_key] = f"{existing},{val}" if existing else val
            continue
        if ":" not in stripped:
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip().strip('"').strip("'")
        val = rest.strip()
        if "#" in val and not val.startswith(('"', "'")):
            val = val.split("#", 1)[0].strip()
        val = val.strip('"').strip("'")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if val:
            full_key = ".".join([*(p for _, p in stack), key])
            props[full_key] = val
        else:
            stack.append((indent, key))
    return props


def _parse_xml_safe(path: Path) -> Optional[ET.Element]:
    try:
        txt = path.read_text(encoding="utf-8", errors="replace")
        if "<!DOCTYPE" in txt or "<!ENTITY" in txt:
            return None
        return ET.fromstring(txt)
    except (ET.ParseError, OSError):
        return None


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _read_boot_and_hibernate_versions(repo_root: Path, all_files: list[Path]) -> tuple[str, str]:
    """Read Spring Boot and Hibernate versions from pom.xml and local ~/.m2 Boot BOM if present."""
    boot_ver = ""
    hib_ver = ""
    pom_files = [p for p in all_files if p.name == "pom.xml"]
    if not pom_files:
        return "", ""

    for pom in pom_files:
        root = _parse_xml_safe(pom)
        if root is None:
            continue
        props: dict[str, str] = {}
        for ch in root:
            if _strip_ns(ch.tag) == "parent":
                pg = pa = pv = ""
                for pch in ch:
                    t = _strip_ns(pch.tag)
                    if t == "groupId":
                        pg = (pch.text or "").strip()
                    elif t == "artifactId":
                        pa = (pch.text or "").strip()
                    elif t == "version":
                        pv = (pch.text or "").strip()
                if pg == "org.springframework.boot" and pa == "spring-boot-starter-parent" and pv:
                    boot_ver = pv
            elif _strip_ns(ch.tag) == "properties":
                for prop_el in ch:
                    props[_strip_ns(prop_el.tag)] = (prop_el.text or "").strip()
                    if _strip_ns(prop_el.tag) == "hibernate.version":
                        hib_ver = (prop_el.text or "").strip()

        # Check dependencyManagement / dependencies for explicit spring-boot-dependencies or hibernate-core
        for el in root.iter():
            if _strip_ns(el.tag) == "dependency":
                g = a = v = ""
                for dch in el:
                    dt = _strip_ns(dch.tag)
                    if dt == "groupId":
                        g = (dch.text or "").strip()
                    elif dt == "artifactId":
                        a = (dch.text or "").strip()
                    elif dt == "version":
                        v = (dch.text or "").strip()
                if v.startswith("${") and v.endswith("}"):
                    v = props.get(v[2:-1], v)
                if g == "org.springframework.boot" and a == "spring-boot-dependencies" and v and not boot_ver:
                    boot_ver = v
                if g in ("org.hibernate", "org.hibernate.orm") and a == "hibernate-core" and v:
                    hib_ver = v

    if boot_ver and not hib_ver:
        bom_path = (
            Path.home()
            / ".m2"
            / "repository"
            / "org"
            / "springframework"
            / "boot"
            / "spring-boot-dependencies"
            / boot_ver
            / f"spring-boot-dependencies-{boot_ver}.pom"
        )
        if bom_path.exists():
            bom_root = _parse_xml_safe(bom_path)
            if bom_root is not None:
                for ch in bom_root:
                    if _strip_ns(ch.tag) == "properties":
                        for prop_el in ch:
                            if _strip_ns(prop_el.tag) == "hibernate.version":
                                hib_ver = (prop_el.text or "").strip()
                                break
    return boot_ver, hib_ver


def _parse_jpa_config(repo_root: Path, all_files: list[Path]) -> JpaConfig:
    boot_ver, hib_ver = _read_boot_and_hibernate_versions(repo_root, all_files)
    merged: dict[str, str] = {}
    cfg_files: list[str] = []

    # Load main application.properties / application.yml first (ignore profile-specific overrides unless base missing)
    config_candidates = [
        p
        for p in all_files
        if p.name in ("application.properties", "application.yml", "application.yaml", "persistence.xml")
        and "/target/" not in "/" + p.relative_to(repo_root).as_posix()
        and "/build/" not in "/" + p.relative_to(repo_root).as_posix()
    ]
    for cp in config_candidates:
        rel = cp.relative_to(repo_root).as_posix()
        cfg_files.append(rel)
        txt = cp.read_text(encoding="utf-8", errors="replace")
        if cp.suffix == ".properties":
            merged.update(_parse_properties_text(txt))
        elif cp.suffix in (".yml", ".yaml"):
            merged.update(_parse_yaml_flat(txt))
        elif cp.name == "persistence.xml":
            xml_root = _parse_xml_safe(cp)
            if xml_root is not None:
                for el in xml_root.iter():
                    if _strip_ns(el.tag) == "property":
                        pname = el.attrib.get("name", "")
                        pval = el.attrib.get("value", "")
                        if pname:
                            merged[pname] = pval

    def _get_prop(*keys: str) -> str:
        for k in keys:
            if k in merged:
                return merged[k]
        return ""

    def _get_bool(*keys: str) -> Optional[bool]:
        val = _get_prop(*keys).lower()
        if val in ("true", "1", "yes"):
            return True
        if val in ("false", "0", "no"):
            return False
        return None

    def _get_int(*keys: str) -> Optional[int]:
        val = _get_prop(*keys)
        if val.isdigit():
            return int(val)
        return None

    phys_strat = _get_prop(
        "spring.jpa.hibernate.naming.physical-strategy",
        "spring.jpa.properties.hibernate.physical_naming_strategy",
        "hibernate.physical_naming_strategy",
    )
    impl_strat = _get_prop(
        "spring.jpa.hibernate.naming.implicit-strategy",
        "spring.jpa.properties.hibernate.implicit_naming_strategy",
        "hibernate.implicit_naming_strategy",
    )
    naming_mode, unknown_custom = classify_naming_strategy(phys_strat)

    dialect_raw = _get_prop(
        "spring.jpa.properties.hibernate.dialect",
        "spring.jpa.database-platform",
        "hibernate.dialect",
        "spring.jpa.database",
    )
    jdbc_url = _get_prop("spring.datasource.url")
    dialect = ""
    combined_d = f"{dialect_raw} {jdbc_url}".lower()
    for dname in ("postgresql", "mysql", "mariadb", "oracle", "sqlserver", "sqlite", "h2"):
        if dname in combined_d:
            dialect = dname
            break
    if "mode=postgresql" in combined_d:
        dialect = "postgresql"

    flyway_locs = [
        x.strip()
        for x in _get_prop("spring.flyway.locations").split(",")
        if x.strip()
    ]
    liq_cl = _get_prop("spring.liquibase.change-log")

    return JpaConfig(
        spring_boot_version=boot_ver,
        hibernate_version=hib_ver,
        open_in_view=_get_bool("spring.jpa.open-in-view"),
        default_batch_fetch_size=_get_int(
            "spring.jpa.properties.hibernate.default_batch_fetch_size",
            "hibernate.default_batch_fetch_size",
        ),
        jdbc_batch_size=_get_int(
            "spring.jpa.properties.hibernate.jdbc.batch_size",
            "hibernate.jdbc.batch_size",
        ),
        order_inserts=_get_bool(
            "spring.jpa.properties.hibernate.order_inserts",
            "hibernate.order_inserts",
        ),
        order_updates=_get_bool(
            "spring.jpa.properties.hibernate.order_updates",
            "hibernate.order_updates",
        ),
        generate_statistics=_get_bool(
            "spring.jpa.properties.hibernate.generate_statistics",
            "hibernate.generate_statistics",
        ),
        fail_on_pagination_over_collection_fetch=_get_bool(
            "spring.jpa.properties.hibernate.query.fail_on_pagination_over_collection_fetch",
            "hibernate.query.fail_on_pagination_over_collection_fetch",
        ),
        in_clause_parameter_padding=_get_bool(
            "spring.jpa.properties.hibernate.query.in_clause_parameter_padding",
            "hibernate.query.in_clause_parameter_padding",
        ),
        physical_naming_strategy=phys_strat,
        implicit_naming_strategy=impl_strat,
        naming_mode=naming_mode,
        naming_unknown_custom=unknown_custom,
        show_sql=_get_bool("spring.jpa.show-sql"),
        dialect=dialect,
        flyway_locations=flyway_locs,
        liquibase_change_log=liq_cl,
        config_files=cfg_files,
    )


def _cache_key(repo_root: Path, ctx: "JpaContext", tracked_files: list[Path]) -> str:
    if (repo_root / ".git").exists():
        code, out, _ = run_git(["rev-parse", "HEAD"], repo_root, ctx)
        if code == 0 and out.strip():
            # Also fold newest mtime so dirty working-tree edits invalidate cache
            newest = 0.0
            for p in tracked_files[:3000]:
                try:
                    newest = max(newest, p.stat().st_mtime)
                except OSError:
                    pass
            return f"git:{out.strip()}:{int(newest)}:{len(tracked_files)}"
    newest = 0.0
    for p in tracked_files[:3000]:
        try:
            newest = max(newest, p.stat().st_mtime)
        except OSError:
            pass
    return f"mtime:{int(newest)}:{len(tracked_files)}"


def _serialize_model(model: RepoModel) -> dict[str, Any]:
    return asdict(model)


def _deserialize_model(data: dict[str, Any]) -> RepoModel:
    cfg = JpaConfig(**data["config"])
    entities: list[EntityInfo] = []
    for ed in data.get("entities", []):
        ed_copy = dict(ed)
        ed_copy["table_indexes"] = [EntityIndexDecl(**ix) for ix in ed.get("table_indexes", [])]
        ed_copy["attributes"] = [EntityAttribute(**at) for at in ed.get("attributes", [])]
        ed_copy["associations"] = [EntityAssociation(**asoc) for asoc in ed.get("associations", [])]
        entities.append(EntityInfo(**ed_copy))
    repos: list[RepositoryInfo] = []
    for rd in data.get("repositories", []):
        rd_copy = dict(rd)
        rd_copy["methods"] = [RepoMethod(**m) for m in rd.get("methods", [])]
        repos.append(RepositoryInfo(**rd_copy))
    calls = [JpaCallSite(**c) for c in data.get("jpa_calls", [])]
    ctrls = [ControllerEntityReturn(**c) for c in data.get("controller_entity_returns", [])]
    return RepoModel(
        repo_root=data["repo_root"],
        cache_key=data["cache_key"],
        config=cfg,
        entities=entities,
        repositories=repos,
        jpa_calls=calls,
        controller_entity_returns=ctrls,
        warnings=list(data.get("warnings", [])),
    )


def scan_repository(repo_path: str | Path, ctx: "JpaContext") -> RepoModel:
    """Scan Java/Kotlin entities, Spring Data repositories, and JPA configuration (cached in JPA_CACHE_DIR)."""
    repo_root = resolve_allowed(repo_path, ctx.settings.allowed_roots)
    if not repo_root.exists() or not repo_root.is_dir():
        raise SafetyError(f"❌ Repository path is not an existing directory: {repo_root}")

    all_files, _ = walk_allowed(repo_root, ctx.settings.allowed_roots, include_build_dirs=False)
    src_files = [p for p in all_files if p.suffix.lower() in _SRC_EXTS]
    cfg_and_build = [
        p
        for p in all_files
        if p.name in ("pom.xml", "application.properties", "application.yml", "application.yaml", "persistence.xml")
    ]
    ckey = _cache_key(repo_root, ctx, src_files + cfg_and_build)
    full_key = f"{repo_root}|{ckey}"

    if full_key in ctx.entity_indexes:
        return ctx.entity_indexes[full_key]

    digest = hashlib.sha1(str(repo_root).encode("utf-8")).hexdigest()[:16]
    cache_file = ctx.settings.cache_dir / f"entity_index_{digest}.json"
    if cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if cached.get("cache_key") == full_key:
                model = _deserialize_model(cached)
                ctx.entity_indexes[full_key] = model
                return model
        except Exception:
            pass

    config = _parse_jpa_config(repo_root, all_files)
    entities: list[EntityInfo] = []
    repositories: list[RepositoryInfo] = []
    jpa_calls: list[JpaCallSite] = []
    controller_returns: list[ControllerEntityReturn] = []
    warnings: list[str] = []
    if config.naming_unknown_custom:
        warnings.append(
            f"Unknown custom physical_naming_strategy ({config.physical_naming_strategy}); "
            "matching on both raw and snake_case names."
        )

    for fpath in src_files:
        try:
            raw_text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel_posix = fpath.relative_to(repo_root).as_posix()
        text = _strip_comments_keep_lines(raw_text)
        pkg_m = _PACKAGE_RE.search(text)
        pkg = pkg_m.group(1) if pkg_m else ""

        # Scan for EntityManager / CriteriaBuilder / JPAQuery / @NamedQuery
        for pat, kind in (
            (re.compile(r"\.createQuery\s*\("), "EntityManager.createQuery"),
            (re.compile(r"\.createNamedQuery\s*\("), "EntityManager.createNamedQuery"),
            (re.compile(r"@NamedQuery\b"), "@NamedQuery"),
            (re.compile(r"\bCriteriaBuilder\b"), "CriteriaBuilder"),
            (re.compile(r"\bJPAQuery\b"), "QueryDSL JPAQuery"),
        ):
            for cm in pat.finditer(text):
                ln = _line_no_at(text, cm.start())
                snippet = raw_text.splitlines()[ln - 1].strip() if ln - 1 < len(raw_text.splitlines()) else ""
                jpa_calls.append(JpaCallSite(kind=kind, file=rel_posix, line=ln, detail=snippet[:140]))

        for hm in _CLASS_HEADER_RE.finditer(text):
            kind_kw = hm.group(1)
            cls_name = hm.group(2)
            open_brace = hm.end() - 1
            # Extract balanced class body
            depth = 0
            in_str = False
            str_ch = ""
            j = open_brace
            while j < len(text):
                ch = text[j]
                if in_str:
                    if ch == "\\" and j + 1 < len(text):
                        j += 2
                        continue
                    if ch == str_ch:
                        in_str = False
                elif ch in ('"', "'"):
                    in_str = True
                    str_ch = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            body = text[open_brace + 1 : j]
            cls_annots = _extract_annotations_before(text, hm.start())
            cls_annot_map = {an: (aa, aln) for an, aa, aln in cls_annots}
            cls_line = _line_no_at(text, hm.start())
            fqcn = f"{pkg}.{cls_name}" if pkg else cls_name

            # 1. JPA Entity / MappedSuperclass / Embeddable
            ent_kind = ""
            if "Entity" in cls_annot_map:
                ent_kind = "entity"
            elif "MappedSuperclass" in cls_annot_map:
                ent_kind = "mapped_superclass"
            elif "Embeddable" in cls_annot_map:
                ent_kind = "embeddable"

            if ent_kind and kind_kw == "class":
                tbl_explicit = ""
                schema = ""
                tbl_indexes: list[EntityIndexDecl] = []
                uniq_constraints: list[list[str]] = []
                if "Table" in cls_annot_map:
                    targs, tln = cls_annot_map["Table"]
                    tkv = _parse_annot_kv(targs)
                    tbl_explicit = _unquote_java_str(tkv.get("name", ""))
                    schema = _unquote_java_str(tkv.get("schema", ""))
                    for im in re.finditer(r"@Index\s*\(([^)]*)\)", targs):
                        ikv = _parse_annot_kv(im.group(1))
                        iname = _unquote_java_str(ikv.get("name", ""))
                        icols = [c.strip().lower() for c in _unquote_java_str(ikv.get("columnList", "")).split(",") if c.strip()]
                        iuniq = ikv.get("unique", "false").lower() == "true"
                        if icols:
                            tbl_indexes.append(EntityIndexDecl(name=iname, columns=icols, unique=iuniq, line=tln))
                    for um in re.finditer(r"@UniqueConstraint\s*\(([^)]*)\)", targs):
                        ucols = [c.lower() for c in _split_java_string_array(um.group(1))]
                        if ucols:
                            uniq_constraints.append(ucols)

                table_name = resolve_physical_name(cls_name, tbl_explicit, naming_mode=config.naming_mode)
                ext_m = _EXTENDS_RE.search(hm.group(0))
                extends_cls = ext_m.group(1).strip().split("<")[0].strip() if ext_m else ""

                attrs, assocs, access_type = _parse_class_body_members(body, open_brace + 1, text, config.naming_mode)
                id_strat, seq_name, alloc_sz = _extract_id_generation(body)
                id_col = next((a.column_name for a in attrs if a.is_id), "id")

                lombok_list = [k for k in ("Data", "ToString", "EqualsAndHashCode") if k in cls_annot_map]
                lombok_unsafe = False
                has_lazy = any(a.fetch == "LAZY" for a in assocs)
                if has_lazy and lombok_list:
                    if "Data" in cls_annot_map:
                        lombok_unsafe = True
                    for lk in ("ToString", "EqualsAndHashCode"):
                        if lk in cls_annot_map:
                            largs = cls_annot_map[lk][0]
                            if "onlyExplicitlyIncluded" not in largs and "exclude" not in largs:
                                lombok_unsafe = True

                ent_bs = 0
                if "BatchSize" in cls_annot_map:
                    bkv = _parse_annot_kv(cls_annot_map["BatchSize"][0])
                    bval = bkv.get("size", bkv.get("_default", "0"))
                    if bval.isdigit():
                        ent_bs = int(bval)

                named_graphs: dict[str, list[str]] = {}
                for an, aa, _ in cls_annots:
                    if an == "NamedEntityGraph":
                        gkv = _parse_annot_kv(aa)
                        gname = _unquote_java_str(gkv.get("name", "")) or cls_name
                        gpaths = re.findall(r'@NamedAttributeNode\s*\(\s*(?:value\s*=\s*)?"([^"]+)"', aa)
                        named_graphs[gname] = gpaths

                inh_strat = ""
                if "Inheritance" in cls_annot_map:
                    inh_strat = cls_annot_map["Inheritance"][0]

                id_cls = ""
                if "IdClass" in cls_annot_map:
                    id_cls = cls_annot_map["IdClass"][0].replace(".class", "").strip()

                entities.append(
                    EntityInfo(
                        name=cls_name,
                        fqcn=fqcn,
                        package=pkg,
                        file=rel_posix,
                        line=cls_line,
                        kind=ent_kind,
                        table_name=table_name,
                        schema=schema.lower(),
                        extends_class=extends_cls,
                        access_type=access_type,
                        id_strategy=id_strat,
                        id_column=id_col,
                        sequence_name=seq_name,
                        allocation_size=alloc_sz,
                        inheritance_strategy=inh_strat,
                        id_class=id_cls,
                        entity_batch_size=ent_bs,
                        is_immutable=("Immutable" in cls_annot_map),
                        is_cacheable=("Cacheable" in cls_annot_map or "Cache" in cls_annot_map),
                        named_entity_graphs=named_graphs,
                        table_indexes=tbl_indexes,
                        unique_constraints=uniq_constraints,
                        lombok_annotations=lombok_list,
                        lombok_unsafe_lazy=lombok_unsafe,
                        attributes=attrs,
                        associations=assocs,
                    )
                )

            # 2. Spring Data Repository interface
            if kind_kw == "interface":
                rm = _REPO_BASE_RE.search(hm.group(0))
                if rm:
                    ent_name = rm.group(1).strip()
                    id_type = rm.group(2).strip()
                    methods = _parse_repository_methods(body, open_brace + 1, text)
                    repositories.append(
                        RepositoryInfo(
                            name=cls_name,
                            fqcn=fqcn,
                            file=rel_posix,
                            line=cls_line,
                            entity_name=ent_name,
                            id_type=id_type,
                            methods=methods,
                        )
                    )

            # 3. Controllers returning entities (OSIV CFG-001 hint)
            if kind_kw == "class" and ("RestController" in cls_annot_map or "Controller" in cls_annot_map):
                for cm in re.finditer(
                    r"(?:@GetMapping|@PostMapping|@PutMapping|@RequestMapping)[^;{]*?\bpublic\s+([A-Za-z0-9_<>,.\[\]\s?]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                    body,
                    re.DOTALL,
                ):
                    rtype = " ".join(cm.group(1).split())
                    mname = cm.group(2)
                    ln = _line_no_at(text, open_brace + 1 + cm.start())
                    controller_returns.append(
                        ControllerEntityReturn(
                            controller=cls_name,
                            method=mname,
                            return_type=rtype,
                            file=rel_posix,
                            line=ln,
                        )
                    )

    # Inherit @MappedSuperclass attributes/associations and resolve default @JoinTable names
    ent_map = {e.name: e for e in entities}
    for e in entities:
        if e.extends_class and e.extends_class in ent_map:
            parent = ent_map[e.extends_class]
            existing_attrs = {a.name for a in e.attributes}
            for pa in parent.attributes:
                if pa.name not in existing_attrs:
                    e.attributes.append(pa)
            existing_assocs = {a.attr_name for a in e.associations}
            for pas in parent.associations:
                if pas.attr_name not in existing_assocs:
                    e.associations.append(pas)
            if e.id_strategy == "NONE" and parent.id_strategy != "NONE":
                e.id_strategy = parent.id_strategy
                e.id_column = parent.id_column
        for asoc in e.associations:
            if asoc.kind == "ManyToMany" and not asoc.mapped_by and not asoc.join_table:
                target = ent_map.get(asoc.target_entity)
                inv_tbl = target.table_name if target else to_snake_case(asoc.target_entity)
                asoc.join_table = resolve_join_table_name(e.table_name, inv_tbl)

    # Filter controller_returns to those referencing known entities
    ent_names = {e.name for e in entities if e.kind == "entity"}
    filtered_ctrl: list[ControllerEntityReturn] = []
    for cr in controller_returns:
        raw_r, elem_r = _split_type_raw_elem(cr.return_type)
        if raw_r in ent_names or elem_r in ent_names:
            filtered_ctrl.append(cr)

    model = RepoModel(
        repo_root=str(repo_root),
        cache_key=full_key,
        config=config,
        entities=entities,
        repositories=repositories,
        jpa_calls=jpa_calls,
        controller_entity_returns=filtered_ctrl,
        warnings=warnings,
    )
    ctx.entity_indexes[full_key] = model

    try:
        ctx.settings.cache_dir.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps(_serialize_model(model)), encoding="utf-8")
    except OSError:
        pass

    return model
