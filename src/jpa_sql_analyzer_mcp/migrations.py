"""
Database index & foreign-key extractor across JPA entities, Flyway SQL migrations,
and Liquibase changelogs (XML, YAML, JSON).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from jpa_sql_analyzer_mcp.entities import RepoModel
from jpa_sql_analyzer_mcp.safety import resolve_allowed, walk_allowed

if TYPE_CHECKING:
    from jpa_sql_analyzer_mcp.context import JpaContext

_FLYWAY_VER_RE = re.compile(r"^V([0-9]+(?:\.[0-9]+)*)__(.+)\.sql$", re.IGNORECASE)
_FLYWAY_REP_RE = re.compile(r"^R__(.+)\.sql$", re.IGNORECASE)

_CREATE_INDEX_RE = re.compile(
    r"CREATE\s+(?:(UNIQUE)\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"
    r"([A-Za-z0-9_.\"`\[\]]+)\s+ON\s+([A-Za-z0-9_.\"`\[\]]+)\s*(?:USING\s+\w+\s*)?\(([^)]+)\)",
    re.IGNORECASE,
)
_DROP_INDEX_RE = re.compile(
    r"DROP\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?([A-Za-z0-9_.\"`\[\]]+)"
    r"(?:\s+ON\s+([A-Za-z0-9_.\"`\[\]]+))?",
    re.IGNORECASE,
)
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"`\[\]]+)\s*\(",
    re.IGNORECASE,
)
_ALTER_ADD_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?([A-Za-z0-9_.\"`\[\]]+)\s+ADD\s+"
    r"(?:CONSTRAINT\s+[A-Za-z0-9_.\"`\[\]]+\s+)?"
    r"(PRIMARY\s+KEY|UNIQUE|FOREIGN\s+KEY)\s*\(([^)]+)\)"
    r"(?:\s+REFERENCES\s+([A-Za-z0-9_.\"`\[\]]+)\s*(?:\(([^)]+)\))?)?",
    re.IGNORECASE,
)
_INLINE_FK_RE = re.compile(
    r"^([A-Za-z0-9_\"`\[\]]+)\s+\S+.*?\bREFERENCES\s+([A-Za-z0-9_.\"`\[\]]+)\s*(?:\(([^)]+)\))?",
    re.IGNORECASE,
)
_INLINE_PK_RE = re.compile(r"\bPRIMARY\s+KEY\b", re.IGNORECASE)
_INLINE_UNIQUE_RE = re.compile(r"\bUNIQUE\b", re.IGNORECASE)
_TBL_CONSTRAINT_PK_RE = re.compile(r"PRIMARY\s+KEY\s*\(([^)]+)\)", re.IGNORECASE)
_TBL_CONSTRAINT_UNIQUE_RE = re.compile(r"UNIQUE\s*\(([^)]+)\)", re.IGNORECASE)
_TBL_CONSTRAINT_FK_RE = re.compile(
    r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([A-Za-z0-9_.\"`\[\]]+)\s*(?:\(([^)]+)\))?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class KnownIndex:
    name: str
    table: str
    columns: tuple[str, ...]
    unique: bool
    source: str  # "flyway", "liquibase", "entity"
    location: str  # file:line
    is_primary: bool = False


@dataclass(frozen=True)
class KnownForeignKey:
    table: str
    column: str
    ref_table: str
    ref_column: str
    location: str


@dataclass
class SchemaIndexModel:
    indexes_by_table: dict[str, list[KnownIndex]] = field(default_factory=dict)
    foreign_keys_by_table: dict[str, list[KnownForeignKey]] = field(default_factory=dict)
    highest_flyway_version: int = 0
    migration_tool: str = "entities"  # flyway | liquibase | entities
    migration_files: list[str] = field(default_factory=list)

    def covers_columns(self, table: str, cols: list[str]) -> Optional[KnownIndex]:
        """Return a KnownIndex whose leading columns cover `cols` (leftmost-prefix B-tree rule)."""
        tl = table.lower().split(".")[-1]
        want = [c.lower() for c in cols if c]
        if not want:
            return None
        for idx in self.indexes_by_table.get(tl, ()):
            if len(idx.columns) < len(want):
                continue
            if [c.lower() for c in idx.columns[: len(want)]] == want:
                return idx
        return None

    def covers_any_prefix_for_set(self, table: str, eq_cols: list[str]) -> Optional[KnownIndex]:
        """For equality predicates (order-independent), match if index prefix consists of a subset of `eq_cols`."""
        tl = table.lower().split(".")[-1]
        eq_set = {c.lower() for c in eq_cols if c}
        if not eq_set:
            return None
        # Prefer an index whose leading columns are all in eq_set (covering all or most of eq_set)
        best: Optional[KnownIndex] = None
        best_len = 0
        for idx in self.indexes_by_table.get(tl, ()):
            if not idx.columns:
                continue
            if idx.columns[0].lower() in eq_set:
                matched_prefix = 0
                for ic in idx.columns:
                    if ic.lower() in eq_set:
                        matched_prefix += 1
                    else:
                        break
                if matched_prefix == len(eq_set):
                    return idx
                if matched_prefix > best_len:
                    best = idx
                    best_len = matched_prefix
        return best


def _clean_ident(raw: str) -> str:
    s = (raw or "").strip()
    if "." in s:
        s = s.split(".")[-1]
    return s.strip('"').strip("`").strip("[").strip("]").lower()


def _parse_col_list(raw: str) -> tuple[str, ...]:
    cols: list[str] = []
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        # Strip ASC/DESC/NULLS LAST or expression wrapper
        tok = p.split()[0]
        cleaned = _clean_ident(tok)
        if cleaned:
            cols.append(cleaned)
    return tuple(cols)


def _strip_sql_comments_keep_lines(sql: str) -> str:
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        if sql[i : i + 2] == "--":
            end = sql.find("\n", i)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
        elif sql[i : i + 2] == "/*":
            end = sql.find("*/", i + 2)
            if end == -1:
                break
            out.extend("\n" if ch == "\n" else " " for ch in sql[i : end + 2])
            i = end + 2
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _split_top_level_commas(body: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in body:
        if ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        items.append("".join(cur).strip())
    return items


def _apply_sql_ddl(
    sql_text: str,
    rel_file: str,
    source_tag: str,
    indexes: list[KnownIndex],
    fks: list[KnownForeignKey],
) -> None:
    cleaned = _strip_sql_comments_keep_lines(sql_text)

    # 1. CREATE TABLE ...
    for tm in _CREATE_TABLE_RE.finditer(cleaned):
        tbl = _clean_ident(tm.group(1))
        open_idx = tm.end() - 1
        depth = 0
        j = open_idx
        while j < len(cleaned):
            if cleaned[j] == "(":
                depth += 1
            elif cleaned[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = cleaned[open_idx + 1 : j]
        base_line = _line_at(cleaned, tm.start())
        offset_cursor = 0
        for item in _split_top_level_commas(body):
            item_pos = body.find(item, offset_cursor)
            if item_pos != -1:
                offset_cursor = item_pos + len(item)
                ln = base_line + body[:item_pos].count("\n")
            else:
                ln = base_line
            loc = f"{rel_file}:{ln}"
            upper = item.upper().lstrip()
            if upper.startswith(("CONSTRAINT ", "PRIMARY KEY", "UNIQUE", "FOREIGN KEY", "CHECK ")):
                pm = _TBL_CONSTRAINT_PK_RE.search(item)
                if pm:
                    cols = _parse_col_list(pm.group(1))
                    if cols:
                        indexes.append(KnownIndex(f"pk_{tbl}", tbl, cols, True, source_tag, loc, is_primary=True))
                um = _TBL_CONSTRAINT_UNIQUE_RE.search(item)
                if um:
                    cols = _parse_col_list(um.group(1))
                    if cols:
                        indexes.append(KnownIndex(f"uq_{tbl}_{'_'.join(cols)}", tbl, cols, True, source_tag, loc))
                fm = _TBL_CONSTRAINT_FK_RE.search(item)
                if fm:
                    fcols = _parse_col_list(fm.group(1))
                    rtbl = _clean_ident(fm.group(2))
                    rcols = _parse_col_list(fm.group(3) or "id")
                    for fc in fcols:
                        fks.append(KnownForeignKey(tbl, fc, rtbl, rcols[0] if rcols else "id", loc))
                continue

            col_tok = _clean_ident(item.split()[0]) if item.split() else ""
            if not col_tok:
                continue
            if _INLINE_PK_RE.search(item):
                indexes.append(KnownIndex(f"pk_{tbl}", tbl, (col_tok,), True, source_tag, loc, is_primary=True))
            elif _INLINE_UNIQUE_RE.search(item):
                indexes.append(KnownIndex(f"uq_{tbl}_{col_tok}", tbl, (col_tok,), True, source_tag, loc))
            ifm = _INLINE_FK_RE.match(item)
            if ifm:
                rtbl = _clean_ident(ifm.group(2))
                rcol = _clean_ident(ifm.group(3) or "id")
                fks.append(KnownForeignKey(tbl, col_tok, rtbl, rcol, loc))

    # 2. CREATE INDEX / DROP INDEX / ALTER TABLE (applied in statement order!)
    events: list[tuple[int, str, re.Match[str]]] = []
    for m in _CREATE_INDEX_RE.finditer(cleaned):
        events.append((m.start(), "create_idx", m))
    for m in _DROP_INDEX_RE.finditer(cleaned):
        events.append((m.start(), "drop_idx", m))
    for m in _ALTER_ADD_RE.finditer(cleaned):
        events.append((m.start(), "alter", m))
    events.sort(key=lambda e: e[0])

    for pos, kind, m in events:
        ln = _line_at(cleaned, pos)
        loc = f"{rel_file}:{ln}"
        if kind == "create_idx":
            uniq = bool(m.group(1))
            iname = _clean_ident(m.group(2))
            tbl = _clean_ident(m.group(3))
            cols = _parse_col_list(m.group(4))
            if cols:
                indexes.append(KnownIndex(iname, tbl, cols, uniq, source_tag, loc))
        elif kind == "drop_idx":
            iname = _clean_ident(m.group(1))
            tbl = _clean_ident(m.group(2) or "")
            indexes[:] = [
                ix
                for ix in indexes
                if not (ix.name.lower() == iname and (not tbl or ix.table == tbl))
            ]
        elif kind == "alter":
            tbl = _clean_ident(m.group(1))
            ctype = " ".join(m.group(2).upper().split())
            cols = _parse_col_list(m.group(3))
            if ctype == "PRIMARY KEY" and cols:
                indexes.append(KnownIndex(f"pk_{tbl}", tbl, cols, True, source_tag, loc, is_primary=True))
            elif ctype == "UNIQUE" and cols:
                indexes.append(KnownIndex(f"uq_{tbl}_{'_'.join(cols)}", tbl, cols, True, source_tag, loc))
            elif ctype == "FOREIGN KEY" and cols:
                rtbl = _clean_ident(m.group(4) or "")
                rcols = _parse_col_list(m.group(5) or "id")
                for fc in cols:
                    fks.append(KnownForeignKey(tbl, fc, rtbl, rcols[0] if rcols else "id", loc))


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _apply_liquibase_xml(
    xml_path: Path,
    repo_root: Path,
    allowed_roots: tuple[Path, ...],
    indexes: list[KnownIndex],
    fks: list[KnownForeignKey],
    visited: set[Path],
    mig_files: list[str],
) -> None:
    resolved = xml_path.resolve()
    if resolved in visited or not resolved.exists():
        return
    visited.add(resolved)
    rel = resolved.relative_to(repo_root).as_posix()
    mig_files.append(rel)

    txt = resolved.read_text(encoding="utf-8", errors="replace")
    if "<!DOCTYPE" in txt or "<!ENTITY" in txt:
        return
    try:
        root = ET.fromstring(txt)
    except ET.ParseError:
        return

    resources_root = resolved.parent
    # Try finding src/main/resources parent for classpath-relative includes
    for p in resolved.parents:
        if p.name == "resources":
            resources_root = p
            break

    for el in root:
        tag = _strip_ns(el.tag)
        if tag == "include":
            inc_file = el.attrib.get("file", "").strip()
            if inc_file:
                cand = (resources_root / inc_file) if (resources_root / inc_file).exists() else (resolved.parent / inc_file)
                try:
                    safe_cand = resolve_allowed(cand, allowed_roots)
                except Exception:
                    continue
                if safe_cand.suffix.lower() == ".xml":
                    _apply_liquibase_xml(safe_cand, repo_root, allowed_roots, indexes, fks, visited, mig_files)
                elif safe_cand.suffix.lower() in (".yml", ".yaml"):
                    _apply_liquibase_yaml(safe_cand, repo_root, allowed_roots, indexes, fks, visited, mig_files)
                elif safe_cand.suffix.lower() == ".json":
                    _apply_liquibase_json(safe_cand, repo_root, indexes, fks, mig_files)
                elif safe_cand.suffix.lower() == ".sql":
                    _apply_sql_ddl(safe_cand.read_text(encoding="utf-8", errors="replace"), safe_cand.relative_to(repo_root).as_posix(), "liquibase", indexes, fks)
        elif tag == "includeAll":
            inc_dir = el.attrib.get("path", "").strip()
            if inc_dir:
                cand_dir = (resources_root / inc_dir) if (resources_root / inc_dir).exists() else (resolved.parent / inc_dir)
                if cand_dir.is_dir():
                    for child in sorted(cand_dir.iterdir()):
                        if child.suffix.lower() == ".xml":
                            _apply_liquibase_xml(child, repo_root, allowed_roots, indexes, fks, visited, mig_files)
                        elif child.suffix.lower() in (".yml", ".yaml"):
                            _apply_liquibase_yaml(child, repo_root, allowed_roots, indexes, fks, visited, mig_files)
        elif tag == "changeSet":
            for ch in el:
                ctag = _strip_ns(ch.tag)
                if ctag == "createIndex":
                    tbl = _clean_ident(ch.attrib.get("tableName", ""))
                    iname = _clean_ident(ch.attrib.get("indexName", ""))
                    uniq = ch.attrib.get("unique", "false").lower() == "true"
                    cols = tuple(
                        _clean_ident(c.attrib.get("name", ""))
                        for c in ch
                        if _strip_ns(c.tag) == "column" and c.attrib.get("name")
                    )
                    if tbl and cols:
                        indexes.append(KnownIndex(iname or f"idx_{tbl}_{'_'.join(cols)}", tbl, cols, uniq, "liquibase", rel))
                elif ctag == "dropIndex":
                    iname = _clean_ident(ch.attrib.get("indexName", ""))
                    tbl = _clean_ident(ch.attrib.get("tableName", ""))
                    indexes[:] = [ix for ix in indexes if not (ix.name.lower() == iname and (not tbl or ix.table == tbl))]
                elif ctag == "addPrimaryKey":
                    tbl = _clean_ident(ch.attrib.get("tableName", ""))
                    cols = _parse_col_list(ch.attrib.get("columnNames", ""))
                    if tbl and cols:
                        indexes.append(KnownIndex(f"pk_{tbl}", tbl, cols, True, "liquibase", rel, is_primary=True))
                elif ctag == "addUniqueConstraint":
                    tbl = _clean_ident(ch.attrib.get("tableName", ""))
                    cols = _parse_col_list(ch.attrib.get("columnNames", ""))
                    cname = _clean_ident(ch.attrib.get("constraintName", ""))
                    if tbl and cols:
                        indexes.append(KnownIndex(cname or f"uq_{tbl}_{'_'.join(cols)}", tbl, cols, True, "liquibase", rel))
                elif ctag == "addForeignKeyConstraint":
                    tbl = _clean_ident(ch.attrib.get("baseTableName", ""))
                    bcols = _parse_col_list(ch.attrib.get("baseColumnNames", ""))
                    rtbl = _clean_ident(ch.attrib.get("referencedTableName", ""))
                    rcols = _parse_col_list(ch.attrib.get("referencedColumnNames", "") or "id")
                    for fc in bcols:
                        fks.append(KnownForeignKey(tbl, fc, rtbl, rcols[0] if rcols else "id", rel))
                elif ctag == "createTable":
                    tbl = _clean_ident(ch.attrib.get("tableName", ""))
                    for col in ch:
                        if _strip_ns(col.tag) != "column":
                            continue
                        cname = _clean_ident(col.attrib.get("name", ""))
                        for con in col:
                            if _strip_ns(con.tag) == "constraints":
                                if con.attrib.get("primaryKey", "false").lower() == "true":
                                    indexes.append(KnownIndex(f"pk_{tbl}", tbl, (cname,), True, "liquibase", rel, is_primary=True))
                                elif con.attrib.get("unique", "false").lower() == "true":
                                    indexes.append(KnownIndex(f"uq_{tbl}_{cname}", tbl, (cname,), True, "liquibase", rel))
                                if con.attrib.get("references"):
                                    ref = con.attrib["references"]
                                    rm = re.match(r"([A-Za-z0-9_.\"`]+)\s*\(([^)]+)\)", ref)
                                    if rm:
                                        fks.append(KnownForeignKey(tbl, cname, _clean_ident(rm.group(1)), _clean_ident(rm.group(2)), rel))
                elif ctag == "sql":
                    if ch.text:
                        _apply_sql_ddl(ch.text, rel, "liquibase", indexes, fks)


def _apply_liquibase_yaml(
    yml_path: Path,
    repo_root: Path,
    allowed_roots: tuple[Path, ...],
    indexes: list[KnownIndex],
    fks: list[KnownForeignKey],
    visited: set[Path],
    mig_files: list[str],
) -> None:
    """Line-oriented Liquibase YAML changelog extractor (pure stdlib, no PyYAML dependency)."""
    resolved = yml_path.resolve()
    if resolved in visited or not resolved.exists():
        return
    visited.add(resolved)
    rel = resolved.relative_to(repo_root).as_posix()
    mig_files.append(rel)

    text = resolved.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    n = len(lines)
    i = 0

    def _kv(line: str) -> tuple[str, str]:
        s = line.strip().lstrip("-").strip()
        if ":" not in s:
            return "", ""
        k, _, v = s.partition(":")
        return k.strip(), v.strip().strip('"').strip("'")

    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("- include:") or stripped == "include:":
            j = i + 1
            while j < n and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > len(lines[i]) - len(lines[i].lstrip())):
                k, v = _kv(lines[j])
                if k == "file" and v:
                    cand = resolved.parent / v
                    if cand.exists() and cand.suffix.lower() in (".yml", ".yaml"):
                        _apply_liquibase_yaml(cand, repo_root, allowed_roots, indexes, fks, visited, mig_files)
                j += 1
            i = j
            continue

        if "createIndex:" in stripped:
            base_ind = len(lines[i]) - len(lines[i].lstrip())
            tbl = iname = ""
            uniq = False
            cols: list[str] = []
            j = i + 1
            while j < n:
                ln = lines[j]
                if not ln.strip():
                    j += 1
                    continue
                ind = len(ln) - len(ln.lstrip())
                if ind <= base_ind and not ln.strip().startswith("-"):
                    break
                if ind < base_ind:
                    break
                k, v = _kv(ln)
                if k == "tableName":
                    tbl = _clean_ident(v)
                elif k == "indexName":
                    iname = _clean_ident(v)
                elif k == "unique":
                    uniq = v.lower() == "true"
                elif k == "name" and v:
                    cols.append(_clean_ident(v))
                j += 1
            if tbl and cols:
                indexes.append(KnownIndex(iname or f"idx_{tbl}_{'_'.join(cols)}", tbl, tuple(cols), uniq, "liquibase", f"{rel}:{i+1}"))
            i = j
            continue

        if "dropIndex:" in stripped:
            base_ind = len(lines[i]) - len(lines[i].lstrip())
            tbl = iname = ""
            j = i + 1
            while j < n:
                ln = lines[j]
                if not ln.strip():
                    j += 1
                    continue
                if len(ln) - len(ln.lstrip()) <= base_ind and not ln.strip().startswith("-"):
                    break
                k, v = _kv(ln)
                if k == "tableName":
                    tbl = _clean_ident(v)
                elif k == "indexName":
                    iname = _clean_ident(v)
                j += 1
            if iname:
                indexes[:] = [ix for ix in indexes if not (ix.name.lower() == iname and (not tbl or ix.table == tbl))]
            i = j
            continue

        if "addUniqueConstraint:" in stripped or "addPrimaryKey:" in stripped:
            is_pk = "addPrimaryKey:" in stripped
            base_ind = len(lines[i]) - len(lines[i].lstrip())
            tbl = cname = ""
            cols_tup: tuple[str, ...] = ()
            j = i + 1
            while j < n:
                ln = lines[j]
                if not ln.strip():
                    j += 1
                    continue
                if len(ln) - len(ln.lstrip()) <= base_ind and not ln.strip().startswith("-"):
                    break
                k, v = _kv(ln)
                if k == "tableName":
                    tbl = _clean_ident(v)
                elif k == "constraintName":
                    cname = _clean_ident(v)
                elif k == "columnNames":
                    cols_tup = _parse_col_list(v)
                j += 1
            if tbl and cols_tup:
                indexes.append(
                    KnownIndex(
                        cname or (f"pk_{tbl}" if is_pk else f"uq_{tbl}_{'_'.join(cols_tup)}"),
                        tbl,
                        cols_tup,
                        True,
                        "liquibase",
                        f"{rel}:{i+1}",
                        is_primary=is_pk,
                    )
                )
            i = j
            continue

        if "addForeignKeyConstraint:" in stripped:
            base_ind = len(lines[i]) - len(lines[i].lstrip())
            tbl = rtbl = ""
            bcols: tuple[str, ...] = ()
            rcols: tuple[str, ...] = ("id",)
            j = i + 1
            while j < n:
                ln = lines[j]
                if not ln.strip():
                    j += 1
                    continue
                if len(ln) - len(ln.lstrip()) <= base_ind and not ln.strip().startswith("-"):
                    break
                k, v = _kv(ln)
                if k == "baseTableName":
                    tbl = _clean_ident(v)
                elif k == "baseColumnNames":
                    bcols = _parse_col_list(v)
                elif k == "referencedTableName":
                    rtbl = _clean_ident(v)
                elif k == "referencedColumnNames" and v:
                    rcols = _parse_col_list(v)
                j += 1
            for fc in bcols:
                fks.append(KnownForeignKey(tbl, fc, rtbl, rcols[0] if rcols else "id", f"{rel}:{i+1}"))
            i = j
            continue

        if "sql:" in stripped:
            _, v = _kv(lines[i])
            if v and v not in ("|", ">"):
                _apply_sql_ddl(v, f"{rel}:{i+1}", "liquibase", indexes, fks)
            else:
                # Multi-line YAML block scalar
                base_ind = len(lines[i]) - len(lines[i].lstrip())
                buf: list[str] = []
                j = i + 1
                while j < n:
                    ln = lines[j]
                    if ln.strip() and len(ln) - len(ln.lstrip()) <= base_ind:
                        break
                    buf.append(ln.strip())
                    j += 1
                if buf:
                    _apply_sql_ddl("\n".join(buf), f"{rel}:{i+1}", "liquibase", indexes, fks)
                i = j
                continue

        i += 1


def _apply_liquibase_json(
    json_path: Path,
    repo_root: Path,
    indexes: list[KnownIndex],
    fks: list[KnownForeignKey],
    mig_files: list[str],
) -> None:
    rel = json_path.relative_to(repo_root).as_posix()
    mig_files.append(rel)
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    for entry in data.get("databaseChangeLog", []):
        cs = entry.get("changeSet") if isinstance(entry, dict) else None
        if not isinstance(cs, dict):
            continue
        for ch in cs.get("changes", []):
            if not isinstance(ch, dict):
                continue
            if "createIndex" in ch:
                ci = ch["createIndex"]
                tbl = _clean_ident(ci.get("tableName", ""))
                iname = _clean_ident(ci.get("indexName", ""))
                uniq = bool(ci.get("unique", False))
                cols = tuple(_clean_ident(c.get("column", {}).get("name", "") if "column" in c else c.get("name", "")) for c in ci.get("columns", []))
                cols = tuple(c for c in cols if c)
                if tbl and cols:
                    indexes.append(KnownIndex(iname or f"idx_{tbl}_{'_'.join(cols)}", tbl, cols, uniq, "liquibase", rel))
            elif "dropIndex" in ch:
                di = ch["dropIndex"]
                iname = _clean_ident(di.get("indexName", ""))
                tbl = _clean_ident(di.get("tableName", ""))
                indexes[:] = [ix for ix in indexes if not (ix.name.lower() == iname and (not tbl or ix.table == tbl))]
            elif "sql" in ch:
                raw_sql = ch["sql"].get("sql", "") if isinstance(ch["sql"], dict) else str(ch["sql"])
                if raw_sql:
                    _apply_sql_ddl(raw_sql, rel, "liquibase", indexes, fks)


def collect_schema_indexes(repo_path: str | Path, repo_model: RepoModel, ctx: "JpaContext") -> SchemaIndexModel:
    """Collect indexes and foreign keys from JPA entities, Flyway SQL migrations, and Liquibase changelogs."""
    repo_root = resolve_allowed(repo_path, ctx.settings.allowed_roots)
    all_files, _ = walk_allowed(repo_root, ctx.settings.allowed_roots, include_build_dirs=False)

    indexes: list[KnownIndex] = []
    fks: list[KnownForeignKey] = []
    mig_files: list[str] = []
    highest_flyway = 0
    mig_tool = "entities"

    # 1. Entity annotations
    for ent in repo_model.entities:
        if ent.kind != "entity":
            continue
        tbl = ent.table_name.lower()
        for attr in ent.attributes:
            loc = f"{ent.file}:{attr.line or ent.line}"
            if attr.is_id:
                indexes.append(KnownIndex(f"pk_{tbl}", tbl, (attr.column_name,), True, "entity", loc, is_primary=True))
            elif attr.unique:
                indexes.append(KnownIndex(f"uq_{tbl}_{attr.column_name}", tbl, (attr.column_name,), True, "entity", loc))
        for ix in ent.table_indexes:
            indexes.append(KnownIndex(ix.name or f"idx_{tbl}_{'_'.join(ix.columns)}", tbl, tuple(ix.columns), ix.unique, "entity", f"{ent.file}:{ix.line}"))
        for ucols in ent.unique_constraints:
            indexes.append(KnownIndex(f"uq_{tbl}_{'_'.join(ucols)}", tbl, tuple(ucols), True, "entity", f"{ent.file}:{ent.line}"))
        for asoc in ent.associations:
            if asoc.kind in ("ManyToOne", "OneToOne") and not asoc.mapped_by and asoc.join_column:
                ref_ent = repo_model.entity_by_name(asoc.target_entity)
                ref_tbl = ref_ent.table_name if ref_ent else asoc.target_entity.lower()
                fks.append(KnownForeignKey(tbl, asoc.join_column, ref_tbl, asoc.referenced_column, f"{ent.file}:{asoc.line}"))

    # 2. Flyway migrations sorted by version
    flyway_versioned: list[tuple[tuple[int, ...], Path]] = []
    flyway_repeatables: list[Path] = []
    for p in all_files:
        rel = p.relative_to(repo_root).as_posix()
        if "/target/" in "/" + rel or "/build/" in "/" + rel:
            continue
        if p.suffix.lower() != ".sql":
            continue
        vm = _FLYWAY_VER_RE.match(p.name)
        if vm:
            ver_parts = tuple(int(x) for x in vm.group(1).split("."))
            flyway_versioned.append((ver_parts, p))
            highest_flyway = max(highest_flyway, ver_parts[0])
        elif _FLYWAY_REP_RE.match(p.name):
            flyway_repeatables.append(p)

    flyway_versioned.sort(key=lambda pair: (pair[0], pair[1].name))
    for _, fp in flyway_versioned:
        mig_tool = "flyway"
        rel = fp.relative_to(repo_root).as_posix()
        mig_files.append(rel)
        _apply_sql_ddl(fp.read_text(encoding="utf-8", errors="replace"), rel, "flyway", indexes, fks)
    for fp in sorted(flyway_repeatables, key=lambda x: x.name):
        mig_tool = "flyway"
        rel = fp.relative_to(repo_root).as_posix()
        mig_files.append(rel)
        _apply_sql_ddl(fp.read_text(encoding="utf-8", errors="replace"), rel, "flyway", indexes, fks)

    # 3. Liquibase changelogs
    visited: set[Path] = set()
    liq_candidates = [
        p
        for p in all_files
        if (
            "changelog" in p.name.lower()
            or "/db/changelog/" in "/" + p.relative_to(repo_root).as_posix().lower()
            or (repo_model.config.liquibase_change_log and repo_model.config.liquibase_change_log.endswith(p.name))
        )
        and p.suffix.lower() in (".xml", ".yml", ".yaml", ".json")
    ]
    for lp in sorted(liq_candidates):
        if lp.resolve() in visited:
            continue
        if mig_tool == "entities":
            mig_tool = "liquibase"
        if lp.suffix.lower() == ".xml":
            _apply_liquibase_xml(lp, repo_root, ctx.settings.allowed_roots, indexes, fks, visited, mig_files)
        elif lp.suffix.lower() in (".yml", ".yaml"):
            _apply_liquibase_yaml(lp, repo_root, ctx.settings.allowed_roots, indexes, fks, visited, mig_files)
        elif lp.suffix.lower() == ".json":
            _apply_liquibase_json(lp, repo_root, indexes, fks, mig_files)

    # Deduplicate identical indexes per table (preserving migration over entity location when same columns)
    by_table: dict[str, list[KnownIndex]] = {}
    for ix in indexes:
        by_table.setdefault(ix.table, [])
        existing = [e for e in by_table[ix.table] if e.columns == ix.columns]
        if existing:
            if existing[0].source == "entity" and ix.source != "entity":
                by_table[ix.table].remove(existing[0])
                by_table[ix.table].append(ix)
        else:
            by_table[ix.table].append(ix)

    fk_by_table: dict[str, list[KnownForeignKey]] = {}
    seen_fk: set[tuple[str, str]] = set()
    for fk in fks:
        if (fk.table, fk.column) not in seen_fk:
            seen_fk.add((fk.table, fk.column))
            fk_by_table.setdefault(fk.table, []).append(fk)

    return SchemaIndexModel(
        indexes_by_table=by_table,
        foreign_keys_by_table=fk_by_table,
        highest_flyway_version=highest_flyway,
        migration_tool=mig_tool,
        migration_files=mig_files,
    )
