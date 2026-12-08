"""
SQL tokenizer, normalizer, SHA-1 fingerprinting, and structural SQL extractor.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Zero external SQL-parser dependencies: handles Hibernate 5 & 6 alias normalization,
IN-list collapsing, string literals with '' escapes, quoted identifiers, paging clauses,
predicates, joins, ORDER BY / GROUP BY, and noise classification.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional

_SQL_KEYWORDS = frozenset({
    "select", "distinct", "all", "from", "where", "and", "or", "not", "in", "is", "null",
    "like", "ilike", "similar", "between", "exists", "case", "when", "then", "else", "end",
    "as", "on", "using", "join", "inner", "left", "right", "full", "outer", "cross", "fetch",
    "first", "next", "rows", "row", "only", "limit", "offset", "top", "order", "by", "asc",
    "desc", "group", "having", "union", "intersect", "except", "insert", "into", "values",
    "update", "set", "delete", "merge", "call", "create", "alter", "drop", "truncate",
    "table", "index", "sequence", "schema", "global", "temporary", "for", "share", "nowait",
    "skip", "locked", "default", "true", "false", "cast", "over", "partition", "with",
})

_DDL_VERBS = frozenset({"create", "alter", "drop", "truncate", "comment", "grant", "revoke"})

# Hibernate 5 table aliases: order0_, items1_, customerpr0_
_HIB5_TABLE_ALIAS_RE = re.compile(r"^[a-z][a-z0-9_]*\d+_$")
# Hibernate 5 column aliases: id1_5_0_, order_nu3_7_, col_0_0_
_HIB5_COL_ALIAS_RE = re.compile(r"^(?:[a-z][a-z0-9_]*\d+_\d+(?:_\d+)?_|col_\d+_\d+_)$")
# Hibernate 6 table aliases: o1_0, i1_0, cp1_0, c1_0
_HIB6_TABLE_ALIAS_RE = re.compile(r"^[a-z]{1,6}\d+_\d+$")

_NOISE_TABLES = frozenset({
    "flyway_schema_history",
    "schema_version",
    "databasechangelog",
    "databasechangeloglock",
    "dual",
})

_NOISE_PREFIXES = (
    "hte_",
    "information_schema.",
    "pg_catalog.",
    "sys.",
)


@dataclass(frozen=True)
class Token:
    kind: str  # word, number, string, qident, bind, op, punct
    value: str
    raw: str


@dataclass(frozen=True)
class PredicateCol:
    table: str
    column: str
    op: str  # "=", "in", "like", "between", "is_null", "cmp", "func"
    function_name: str = ""
    has_leading_wildcard: bool = False


@dataclass(frozen=True)
class JoinCondition:
    left_table: str
    left_col: str
    right_table: str
    right_col: str


@dataclass(frozen=True)
class NormalizedSql:
    origin_comment: str
    normal_form: str
    fingerprint: str
    kind: str  # select, insert, update, delete, merge, call, ddl, other
    tables: tuple[tuple[str, str], ...]  # ((table, alias), ...)
    predicates: tuple[PredicateCol, ...]
    joins: tuple[JoinCondition, ...]
    order_by: tuple[tuple[str, str, str], ...]  # ((table, col, dir), ...)
    group_by: tuple[tuple[str, str], ...]
    in_list_arities: tuple[int, ...]
    is_paged: bool
    has_for_update: bool
    selected_col_count: int
    is_count_query: bool
    is_noise: bool
    noise_reason: str
    param_count: int


def tokenize_sql(sql: str) -> tuple[list[Token], str]:
    """Tokenize SQL into Tokens and extract the leading Hibernate /* ... */ comment if present."""
    tokens: list[Token] = []
    origin_comment = ""
    s = sql or ""
    n = len(s)
    i = 0
    seen_non_comment = False

    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment --
        if ch == "-" and i + 1 < n and s[i + 1] == "-":
            end = s.find("\n", i + 2)
            i = n if end == -1 else end + 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            if end == -1:
                comment_body = s[i + 2 :].strip()
                i = n
            else:
                comment_body = s[i + 2 : end].strip()
                i = end + 2
            if not seen_non_comment and not origin_comment and comment_body:
                origin_comment = " ".join(comment_body.split())
            continue

        seen_non_comment = True

        # Single-quoted string literal ('...''...')
        if ch == "'":
            j = i + 1
            chars: list[str] = []
            while j < n:
                if s[j] == "'":
                    if j + 1 < n and s[j + 1] == "'":
                        chars.append("'")
                        j += 2
                        continue
                    j += 1
                    break
                if s[j] == "\\" and j + 1 < n:
                    chars.append(s[j + 1])
                    j += 2
                    continue
                chars.append(s[j])
                j += 1
            raw = s[i:j]
            tokens.append(Token("string", "".join(chars), raw))
            i = j
            continue

        # Quoted identifiers: "...", `...`, [...]
        if ch in ('"', "`"):
            q = ch
            j = i + 1
            chars = []
            while j < n:
                if s[j] == q:
                    if j + 1 < n and s[j + 1] == q:
                        chars.append(q)
                        j += 2
                        continue
                    j += 1
                    break
                chars.append(s[j])
                j += 1
            raw = s[i:j]
            tokens.append(Token("qident", "".join(chars), raw))
            i = j
            continue

        if ch == "[":
            end = s.find("]", i + 1)
            if end != -1:
                inner = s[i + 1 : end]
                tokens.append(Token("qident", inner, s[i : end + 1]))
                i = end + 1
                continue

        # PostgreSQL cast ::
        if ch == ":" and i + 1 < n and s[i + 1] == ":":
            tokens.append(Token("op", "::", "::"))
            i += 2
            continue

        # Binds: ?, $1, :name
        if ch == "?":
            tokens.append(Token("bind", "?", "?"))
            i += 1
            continue

        if ch == "$" and i + 1 < n and s[i + 1].isdigit():
            j = i + 1
            while j < n and s[j].isdigit():
                j += 1
            raw = s[i:j]
            tokens.append(Token("bind", raw, raw))
            i = j
            continue

        if ch == ":" and i + 1 < n and (s[i + 1].isalpha() or s[i + 1] == "_"):
            j = i + 1
            while j < n and (s[j].isalnum() or s[j] == "_"):
                j += 1
            raw = s[i:j]
            tokens.append(Token("bind", raw, raw))
            i = j
            continue

        # Numbers
        if ch.isdigit():
            j = i + 1
            has_dot = False
            while j < n:
                if s[j].isdigit():
                    j += 1
                elif s[j] == "." and not has_dot and j + 1 < n and s[j + 1].isdigit():
                    has_dot = True
                    j += 1
                else:
                    break
            raw = s[i:j]
            tokens.append(Token("number", raw, raw))
            i = j
            continue

        # Words / identifiers / keywords
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (s[j].isalnum() or s[j] in ("_", "$")):
                j += 1
            raw = s[i:j]
            tokens.append(Token("word", raw.lower(), raw))
            i = j
            continue

        # Two-char operators
        if i + 1 < n and s[i : i + 2] in ("<>", "!=", "<=", ">=", "||"):
            op = s[i : i + 2]
            tokens.append(Token("op", op, op))
            i += 2
            continue

        if ch in ("(", ")", ",", ".", ";"):
            tokens.append(Token("punct", ch, ch))
            i += 1
            continue

        tokens.append(Token("op", ch, ch))
        i += 1

    return tokens, origin_comment


def _ident_name(tok: Token) -> str:
    return tok.value.lower() if tok.kind in ("word", "qident") else ""


def _is_hib_table_alias(name: str) -> bool:
    return bool(_HIB5_TABLE_ALIAS_RE.match(name) or _HIB6_TABLE_ALIAS_RE.match(name))


def _is_hib_col_alias(name: str) -> bool:
    return bool(_HIB5_COL_ALIAS_RE.match(name))


def _detect_kind(tokens: list[Token]) -> str:
    if not tokens:
        return "other"
    first = _ident_name(tokens[0])
    if first == "with":
        for t in tokens[1:]:
            w = _ident_name(t)
            if w in ("select", "insert", "update", "delete", "merge"):
                return w
        return "select"
    if first in ("select", "insert", "update", "delete", "merge", "call"):
        return first
    if first in _DDL_VERBS or first == "pragma":
        return "ddl"
    if first == "explain":
        return "other"
    return "other"


def _extract_tables(tokens: list[Token], kind: str) -> list[tuple[str, str]]:
    """Extract (table_name, alias) pairs in appearance order."""
    tables: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    n = len(tokens)

    def _add(tbl: str, alias: str) -> None:
        if not tbl or tbl in _SQL_KEYWORDS:
            return
        pair = (tbl, alias)
        if pair not in seen:
            seen.add(pair)
            tables.append(pair)

    def _read_table_ref(idx: int) -> tuple[str, str, int]:
        if idx >= n:
            return "", "", idx
        name = _ident_name(tokens[idx])
        if not name or name in _SQL_KEYWORDS or tokens[idx].kind not in ("word", "qident"):
            return "", "", idx
        pos = idx + 1
        # schema.table
        if pos + 1 < n and tokens[pos].value == "." and tokens[pos + 1].kind in ("word", "qident"):
            schema = name
            tbl = _ident_name(tokens[pos + 1])
            full = f"{schema}.{tbl}" if schema != "public" else tbl
            pos += 2
        else:
            full = name

        alias = ""
        if pos < n and _ident_name(tokens[pos]) == "as" and pos + 1 < n and tokens[pos + 1].kind in ("word", "qident"):
            alias = _ident_name(tokens[pos + 1])
            pos += 2
        elif (
            pos < n
            and tokens[pos].kind in ("word", "qident")
            and _ident_name(tokens[pos]) not in _SQL_KEYWORDS
        ):
            alias = _ident_name(tokens[pos])
            pos += 1
        return full, alias, pos

    if kind == "insert":
        for i in range(n - 1):
            if _ident_name(tokens[i]) == "into":
                tbl, alias, _ = _read_table_ref(i + 1)
                _add(tbl, alias)
                break
    elif kind == "update":
        tbl, alias, _ = _read_table_ref(1)
        _add(tbl, alias)
    elif kind == "delete":
        idx = 2 if n > 1 and _ident_name(tokens[1]) == "from" else 1
        tbl, alias, _ = _read_table_ref(idx)
        _add(tbl, alias)

    i = 0
    depth = 0
    in_from = False
    while i < n:
        tok = tokens[i]
        if tok.value == "(":
            depth += 1
            i += 1
            continue
        if tok.value == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        w = _ident_name(tok)
        if w == "from" and depth == 0:
            in_from = True
            tbl, alias, nxt = _read_table_ref(i + 1)
            _add(tbl, alias)
            i = nxt
            continue
        if in_from and depth == 0:
            if w in ("where", "group", "order", "having", "limit", "offset", "fetch", "union", "for"):
                in_from = False
            elif w == "join":
                tbl, alias, nxt = _read_table_ref(i + 1)
                _add(tbl, alias)
                i = nxt
                continue
            elif tok.value == ",":
                tbl, alias, nxt = _read_table_ref(i + 1)
                _add(tbl, alias)
                i = nxt
                continue
        i += 1

    return tables


def _resolve_table(alias_or_tbl: str, alias_map: dict[str, str], default_table: str) -> str:
    if not alias_or_tbl:
        return default_table
    return alias_map.get(alias_or_tbl, alias_or_tbl)


def _extract_clauses(
    tokens: list[Token],
    tables: list[tuple[str, str]],
) -> tuple[list[PredicateCol], list[JoinCondition], list[tuple[str, str, str]], list[tuple[str, str]], list[int], bool, bool, int, bool]:
    alias_map: dict[str, str] = {}
    for tbl, al in tables:
        bare = tbl.split(".")[-1]
        if al:
            alias_map[al] = bare
        alias_map[bare] = bare
    default_table = tables[0][0].split(".")[-1] if tables else ""

    n = len(tokens)
    predicates: list[PredicateCol] = []
    joins: list[JoinCondition] = []
    order_by: list[tuple[str, str, str]] = []
    group_by: list[tuple[str, str]] = []
    in_list_arities: list[int] = []
    is_paged = False
    has_for_update = False
    selected_col_count = 0
    is_count_query = False

    # Count selected columns & detect count(...)
    depth = 0
    in_select = False
    select_commas = 0
    select_has_items = False
    for idx, tok in enumerate(tokens):
        if tok.value == "(":
            depth += 1
        elif tok.value == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            w = _ident_name(tok)
            if w == "select" and not in_select:
                in_select = True
                if idx + 1 < n and _ident_name(tokens[idx + 1]) == "count":
                    is_count_query = True
                continue
            if in_select:
                if w == "from":
                    break
                if tok.value == ",":
                    select_commas += 1
                elif w not in ("distinct", "all"):
                    select_has_items = True
    if select_has_items:
        selected_col_count = select_commas + 1

    # Detect paging and FOR UPDATE
    for idx in range(n):
        w = _ident_name(tokens[idx])
        if w in ("limit", "offset", "rownum"):
            is_paged = True
        elif w == "fetch" and idx + 1 < n and _ident_name(tokens[idx + 1]) in ("first", "next"):
            is_paged = True
        elif w == "top" and idx > 0 and _ident_name(tokens[idx - 1]) in ("select", "distinct"):
            is_paged = True
        elif w == "for" and idx + 1 < n and _ident_name(tokens[idx + 1]) in ("update", "share"):
            has_for_update = True

    def _read_col_ref(idx: int) -> tuple[str, str, int]:
        """Read optional `alias.` + `col` starting at idx."""
        if idx + 2 < n and tokens[idx].kind in ("word", "qident") and tokens[idx + 1].value == "." and tokens[idx + 2].kind in ("word", "qident"):
            tbl = _resolve_table(_ident_name(tokens[idx]), alias_map, default_table)
            col = _ident_name(tokens[idx + 2])
            return tbl, col, idx + 3
        if idx < n and tokens[idx].kind in ("word", "qident") and _ident_name(tokens[idx]) not in _SQL_KEYWORDS:
            return default_table, _ident_name(tokens[idx]), idx + 1
        return "", "", idx

    # Walk clauses
    section = ""
    i = 0
    while i < n:
        w = _ident_name(tokens[i])
        if w in ("on", "where", "having"):
            section = "where" if w in ("where", "having") else "on"
            i += 1
            continue
        if w == "order" and i + 1 < n and _ident_name(tokens[i + 1]) == "by":
            section = "order"
            i += 2
            continue
        if w == "group" and i + 1 < n and _ident_name(tokens[i + 1]) == "by":
            section = "group"
            i += 2
            continue
        if w in ("limit", "offset", "fetch", "for", "union", "intersect", "except"):
            section = ""
            i += 1
            continue

        if section in ("where", "on"):
            # Check func(col) = ...
            if (
                i + 4 < n
                and tokens[i].kind == "word"
                and _ident_name(tokens[i]) not in _SQL_KEYWORDS
                and tokens[i + 1].value == "("
            ):
                fn_name = _ident_name(tokens[i])
                tbl, col, c_end = _read_col_ref(i + 2)
                if col and c_end < n and tokens[c_end].value == ")":
                    after = c_end + 1
                    if after < n and tokens[after].value in ("=", "<>", "!=", "<", ">", "<=", ">=", "like", "ilike", "in"):
                        predicates.append(PredicateCol(table=tbl, column=col, op="func", function_name=fn_name))
                        i = after + 1
                        continue

            tbl, col, c_end = _read_col_ref(i)
            if col and c_end < n:
                nxt_tok = tokens[c_end]
                nxt_w = _ident_name(nxt_tok)
                # Join condition: a.col = b.col
                if nxt_tok.value == "=":
                    rtbl, rcol, r_end = _read_col_ref(c_end + 1)
                    if rcol and (tbl != rtbl or col != rcol) and r_end > c_end + 1 and tokens[c_end + 1].kind in ("word", "qident") and _ident_name(tokens[c_end + 1]) not in ("true", "false"):
                        # Ensure rhs is a column reference (either has dot or is a known table/alias)
                        has_dot = c_end + 2 < n and tokens[c_end + 2].value == "."
                        if has_dot:
                            joins.append(JoinCondition(tbl, col, rtbl, rcol))
                            i = r_end
                            continue
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="="))
                        i = c_end + 1
                        continue
                elif nxt_tok.value in ("<>", "!=", "<", ">", "<=", ">="):
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="cmp"))
                    i = c_end + 1
                    continue
                elif nxt_w == "between":
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="between"))
                    i = c_end + 1
                    continue
                elif nxt_w in ("like", "ilike"):
                    leading_wc = False
                    if c_end + 1 < n and tokens[c_end + 1].kind == "string":
                        val = tokens[c_end + 1].value
                        if val.startswith(("%", "_")):
                            leading_wc = True
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="like", has_leading_wildcard=leading_wc))
                    i = c_end + 1
                    continue
                elif nxt_w == "is" and c_end + 1 < n and (
                    _ident_name(tokens[c_end + 1]) == "null"
                    or (_ident_name(tokens[c_end + 1]) == "not" and c_end + 2 < n and _ident_name(tokens[c_end + 2]) == "null")
                ):
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="is_null"))
                    i = c_end + 2
                    continue
                elif nxt_w == "in" and c_end + 1 < n and tokens[c_end + 1].value == "(":
                    # Count items in IN (...)
                    j = c_end + 2
                    cnt = 0
                    has_item = False
                    inner_depth = 1
                    while j < n and inner_depth > 0:
                        if tokens[j].value == "(":
                            inner_depth += 1
                        elif tokens[j].value == ")":
                            inner_depth -= 1
                            if inner_depth == 0:
                                break
                        elif inner_depth == 1:
                            if tokens[j].value == ",":
                                cnt += 1
                            else:
                                has_item = True
                        j += 1
                    arity = (cnt + 1) if has_item else 0
                    if arity > 0:
                        in_list_arities.append(arity)
                    if section == "where":
                        predicates.append(PredicateCol(table=tbl, column=col, op="in"))
                    i = j + 1
                    continue

        elif section == "order":
            tbl, col, c_end = _read_col_ref(i)
            if col:
                direction = "asc"
                if c_end < n and _ident_name(tokens[c_end]) in ("asc", "desc"):
                    direction = _ident_name(tokens[c_end])
                    c_end += 1
                order_by.append((tbl, col, direction))
                i = c_end
                continue

        elif section == "group":
            tbl, col, c_end = _read_col_ref(i)
            if col:
                group_by.append((tbl, col))
                i = c_end
                continue

        i += 1

    return predicates, joins, order_by, group_by, in_list_arities, is_paged, has_for_update, selected_col_count, is_count_query


def _check_noise(tokens: list[Token], kind: str, tables: list[tuple[str, str]], norm: str) -> tuple[bool, str]:
    if not tokens or not norm:
        return True, "Comment-only / empty SQL"
    if kind == "ddl":
        return True, "DDL / schema statement"
    for tbl, _ in tables:
        tl = tbl.lower()
        if tl in _NOISE_TABLES or any(tl.startswith(pref) for pref in _NOISE_PREFIXES):
            return True, f"Housekeeping / framework table ({tl})"
    if norm in (
        "select ?",
        "select ? from dual",
        "select user()",
        "select current_user()",
        "select current_schema()",
        "select version()",
        "call schema()",
        "set schema ?",
    ):
        return True, "Connection-pool / schema check query"
    if norm.startswith(("select 1", "values 1", "values ?")):
        return True, "Connection-pool health check"
    if len(tokens) >= 2 and _ident_name(tokens[0]) == "set":
        return True, "Session SET statement"
    return False, ""


def _build_normal_form(tokens: list[Token], tables: list[tuple[str, str]]) -> tuple[str, int]:
    """Produce canonical SQL normal form with Hibernate 5/6 aliases -> t0, t1..., literals -> ?, IN collapse."""
    # Collect positional alias mapping for Hibernate generated aliases and explicit table aliases
    alias_remap: dict[str, str] = {}
    alias_counter = 0

    def _register_alias(al: str) -> str:
        nonlocal alias_counter
        if not al:
            return ""
        if al not in alias_remap:
            alias_remap[al] = f"t{alias_counter}"
            alias_counter += 1
        return alias_remap[al]

    for _, al in tables:
        if al:
            _register_alias(al)

    # Also detect any alias.col where alias looks like a Hibernate alias
    n = len(tokens)
    for idx in range(n - 2):
        if tokens[idx].kind in ("word", "qident") and tokens[idx + 1].value == "." and tokens[idx + 2].kind in ("word", "qident"):
            cand = _ident_name(tokens[idx])
            if cand not in alias_remap and _is_hib_table_alias(cand):
                _register_alias(cand)

    # First pass: replace literals/binds, strip Hibernate5 `as col_alias`, normalize aliases
    norm_toks: list[str] = []
    param_count = 0
    i = 0
    while i < n:
        tok = tokens[i]
        w = _ident_name(tok)

        # Strip Hibernate 5 generated `as <col_alias>`
        if w == "as" and i + 1 < n and tokens[i + 1].kind in ("word", "qident"):
            next_w = _ident_name(tokens[i + 1])
            if _is_hib_col_alias(next_w):
                i += 2
                continue

        if tok.kind == "bind":
            param_count += 1
            norm_toks.append("?")
            i += 1
            continue

        if tok.kind in ("string", "number"):
            norm_toks.append("?")
            i += 1
            continue

        # Collapse unary minus before number (`-1` -> `?`)
        if tok.value == "-" and i + 1 < n and tokens[i + 1].kind == "number":
            prev_val = norm_toks[-1] if norm_toks else ""
            if prev_val in ("", "(", ",", "=", "<", ">", "<=", ">=", "<>", "!=", "in", "values"):
                norm_toks.append("?")
                i += 2
                continue

        if tok.kind in ("word", "qident"):
            if w in alias_remap:
                norm_toks.append(alias_remap[w])
            else:
                norm_toks.append(w)
            i += 1
            continue

        norm_toks.append(tok.value)
        i += 1

    # Second pass: collapse `in ( ? , ? , ... )` (2+ items) -> `in ( ?+ )`
    collapsed: list[str] = []
    m = len(norm_toks)
    i = 0
    while i < m:
        if norm_toks[i] == "in" and i + 1 < m and norm_toks[i + 1] == "(":
            j = i + 2
            q_count = 0
            only_q_and_commas = True
            while j < m and norm_toks[j] != ")":
                if norm_toks[j] == "?":
                    q_count += 1
                elif norm_toks[j] != ",":
                    only_q_and_commas = False
                    break
                j += 1
            if only_q_and_commas and j < m and norm_toks[j] == ")" and q_count >= 2:
                collapsed.extend(["in", "(", "?+", ")"])
                i = j + 1
                continue
        collapsed.append(norm_toks[i])
        i += 1

    # Third pass: deduplicate repeated projection items inside top-level SELECT ... FROM
    # (Hibernate 5 emits `t0.order_id, t0.id, t0.id, t0.order_id, ...` for @OneToMany whereas Hibernate 6 emits unique cols)
    if collapsed and collapsed[0] == "select":
        from_idx = -1
        depth = 0
        for idx in range(1, len(collapsed)):
            if collapsed[idx] == "(":
                depth += 1
            elif collapsed[idx] == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and collapsed[idx] == "from":
                from_idx = idx
                break
        if from_idx > 1:
            proj = collapsed[1:from_idx]
            items: list[list[str]] = []
            cur_item: list[str] = []
            pdepth = 0
            for pt in proj:
                if pt == "(":
                    pdepth += 1
                    cur_item.append(pt)
                elif pt == ")":
                    pdepth = max(0, pdepth - 1)
                    cur_item.append(pt)
                elif pt == "," and pdepth == 0:
                    if cur_item:
                        items.append(cur_item)
                        cur_item = []
                else:
                    cur_item.append(pt)
            if cur_item:
                items.append(cur_item)

            deduped_items: list[list[str]] = []
            seen_items: set[tuple[str, ...]] = set()
            for it in items:
                key = tuple(it)
                if key not in seen_items:
                    seen_items.add(key)
                    deduped_items.append(it)

            rebuilt_proj: list[str] = []
            for idx_it, it in enumerate(deduped_items):
                if idx_it > 0:
                    rebuilt_proj.append(",")
                rebuilt_proj.extend(it)
            collapsed = ["select", *rebuilt_proj, *collapsed[from_idx:]]

    # Format cleanly without spaces around `.` and `(`/` )` / `,`
    out_parts: list[str] = []
    for idx, tok_s in enumerate(collapsed):
        if idx == 0:
            out_parts.append(tok_s)
            continue
        prev = collapsed[idx - 1]
        if tok_s in (".", ",", ")", ";", "::") or prev in (".", "(", "::"):
            out_parts.append(tok_s)
        elif tok_s == "(" and prev not in ("in", "values", "and", "or", "where", "on", "not", "exists", ","):
            # Function call like count(t0.id) -> no space before (
            out_parts.append(tok_s)
        else:
            out_parts.append(" " + tok_s)

    return "".join(out_parts).strip(), param_count


def normalize_sql(sql: str) -> NormalizedSql:
    """Parse, normalize, fingerprint, and extract structural metadata from a SQL statement."""
    tokens, origin_comment = tokenize_sql(sql)
    kind = _detect_kind(tokens)
    tables = _extract_tables(tokens, kind)
    predicates, joins, order_by, group_by, in_arities, is_paged, has_for_update, sel_cnt, is_cnt = _extract_clauses(
        tokens, tables
    )
    normal_form, param_count = _build_normal_form(tokens, tables)
    is_noise, noise_reason = _check_noise(tokens, kind, tables, normal_form)
    fp = hashlib.sha1(normal_form.encode("utf-8")).hexdigest()[:12]

    return NormalizedSql(
        origin_comment=origin_comment,
        normal_form=normal_form,
        fingerprint=fp,
        kind=kind,
        tables=tuple(tables),
        predicates=tuple(predicates),
        joins=tuple(joins),
        order_by=tuple(order_by),
        group_by=tuple(group_by),
        in_list_arities=tuple(in_arities),
        is_paged=is_paged,
        has_for_update=has_for_update,
        selected_col_count=sel_cnt,
        is_count_query=is_cnt,
        is_noise=is_noise,
        noise_reason=noise_reason,
        param_count=param_count,
    )


def shorten_sql_preview(normal_sql: str, max_len: int = 110) -> str:
    """Shorten long SELECT column lists with `…` for display while keeping FROM/WHERE/ORDER intact."""
    s = " ".join((normal_sql or "").split())
    if len(s) <= max_len:
        return s
    m = re.match(r"^(select(?:\s+distinct)?\s+)(.+?)(\s+from\s+.+)$", s, re.IGNORECASE)
    if m and len(m.group(2)) > 28:
        cols = m.group(2)
        first_col = cols.split(",", 1)[0].strip()
        short = f"{m.group(1)}{first_col}, …{m.group(3)}"
        if len(short) <= max_len:
            return short
        return short[: max_len - 1] + "…"
    return s[: max_len - 1] + "…"
