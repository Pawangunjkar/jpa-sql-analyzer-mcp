"""
JPA / Spring Boot physical naming strategies: camelCase <-> snake_case,
explicit annotation overrides, and default join-column / join-table resolution.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re

_CAMEL_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")

STANDARD_NAMING_CLASS = "PhysicalNamingStrategyStandardImpl"
CAMEL_TO_UNDERSCORE_CLASS = "CamelCaseToUnderscoresNamingStrategy"
SPRING_PHYSICAL_CLASS = "SpringPhysicalNamingStrategy"


def to_snake_case(name: str) -> str:
    """Convert Java camelCase/PascalCase identifier to Hibernate CamelCaseToUnderscoresNamingStrategy snake_case."""
    s = (name or "").strip()
    if not s:
        return ""
    s = _CAMEL_2_RE.sub(r"\1_\2", s)
    s = _CAMEL_1_RE.sub(r"\1_\2", s)
    return s.lower()


def classify_naming_strategy(strategy_value: str) -> tuple[str, bool]:
    """Return (mode, is_unknown_custom) where mode is 'snake_case' or 'standard'."""
    raw = (strategy_value or "").strip()
    if not raw:
        return "snake_case", False
    simple = raw.rsplit(".", 1)[-1]
    if simple in (CAMEL_TO_UNDERSCORE_CLASS, SPRING_PHYSICAL_CLASS):
        return "snake_case", False
    if simple == STANDARD_NAMING_CLASS:
        return "standard", False
    return "snake_case", True


def resolve_physical_name(
    logical_name: str,
    explicit_name: str = "",
    *,
    naming_mode: str = "snake_case",
) -> str:
    """Resolve an entity/attribute name to its physical SQL identifier."""
    if explicit_name.strip():
        return explicit_name.strip().strip('"').strip("`").lower()
    if naming_mode == "standard":
        return (logical_name or "").strip().lower()
    return to_snake_case(logical_name)


def resolve_join_column_name(
    attr_name: str,
    explicit_join_col: str = "",
    referenced_pk_col: str = "id",
    *,
    naming_mode: str = "snake_case",
) -> str:
    """Resolve physical FK column name (<attribute>_<referenced_pk_col> by JPA default)."""
    if explicit_join_col.strip():
        return explicit_join_col.strip().strip('"').strip("`").lower()
    base = resolve_physical_name(attr_name, naming_mode=naming_mode)
    pk = (referenced_pk_col or "id").strip().lower()
    return f"{base}_{pk}" if base else pk


def resolve_join_table_name(
    owner_table: str,
    inverse_table: str,
    explicit_join_table: str = "",
) -> str:
    """Resolve physical @JoinTable name (<owner>_<inverse> by JPA default)."""
    if explicit_join_table.strip():
        return explicit_join_table.strip().strip('"').strip("`").lower()
    return f"{owner_table}_{inverse_table}".lower()
