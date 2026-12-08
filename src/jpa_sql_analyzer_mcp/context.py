"""
Configuration settings and shared runtime context for jpa-sql-analyzer-mcp.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

VALID_DIALECTS = frozenset({"postgresql", "mysql", "mariadb", "sqlite", "oracle", "sqlserver", "h2"})


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _parse_allowed_roots(raw: str) -> tuple[Path, ...]:
    if not raw.strip():
        return (Path.cwd().resolve(),)
    roots: list[Path] = []
    for part in raw.split(os.pathsep):
        cleaned = part.strip()
        if not cleaned:
            continue
        expanded = Path(cleaned).expanduser()
        try:
            resolved = expanded.resolve()
        except OSError:
            resolved = expanded.absolute()
        if resolved not in roots:
            roots.append(resolved)
    return tuple(roots) if roots else (Path.cwd().resolve(),)


def _normalize_dialect(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned in ("postgres", "pg"):
        return "postgresql"
    if cleaned in ("mssql", "sql_server"):
        return "sqlserver"
    if cleaned in VALID_DIALECTS:
        return cleaned
    return ""


@dataclass(frozen=True)
class Settings:
    """Environment-driven settings for jpa-sql-analyzer-mcp."""

    allowed_roots: tuple[Path, ...]
    min_repeats: int = 5
    unit_gap_ms: int = 1000
    slow_ms: int = 100
    max_file_mb: int = 256
    default_dialect: str = ""
    db_session: str = ""
    unit_marker: str = ""
    large_result: int = 1000
    show_bind_values: bool = True
    report_dir: Path = Path.home() / ".jpa-sql-analyzer-mcp" / "reports"
    cache_dir: Path = Path.home() / ".jpa-sql-analyzer-mcp" / "cache"
    git_timeout: int = 30
    host: str = "127.0.0.1"
    port: int = 8000
    http_token: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        base_home = Path.home() / ".jpa-sql-analyzer-mcp"
        report_raw = os.environ.get("JPA_REPORT_DIR", "").strip()
        cache_raw = os.environ.get("JPA_CACHE_DIR", "").strip()
        report_dir = Path(report_raw).expanduser().resolve() if report_raw else (base_home / "reports").resolve()
        cache_dir = Path(cache_raw).expanduser().resolve() if cache_raw else (base_home / "cache").resolve()

        return cls(
            allowed_roots=_parse_allowed_roots(os.environ.get("JPA_ALLOWED_ROOTS", "")),
            min_repeats=_env_int("JPA_MIN_REPEATS", 5, minimum=2),
            unit_gap_ms=_env_int("JPA_UNIT_GAP_MS", 1000, minimum=1),
            slow_ms=_env_int("JPA_SLOW_MS", 100, minimum=1),
            max_file_mb=_env_int("JPA_MAX_FILE_MB", 256, minimum=1),
            default_dialect=_normalize_dialect(os.environ.get("JPA_DEFAULT_DIALECT", "")),
            db_session=os.environ.get("JPA_DB_SESSION", "").strip(),
            unit_marker=os.environ.get("JPA_UNIT_MARKER", "").strip(),
            large_result=_env_int("JPA_LARGE_RESULT", 1000, minimum=1),
            show_bind_values=_env_bool("JPA_SHOW_BIND_VALUES", True),
            report_dir=report_dir,
            cache_dir=cache_dir,
            git_timeout=_env_int("JPA_GIT_TIMEOUT", 30, minimum=1),
            host=os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_env_int("PORT", 8000, minimum=1),
            http_token=os.environ.get("JPA_HTTP_TOKEN", "").strip(),
        )


@dataclass
class JpaContext:
    """Shared runtime context passed to every tool module."""

    settings: Settings
    entity_indexes: dict[str, Any] = field(default_factory=dict)
    last_analysis: Optional[dict[str, Any]] = None
    last_comparison: Optional[dict[str, Any]] = None

    @classmethod
    def from_env(cls) -> "JpaContext":
        return cls(settings=Settings.from_env())

    def empty_hooks_dir(self) -> Path:
        """Return an empty directory inside cache_dir for disabling repo git hooks."""
        hooks = self.settings.cache_dir / "empty_hooks"
        hooks.mkdir(parents=True, exist_ok=True)
        return hooks
