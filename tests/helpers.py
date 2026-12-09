"""
Shared test helpers for jpa-sql-analyzer-mcp tests.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jpa_sql_analyzer_mcp import server  # noqa: E402
from jpa_sql_analyzer_mcp.context import JpaContext, Settings  # noqa: E402

REAL_DIR = ROOT / "tests" / "fixtures" / "real"
DOCS_DIR = ROOT / "tests" / "fixtures" / "docs"
APPS_DIR = ROOT / "tests" / "fixtures" / "apps"


def call_tool_sync(name: str, **kwargs) -> str:
    """Invoke a registered FastMCP tool synchronously by name and return its text result."""
    res = asyncio.run(server.mcp.call_tool(name, kwargs))
    # FastMCP v1 returns (contents, meta) or list[TextContent]
    blocks = res[0] if isinstance(res, tuple) else res
    parts = [getattr(b, "text", str(b)) for b in blocks]
    return "\n".join(parts)


def make_test_context(tmp_path: Path | None = None) -> JpaContext:
    """Construct an isolated JpaContext rooted at the project fixtures directory."""
    roots = (ROOT,) if tmp_path is None else (ROOT, tmp_path)
    cache_dir = (tmp_path / "cache") if tmp_path is not None else (ROOT / ".pytest_cache" / "jpa_cache")
    report_dir = (tmp_path / "reports") if tmp_path is not None else (ROOT / ".pytest_cache" / "jpa_reports")
    settings = Settings(
        allowed_roots=roots,
        min_repeats=5,
        unit_gap_ms=1000,
        slow_ms=100,
        max_file_mb=256,
        default_dialect="",
        db_session="",
        unit_marker="",
        large_result=1000,
        show_bind_values=True,
        report_dir=report_dir,
        cache_dir=cache_dir,
    )
    return JpaContext(settings=settings)
