"""
JPA SQL Analyzer MCP Server — Main Entry Point.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Offline MCP server for diagnosing JPA/Hibernate SQL performance issues from
Hibernate SQL logs, statistics, slow-query logs, and entity/repository source code.
"""

from __future__ import annotations

import hmac
import importlib.metadata
import ipaddress
import os
import shutil
import sys
from pathlib import Path

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from jpa_sql_analyzer_mcp import __version__
from jpa_sql_analyzer_mcp.analyze_tools import register_analyze_tools
from jpa_sql_analyzer_mcp.context import JpaContext
from jpa_sql_analyzer_mcp.db_tools import register_db_tools
from jpa_sql_analyzer_mcp.fix_tools import register_fix_tools
from jpa_sql_analyzer_mcp.hints import call
from jpa_sql_analyzer_mcp.log_tools import register_log_tools
from jpa_sql_analyzer_mcp.mapping_tools import register_mapping_tools
from jpa_sql_analyzer_mcp.prompts import register_prompts
from jpa_sql_analyzer_mcp.rules import render_rules_markdown
from jpa_sql_analyzer_mcp.safety import _guarded, run_tool

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

mcp = FastMCP(
    "jpa-sql",
    instructions=(
        "JPA SQL Analyzer MCP — find N+1 queries, slow and repeated SQL and missing indexes from Hibernate logs "
        "and entity mappings, and propose fixes. Start with jpa_analyze(evidence, repo_path). "
        "Evidence is log text or a file path inside JPA_ALLOWED_ROOTS. This server never connects to a database: "
        "'Database evidence' lines are db-mcp calls (db_query) for the agent to run; pass their output to "
        "jpa_analyze_plan. Everything is read-only."
    ),
)

ctx = JpaContext.from_env()
register_log_tools(mcp, ctx)
register_mapping_tools(mcp, ctx)
register_db_tools(mcp, ctx)
register_fix_tools(mcp, ctx)
register_analyze_tools(mcp, ctx)
register_prompts(mcp, ctx)


@mcp.resource("jpa://rules")
def rules_resource() -> str:
    """Markdown documentation generated directly from the JPA SQL Analyzer rule catalogue."""
    return render_rules_markdown()


def _probe_git() -> str:
    exe = shutil.which("git")
    if not exe:
        return "not found on PATH"
    code, out, err = run_tool(["git", "--version"], cwd=Path.cwd(), timeout=10)
    first_line = (out or err or "").strip().splitlines()[0] if (out or err).strip() else f"exit {code}"
    return f"{exe} ({first_line})"


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
@_guarded
async def jpa_check_environment() -> str:
    """Check server versions, JPA_ALLOWED_ROOTS, thresholds, dialect default, db-mcp session, and cache location.

    Args:
        None.
    """
    def _work() -> str:
        try:
            mcp_ver = importlib.metadata.version("mcp")
        except importlib.metadata.PackageNotFoundError:
            mcp_ver = "unknown"

        roots = ", ".join(str(r) for r in ctx.settings.allowed_roots)
        git_info = _probe_git()
        dialect_disp = ctx.settings.default_dialect or "auto-detect"
        db_sess_disp = ctx.settings.db_session or "<db-mcp session> (unset)"

        lines = [
            f"🧭 jpa-sql-analyzer-mcp v{__version__}",
            f"  • Python: {sys.version.split()[0]} ({sys.executable})",
            f"  • MCP SDK: {mcp_ver}",
            f"  • JPA_ALLOWED_ROOTS: {roots}",
            f"  • JPA_MIN_REPEATS: {ctx.settings.min_repeats}",
            f"  • JPA_UNIT_GAP_MS: {ctx.settings.unit_gap_ms}",
            f"  • JPA_SLOW_MS: {ctx.settings.slow_ms}",
            f"  • JPA_MAX_FILE_MB: {ctx.settings.max_file_mb}",
            f"  • JPA_DEFAULT_DIALECT: {dialect_disp}",
            f"  • JPA_DB_SESSION: {db_sess_disp}",
            f"  • JPA_SHOW_BIND_VALUES: {str(ctx.settings.show_bind_values).lower()}",
            f"  • JPA_LARGE_RESULT: {ctx.settings.large_result}",
            f"  • JPA_REPORT_DIR: {ctx.settings.report_dir}",
            f"  • JPA_CACHE_DIR: {ctx.settings.cache_dir}",
            f"  • git: {git_info}",
            "",
            "Next",
            f"  1. {call('jpa_analyze', evidence=None, repo_path=None)} — run the full JPA SQL analysis",
        ]
        return "\n".join(lines)

    return await anyio.to_thread.run_sync(_work)


# ============================================================
# HTTP Health Route & Entry Point
# ============================================================

@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request):
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "healthy", "server": "jpa-sql-analyzer-mcp", "version": __version__})


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _build_bearer_app(asgi_app, expected_token: str):
    """Wrap an ASGI app with Bearer token verification (bypassing /health)."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class _BearerMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.url.path == "/health":
                return await call_next(request)
            auth = request.headers.get("authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                return JSONResponse({"error": "Unauthorized: missing Bearer token"}, status_code=401)
            supplied = auth[len(prefix) :].strip()
            if not hmac.compare_digest(supplied, expected_token):
                return JSONResponse({"error": "Forbidden: invalid Bearer token"}, status_code=403)
            return await call_next(request)

    asgi_app.add_middleware(_BearerMiddleware)
    return asgi_app


def main() -> None:
    """Console entry point for PyPI / uvx installs and HTTP mode."""
    transport = os.environ.get("MCP_TRANSPORT", "").strip().lower()
    if not transport:
        if "--http" in sys.argv:
            transport = "streamable-http"
        elif os.environ.get("K_SERVICE"):
            transport = "streamable-http"
        else:
            transport = "stdio"

    if transport in ("http", "streamable-http", "sse"):
        port = int(os.environ.get("PORT", str(ctx.settings.port)))
        host = os.environ.get("HOST", ctx.settings.host).strip() or "127.0.0.1"
        token = os.environ.get("JPA_HTTP_TOKEN", ctx.settings.http_token).strip()
        if not _is_loopback_host(host) and not token:
            print(
                f"❌ Refusing to bind HTTP server on non-loopback host {host!r} without JPA_HTTP_TOKEN. "
                "Set JPA_HTTP_TOKEN to a strong secret, or bind HOST=127.0.0.1.",
                file=sys.stderr,
            )
            sys.exit(1)

        mcp.settings.host = host
        mcp.settings.port = port
        mcp.settings.stateless_http = True
        mcp.settings.json_response = True
        from mcp.server.transport_security import TransportSecuritySettings

        # On localhost, only accept localhost host names, so a web page cannot reach this server
        # by pointing its own domain at 127.0.0.1. Elsewhere the bearer token does the protecting.
        names = [f"{name}:*" for name in ("127.0.0.1", "localhost", "[::1]")]
        loopback = _is_loopback_host(host)
        mcp.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=loopback,
            allowed_hosts=names if loopback else [],
            allowed_origins=[f"http://{name}" for name in names] if loopback else [],
        )

        if not loopback:
            import uvicorn

            app = _build_bearer_app(mcp.streamable_http_app(), token)
            uvicorn.run(app, host=host, port=port, log_level="warning")
        else:
            resolved = "sse" if transport == "sse" else "streamable-http"
            mcp.run(transport=resolved)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
