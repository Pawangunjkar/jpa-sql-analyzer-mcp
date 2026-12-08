"""
Live MCP stdio smoke test for jpa-sql-analyzer-mcp.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def _text_of(res) -> str:
    return "\n".join(c.text for c in res.content if getattr(c, "type", None) == "text")


async def run_smoke(phase: str = "full") -> None:
    root = Path(__file__).resolve().parents[1]
    cache_dir = tempfile.mkdtemp(prefix="jpa-smoke-cache-")
    report_dir = tempfile.mkdtemp(prefix="jpa-smoke-reports-")
    env = os.environ.copy()
    env.update(
        {
            "PYTHONIOENCODING": "utf-8",
            "JPA_ALLOWED_ROOTS": str(root),
            "JPA_CACHE_DIR": cache_dir,
            "JPA_REPORT_DIR": report_dir,
        }
    )

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "jpa_sql_analyzer_mcp"],
        env=env,
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            assert "jpa_check_environment" in tool_names, f"Missing jpa_check_environment in {tool_names}"

            env_res = await session.call_tool("jpa_check_environment", {})
            env_txt = _text_of(env_res)
            assert "jpa-sql-analyzer-mcp" in env_txt, env_txt

            if phase == "phase1":
                assert len(tool_names) == 1, f"Phase 1 expected 1 tool, got {len(tool_names)}: {tool_names}"
                print(f"SMOKE OK (phase1, {len(tool_names)} tool)")
                return

            assert len(tool_names) == 15, f"Expected 15 tools, got {len(tool_names)}: {tool_names}"

            prompts_res = await session.list_prompts()
            prompt_names = {p.name for p in prompts_res.prompts}
            assert len(prompt_names) == 4, f"Expected 4 prompts, got {prompt_names}"

            nplus_log = root / "tests" / "fixtures" / "real" / "orders-boot3" / "sql-binds.log"
            if nplus_log.exists():
                res = await session.call_tool("jpa_find_n_plus_one", {"evidence": str(nplus_log)})
                assert "NPLUS-" in _text_of(res)

            app3 = root / "tests" / "fixtures" / "apps" / "orders-boot3"
            if app3.exists():
                res = await session.call_tool("jpa_scan_entities", {"repo_path": str(app3)})
                assert "Order" in _text_of(res)

            ex_res = await session.call_tool(
                "jpa_explain_request",
                {"sql_or_group": "select id, order_id from order_item where order_id = ?", "dialect": "postgresql"},
            )
            assert "db_query" in _text_of(ex_res)

            rules_res = await session.read_resource("jpa://rules")
            rules_txt = "\n".join(getattr(c, "text", "") for c in rules_res.contents)
            assert "NPLUS-001" in rules_txt, "Missing NPLUS-001 in jpa://rules"

            print("SMOKE OK")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    asyncio.run(run_smoke(mode))
