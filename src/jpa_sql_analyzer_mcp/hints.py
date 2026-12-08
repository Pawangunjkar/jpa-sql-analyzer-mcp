"""Next-step call hints and formatting helpers.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from java-incident-triage-mcp.

Renders the "Next" tool calls and cross-MCP handoffs (`db-mcp`, `appserver-mcp`).
A value the tool knows (a file it read, SQL/binds, repo path, table name) is filled in;
a value it cannot know is shown as a labelled <hint>, never as "..." or a dummy string.
"""

from __future__ import annotations

from typing import Any, Optional

_HINTS = {
    "evidence": "<the same SQL log text or file>",
    "before": "<log text or file before the fix>",
    "after": "<log text or file after the fix>",
    "repo_path": "<git repo folder>",
    "sql": "<SQL statement>",
    "sql_or_group": "<SQL statement or fingerprint>",
    "plan": "<db_query output>",
    "db_indexes": "<db_query index-list output>",
    "dialect": "<postgresql|mysql|mariadb|sqlite|oracle|sqlserver|h2>",
    "session_name": "<db-mcp session>",
    "target": "<appserver-mcp target>",
    "pattern": "<fingerprint or rule id>",
    "rule_id": "<rule id, e.g. NPLUS-001>",
    "entity": "<entity class or table name>",
}

_OPTIONAL = {"dialect", "entity"}


def call(tool: str, **args: Any) -> str:
    """`tool(a='known', b=<hint>)`: None or '' renders the argument's hint; unknown optional args are omitted."""
    parts = []
    for key, value in args.items():
        if (value is None or value == "") and key in _OPTIONAL:
            continue
        if value is None or value == "":
            parts.append(f"{key}={_HINTS.get(key, f'<{key}>')}")
        else:
            parts.append(f"{key}={value!r}")
    return f"{tool}({', '.join(parts)})"


def evidence_ref(source: str) -> Optional[str]:
    """The evidence path to repeat in a later call, or None when it was pasted text."""
    return None if not source or source == "text" else source


def plural(count: int, word: str, plural_word: str = "") -> str:
    return f"{count} {word if count == 1 else (plural_word or word + 's')}"


def clip(text: str, width: int) -> str:
    """Cut text to a table column, marking the cut with an ellipsis."""
    return text if len(text) <= width else text[: max(1, width - 1)] + "…"
