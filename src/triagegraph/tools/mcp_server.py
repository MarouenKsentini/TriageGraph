"""FastMCP server exposing exactly two scope-checked tools.

The agent may *read* untrusted target output and request one of these two tools,
but the allowlist and permissions are captured in the server closure: nothing in
a tool argument or a model response can widen them.
"""

from __future__ import annotations

import asyncio

from fastmcp import FastMCP

from triagegraph.scope import Scope, ScopeError
from triagegraph.tools import http_probe, nuclei_runner

FIXED_PERMISSIONS = frozenset({"run_nuclei", "probe_http"})


def create_server(scope: Scope | None = None) -> FastMCP:
    fixed_scope = scope or Scope.from_env()
    server = FastMCP("triagegraph")

    @server.tool()
    def run_nuclei(
        target: str,
        templates: list[str] | None = None,
        timeout: int = 60,
    ) -> dict:
        """Run allowlisted Nuclei templates against an in-scope target."""
        try:
            findings = nuclei_runner.run_nuclei(
                target,
                fixed_scope,
                templates=templates,
                timeout=timeout,
            )
        except (ScopeError, nuclei_runner.NucleiError) as exc:
            return {"ok": False, "error": str(exc), "findings": []}
        return {
            "ok": True,
            "findings": [finding.model_dump(mode="json") for finding in findings],
        }

    @server.tool()
    def probe_http(url: str, method: str = "GET") -> dict:
        """Probe an in-scope URL (bounded redirects and body size)."""
        try:
            result = http_probe.probe_http(url, fixed_scope, method=method)
        except (ScopeError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - report tool failure, never leak traceback
            return {"ok": False, "error": f"probe failed: {exc}"}
        return {"ok": True, "probe": result.model_dump(mode="json")}

    return server


# Module-level default server, convenient for `fastmcp run triagegraph.tools.mcp_server:mcp`.
mcp = create_server()


def tool_names(server: FastMCP | None = None) -> set[str]:
    """Expose the registered tool names for contract tests."""
    target = server or mcp
    tools = asyncio.run(target.list_tools())
    return {tool.name for tool in tools}


def tool_function(name: str, server: FastMCP | None = None):
    """Return the plain Python function behind a registered tool (for offline tests)."""
    target = server or mcp
    tool = asyncio.run(target.get_tool(name))
    if tool is None:
        raise KeyError(name)
    return tool.fn


__all__ = ["FIXED_PERMISSIONS", "create_server", "mcp", "tool_function", "tool_names"]
