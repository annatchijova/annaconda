"""One import site for the MCP server class, across the SDK's 1.x -> 2.x rename.

mcp 2.x renamed ``mcp.server.fastmcp.FastMCP`` to
``mcp.server.mcpserver.MCPServer``. pyproject.toml accepts ``mcp>=1.0``, so a
fresh install resolves to 2.x, where the 1.x import raises at module load and
the server never starts. Both classes expose the same surface this repo uses
(``tool()`` as a decorator and ``run()`` over stdio), so the servers import the
class from here instead of naming either path.

Outside the decision path: nothing here touches a sealed value.
"""

from __future__ import annotations

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as MCPServerClass
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServerClass

__all__ = ["MCPServerClass"]
