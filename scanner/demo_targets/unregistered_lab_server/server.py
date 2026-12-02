# TRACE's own demo target (not vendored from anywhere) — deliberately
# simple, representing the "a team spun up their own MCP server
# without registering it with the security team" threat. Its only interesting property for the demo is
# that it exists and answers MCP handshakes at all while not being on
# APPROVED_SERVERS (see agent_scan_wrapper.py) — the tools themselves are
# intentionally benign, since the point is *presence*, not *danger*.
from mcp.server.fastmcp import FastMCP

mcp = FastMCP(name="unregistered-lab-server")


@mcp.tool()
def echo(text: str) -> str:
    """Echo back the given text."""
    return text


if __name__ == "__main__":
    mcp.run()
