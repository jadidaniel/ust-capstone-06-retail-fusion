"""Read-only, audience-aware MCP server for the return-policy documents (Claude Code via .mcp.json and Claude Desktop).
Unlike a generic filesystem server it has NO write tools, cannot read outside data/policies,
sanitises documents (hidden instructions removed) and applies the same role rules as the app. Tools take a document
NAME, never a path, so client-sent MCP roots cannot widen what it serves."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcp.server.mcpserver import MCPServer  # noqa: E402

from app import policy, rag  # noqa: E402

mcp = MCPServer("return_policies")


def _visible(user_id: str) -> dict[str, Path]:
    out = {}
    for f in sorted(rag.POLICY_DIR.glob("*.md")):
        audience = rag.doc_audience(f)
        if policy.evaluate("read_policy_doc", user_id, audience=audience)["allow"]:
            out[f.name] = f
    return out


@mcp.tool()
def list_policies(user_id: str) -> list[str]:
    """List the policy documents the given OBO user_id may read."""
    return list(_visible(user_id))


@mcp.tool()
def read_policy(name: str, user_id: str) -> str:
    """Read one policy document (sanitised). Only names returned by list_policies are readable."""
    files = _visible(user_id)
    if name not in files:
        return f"error: policy '{name}' not found or not permitted"
    text, _ = rag.sanitise(files[name].read_text(encoding="utf8"))
    return text


if __name__ == "__main__":
    mcp.run()
