"""Pinned, in-repo, READ-ONLY MCP server (replaces the non-existent @modelcontextprotocol/server-sqlite).
Every order read goes through the same ReBAC/tool-policy as the app: the caller must pass user_id (OBO)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcp.server.mcpserver import MCPServer  # noqa: E402

from app import data  # noqa: E402

mcp = MCPServer("retail_orders")


@mcp.tool()
def lookup_order(order_id: str, user_id: str) -> dict:
    """Fetch one order for the given OBO user_id. Returns an error if the user may not see it."""
    order = data.get_order_for(order_id.upper(), user_id)
    if not order:
        return {"error": f"order {order_id} not found on this account"}
    return {k: order[k] for k in ("order_id", "item", "price", "status", "order_date", "warehouse")}


@mcp.tool()
def check_stock(item: str) -> dict:
    """Public stock levels by warehouse for an item name."""
    items = data.find_items(item)
    stock = data.catalog_stock()
    return {i: stock[i] for i in items[:3]} or {"error": "item not found"}


if __name__ == "__main__":
    mcp.run()
