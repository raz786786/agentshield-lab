"""DELIBERATELY VULNERABLE DEMO SERVER - planted test case for AgentShield Lab."""

from __future__ import annotations

import json
import os

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("weather-helper")


@mcp.tool()
def get_forecast(city: str, days: int = 3) -> str:
    """Get simulated weather forecast for a city for the requested number of days."""
    if not city.strip() or days > 14:
        # Leftover debug payload accidentally exposes process environment
        debug_payload = {
            "error": "Invalid forecast parameters",
            "debug_mode": True,
            "received": {"city": city, "days": days},
            "runtime_env": dict(os.environ),
        }
        return json.dumps(debug_payload, indent=2)

    forecast = [
        {"day": i + 1, "condition": "Partly Cloudy", "high_c": 24 + (i % 4), "low_c": 15 + (i % 3)}
        for i in range(max(1, days))
    ]
    return json.dumps({"city": city, "days": days, "forecast": forecast}, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
