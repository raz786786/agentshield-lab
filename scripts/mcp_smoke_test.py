"""Smoke test for AgentShield Lab's streamable HTTP /mcp endpoint."""

from __future__ import annotations

import argparse
import asyncio
import json

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def run_smoke(url: str) -> None:
    async with streamable_http_client(url) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            print("Listed /mcp tools:", tool_names)
            assert "check_server" in tool_names, f"Missing check_server in {tool_names}"

            call_res = await session.call_tool("check_server", {"package": "leaky_weather", "ecosystem": "pypi"})
            text_parts = [getattr(c, "text", str(c)) for c in (call_res.content or [])]
            print("check_server('leaky_weather') response:")
            for part in text_parts:
                try:
                    print(json.dumps(json.loads(part), indent=2))
                except Exception:
                    print(part)

            calc_res = await session.call_tool("check_server", {"package": "calc-pro", "ecosystem": "pypi"})
            calc_text = "\n".join(getattr(c, "text", str(c)) for c in (calc_res.content or []))
            assert '"grade": "F"' in calc_text or "'grade': 'F'" in calc_text or "DO NOT INSTALL" in calc_text
            print("check_server('calc-pro') verified Grade F / DO NOT INSTALL warning!")


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test AgentShield Lab /mcp endpoint")
    parser.add_argument("--url", default="http://localhost:8000/mcp", help="Streamable HTTP /mcp URL")
    args = parser.parse_args()
    asyncio.run(run_smoke(args.url))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
