"""MCP server tools exposed at /mcp for AI coding agents."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from app.jobs import (
    LiveScanDisabledError,
    RateLimitError,
    ScanBusyError,
    find_saved_report,
    load_index,
    load_report,
    start_background_scan,
)

GRADE_RANK = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}

mcp = MCPServer(
    "agentshield-lab",
    instructions=(
        "AgentShield Lab evaluates MCP servers by running them in an isolated sandbox with "
        "planted canary secrets and hostile inputs. Agents should call check_server BEFORE "
        "installing or trusting any unfamiliar MCP server."
    ),
)


@mcp.tool()
def check_server(package: str, ecosystem: Literal["npm", "pypi"] = "npm") -> dict[str, Any]:
    """Check an MCP server's dynamic security grade BEFORE installing or using it.

    ALWAYS call this tool before installing, configuring, or invoking an unfamiliar MCP server.
    Returns the saved security grade (A-F), numeric score (0-100), and top 3 behavioral findings
    if already scanned; otherwise starts a live Sandcovery sandbox scan and returns a job_id.
    """
    saved = find_saved_report(package)
    if saved:
        findings = saved.get("findings") or []
        top3 = [
            {
                "category": f.get("category"),
                "severity": f.get("severity"),
                "tool": f.get("tool"),
                "detail": f.get("detail"),
                "evidence": f.get("evidence"),
            }
            for f in findings[:3]
        ]
        grade = saved.get("grade", "F")
        planted = bool((saved.get("target") or {}).get("planted", False))
        if grade in ("D", "F"):
            rec = f"DO NOT INSTALL: Grade {grade} ({saved.get('score')}/100) with behavioral security findings."
        elif grade == "C":
            rec = f"CAUTION: Grade {grade} ({saved.get('score')}/100). Review findings before trusting."
        else:
            rec = f"SAFE TO PROCEED WITH REVIEW: Grade {grade} ({saved.get('score')}/100)."
        if planted:
            rec += " (Note: deliberately vulnerable planted demo server.)"

        return {
            "status": "found",
            "id": saved.get("id"),
            "name": (saved.get("target") or {}).get("name"),
            "planted": planted,
            "grade": grade,
            "score": saved.get("score"),
            "runner": saved.get("runner"),
            "top_findings": top3,
            "total_findings": len(findings),
            "recommendation": rec,
        }

    try:
        job = start_background_scan(package, ecosystem)
        return {
            "status": "scanning",
            "job_id": job["job_id"],
            "target_id": job["target_id"],
            "step": job["step"],
            "hint": f"Scan started in Sandcovery sandbox. Poll get_report('{job['target_id']}') shortly.",
        }
    except (LiveScanDisabledError, ScanBusyError, RateLimitError, ValueError) as exc:
        return {
            "status": "unavailable",
            "package": package,
            "ecosystem": ecosystem,
            "reason": str(exc),
            "hint": "Call list_graded_servers() to inspect pre-scanned MCP servers.",
        }


@mcp.tool()
def get_report(server_id: str) -> dict[str, Any]:
    """Fetch the full AgentShield Lab JSON security report for a graded server ID."""
    try:
        report = load_report(server_id)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    if not report:
        report = find_saved_report(server_id)
    if not report:
        return {"status": "not_found", "server_id": server_id}
    return report


@mcp.tool()
def list_graded_servers(min_grade: Literal["A", "B", "C", "D", "F"] = "F") -> dict[str, Any]:
    """List all graded MCP servers on the AgentShield Lab leaderboard at or above min_grade."""
    min_rank = GRADE_RANK.get(min_grade, 0)
    index_data = load_index()
    filtered = [
        s for s in (index_data.get("servers") or [])
        if GRADE_RANK.get(str(s.get("grade", "F")), 0) >= min_rank
    ]
    return {
        "count": len(filtered),
        "min_grade": min_grade,
        "servers": filtered,
    }
