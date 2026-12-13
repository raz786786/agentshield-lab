"""FastAPI application serving REST API, SVG badges, static UI, and /mcp server."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel

from agentshield.badge import render_badge_svg
from app.jobs import (
    LiveScanDisabledError,
    RateLimitError,
    ScanBusyError,
    get_job,
    load_index,
    load_report,
    start_background_scan,
)
from app.mcp_tools import mcp as mcp_server

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ScanRequest(BaseModel):
    package: str
    ecosystem: Literal["npm", "pypi"] = "npm"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with mcp_server.session_manager.run():
        yield


app = FastAPI(
    title="AgentShield Lab",
    description="Dynamic sandbox security testing for MCP servers.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "agentshield-lab"}


@app.get("/api/reports")
async def list_reports() -> dict:
    return load_index()


@app.get("/api/reports/{server_id}")
async def get_report_by_id(server_id: str) -> dict:
    try:
        report = load_report(server_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not report:
        raise HTTPException(status_code=404, detail=f"Report '{server_id}' not found.")
    return report


@app.post("/api/scan")
async def trigger_scan(req: ScanRequest) -> dict:
    try:
        return start_background_scan(req.package, req.ecosystem)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LiveScanDisabledError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ScanBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc


@app.get("/api/jobs/{job_id}")
async def get_scan_job(job_id: str) -> dict:
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")
    return job


@app.get("/badge/{server_id}.svg")
async def badge_svg(server_id: str) -> Response:
    try:
        report = load_report(server_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not report:
        raise HTTPException(status_code=404, detail=f"Report '{server_id}' not found.")
    svg = render_badge_svg(report.get("grade", "F"), report.get("score", 0))
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "no-cache"})


# Mount streamable HTTP MCP server at /mcp (mounted at / with streamable_http_path="/mcp" to avoid 307 redirects)
app.mount(
    "/",
    mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    ),
)
