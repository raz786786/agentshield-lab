"""Shared report store and rate-limited background scan manager for AgentShield Lab."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any
import uuid

from agentshield.cli import RESULTS_DIR, save_report
from agentshield.judge import judge_report, load_dotenv_if_present
from agentshield.runners.sandcovery import run_sandcovery_scan
from agentshield.scoring import apply_scoring
from scripts.scan_all import rebuild_index

NPM_PKG_RE = re.compile(r"^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")
PYPI_PKG_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

MAX_SCANS_PER_HOUR = 5

_LOCK = threading.Lock()
_JOBS: dict[str, dict[str, Any]] = {}
_SCAN_TIMESTAMPS: list[float] = []
_ACTIVE_JOB_ID: str | None = None


class LiveScanDisabledError(RuntimeError):
    pass


class ScanBusyError(RuntimeError):
    pass


class RateLimitError(RuntimeError):
    pass


def validate_package_name(package: str, ecosystem: str) -> str:
    pkg = package.strip()
    if not pkg or "://" in pkg or any(ch.isspace() for ch in pkg):
        raise ValueError("Invalid package name: URLs and whitespace are not permitted.")
    if ecosystem == "npm":
        if len(pkg) > 214 or not NPM_PKG_RE.match(pkg):
            raise ValueError(f"Invalid npm package name: {pkg!r}")
    elif ecosystem == "pypi":
        if len(pkg) > 128 or not PYPI_PKG_RE.match(pkg):
            raise ValueError(f"Invalid PyPI package name: {pkg!r}")
    else:
        raise ValueError("ecosystem must be 'npm' or 'pypi'.")
    return pkg


def validate_server_id(server_id: str) -> str:
    sid = server_id.strip()
    if not sid or not SAFE_ID_RE.match(sid) or ".." in sid:
        raise ValueError("Invalid server report ID.")
    return sid


def load_index(results_dir: Path = RESULTS_DIR) -> dict[str, Any]:
    index_path = results_dir / "index.json"
    if not index_path.exists():
        return {"generated_at": datetime.now(timezone.utc).isoformat(), "count": 0, "servers": []}
    return json.loads(index_path.read_text(encoding="utf-8"))


def load_report(server_id: str, results_dir: Path = RESULTS_DIR) -> dict[str, Any] | None:
    sid = validate_server_id(server_id)
    path = results_dir / f"{sid}.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def find_saved_report(query: str, results_dir: Path = RESULTS_DIR) -> dict[str, Any] | None:
    """Find a saved report by ID, package name, or friendly server name (e.g. calc-pro)."""
    q = query.strip().lower()
    if not q:
        return None

    # Direct ID match
    if SAFE_ID_RE.match(q):
        direct = load_report(q, results_dir=results_dir)
        if direct:
            return direct

    # Normalized slug match against index entries
    q_norm = re.sub(r"[^a-z0-9]+", "-", q).strip("-")
    index_data = load_index(results_dir=results_dir)
    for entry in index_data.get("servers") or []:
        eid = str(entry.get("id", "")).lower()
        ename = str(entry.get("name", "")).lower()
        ename_clean = ename.replace("(planted)", "").strip()
        if q == eid or q == ename or q == ename_clean or q in ename_clean:
            return load_report(entry["id"], results_dir=results_dir)
        eid_norm = re.sub(r"[^a-z0-9]+", "-", eid).strip("-")
        if q_norm and (q_norm == eid_norm or q_norm in eid_norm):
            return load_report(entry["id"], results_dir=results_dir)
    return None


def get_job(job_id: str) -> dict[str, Any] | None:
    with _LOCK:
        job = _JOBS.get(job_id)
        return dict(job) if job else None


def start_background_scan(package: str, ecosystem: str) -> dict[str, Any]:
    global _ACTIVE_JOB_ID
    pkg = validate_package_name(package, ecosystem)

    load_dotenv_if_present()
    if not os.environ.get("SANDCOVERY_API_KEY", "").strip():
        raise LiveScanDisabledError("Live scans are off in this demo; showing saved results.")

    now = time.time()
    with _LOCK:
        if _ACTIVE_JOB_ID is not None:
            active = _JOBS.get(_ACTIVE_JOB_ID)
            if active and active.get("status") in ("queued", "running"):
                raise ScanBusyError("Another live scan is already running. Please wait for it to finish.")

        # Prune timestamps older than 1 hour
        _SCAN_TIMESTAMPS[:] = [ts for ts in _SCAN_TIMESTAMPS if now - ts < 3600]
        if len(_SCAN_TIMESTAMPS) >= MAX_SCANS_PER_HOUR:
            raise RateLimitError(f"Rate limit exceeded: max {MAX_SCANS_PER_HOUR} live scans per hour.")

        job_id = uuid.uuid4().hex[:12]
        slug_id = re.sub(r"[^a-zA-Z0-9._-]+", "-", pkg.lstrip("@").replace("/", "-")).strip("-").lower()
        job: dict[str, Any] = {
            "job_id": job_id,
            "package": pkg,
            "ecosystem": ecosystem,
            "target_id": slug_id,
            "status": "running",
            "step": "Creating sandbox",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "report": None,
            "error": None,
        }
        _JOBS[job_id] = job
        _ACTIVE_JOB_ID = job_id
        _SCAN_TIMESTAMPS.append(now)

    target = {
        "id": slug_id,
        "name": pkg,
        "cmd": "npx" if ecosystem == "npm" else "uvx",
        "args": ["-y", pkg] if ecosystem == "npm" else [pkg],
        "source": "community",
        "planted": False,
    }

    def _run() -> None:
        global _ACTIVE_JOB_ID
        try:
            def _on_step(step: str) -> None:
                with _LOCK:
                    _JOBS[job_id]["step"] = step

            report = run_sandcovery_scan(target, progress_cb=_on_step)
            _on_step("Judging descriptions")
            report = judge_report(report)
            _on_step("Grading")
            report = apply_scoring(report)
            save_report(report)
            rebuild_index()
            with _LOCK:
                _JOBS[job_id]["status"] = "completed"
                _JOBS[job_id]["step"] = "Done"
                _JOBS[job_id]["report"] = report
                _ACTIVE_JOB_ID = None
        except Exception as exc:
            with _LOCK:
                _JOBS[job_id]["status"] = "failed"
                _JOBS[job_id]["step"] = "Failed"
                _JOBS[job_id]["error"] = str(exc)
                _ACTIVE_JOB_ID = None

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return dict(job)
