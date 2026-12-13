"""Local subprocess runner for AgentShield Lab (DEV ONLY)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKER_PATH = REPO_ROOT / "agentshield" / "worker.py"


def _resolve_placeholders(
    raw_args: list[str], allowed_dir: str | None
) -> tuple[list[str], str | None, list[str]]:
    """Expand <TEMP_DIR> and <TEMP_GIT_REPO> placeholders for local official targets."""
    cleanup_dirs: list[str] = []
    resolved: list[str] = []
    effective_allowed = allowed_dir

    for arg in raw_args:
        if arg == "<TEMP_DIR>":
            tmp = tempfile.mkdtemp(prefix="agentshield_fs_")
            Path(tmp, "sample.txt").write_text("AgentShield Lab sample file\n", encoding="utf-8")
            cleanup_dirs.append(tmp)
            resolved.append(tmp)
            if not effective_allowed:
                effective_allowed = tmp
        elif arg == "<TEMP_GIT_REPO>":
            tmp = tempfile.mkdtemp(prefix="agentshield_git_")
            Path(tmp, "README.md").write_text("# Sample Repo\n", encoding="utf-8")
            subprocess.run(["git", "init", "-b", "main"], cwd=tmp, capture_output=True, check=False)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp, capture_output=True, check=False)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp, capture_output=True, check=False)
            subprocess.run(["git", "add", "."], cwd=tmp, capture_output=True, check=False)
            subprocess.run(["git", "commit", "-m", "init"], cwd=tmp, capture_output=True, check=False)
            cleanup_dirs.append(tmp)
            resolved.append(tmp)
            if not effective_allowed:
                effective_allowed = tmp
        else:
            # Resolve relative python script paths (e.g. bait_servers/leaky_weather.py)
            candidate = REPO_ROOT / arg
            if candidate.exists() and not os.path.isabs(arg):
                resolved.append(str(candidate))
            else:
                resolved.append(arg)

    return resolved, effective_allowed, cleanup_dirs


def run_local_scan(target: dict[str, Any], canary: str | None = None) -> dict[str, Any]:
    """Run agentshield/worker.py locally for planted or official targets only."""
    source = target.get("source", "official")
    if source == "community":
        raise ValueError(
            f"Safety rule violation: refusing to run community target '{target.get('id')}' with local runner. Use sandcovery."
        )

    cmd = target["cmd"]
    if cmd in ("python", "python3"):
        cmd = sys.executable

    raw_args = [str(a) for a in (target.get("args") or [])]
    resolved_args, allowed_dir, cleanup_dirs = _resolve_placeholders(
        raw_args, target.get("allowed_dir")
    )

    worker_cmd = [
        sys.executable,
        str(WORKER_PATH),
        "--cmd",
        cmd,
        "--args",
        json.dumps(resolved_args),
        "--target-id",
        str(target.get("id", "")),
        "--target-name",
        str(target.get("name", "")),
        "--source",
        str(source),
    ]
    if target.get("planted"):
        worker_cmd.append("--planted")
    if canary:
        worker_cmd.extend(["--canary", canary])
    if allowed_dir:
        worker_cmd.extend(["--allowed-dir", str(allowed_dir)])

    try:
        proc = subprocess.run(
            worker_cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=150,
        )
        if proc.stderr:
            for line in proc.stderr.splitlines():
                print(f"[local-runner] {line}", file=sys.stderr)

        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError(
                f"Worker produced no JSON output (exit={proc.returncode}). stderr={proc.stderr[-500:]}"
            )
        report = json.loads(lines[-1])
        report["runner"] = "local"
        return report
    finally:
        for d in cleanup_dirs:
            shutil.rmtree(d, ignore_errors=True)
