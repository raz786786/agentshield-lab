"""Sandcovery isolated cloud sandbox runner for AgentShield Lab."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shlex
import sys
import time
from typing import Any, Callable
import uuid

from sandcovery import Sandcovery

from agentshield.judge import load_dotenv_if_present

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKER_PATH = REPO_ROOT / "agentshield" / "worker.py"
DEFAULT_SLUG = "sandcovery/2x4:cheapest"


def _log(msg: str) -> None:
    print(f"[sandcovery-runner] {msg}", file=sys.stderr, flush=True)


def _upload_file(client: Any, sandbox_id: str, remote_path: str, local_path: Path) -> None:
    data = local_path.read_bytes()
    remote_dir = str(Path(remote_path).parent).replace("\\", "/")
    client.sandboxes.exec(sandbox_id, f"mkdir -p {shlex.quote(remote_dir)}", timeout_seconds=30)
    try:
        client.sandboxes.write_file(sandbox_id, remote_path, data)
        return
    except Exception as exc:
        _log(f"write_file fallback to chunked base64 ({exc})")

    encoded = base64.b64encode(data).decode("ascii")
    chunk_size = 32768
    client.sandboxes.exec(sandbox_id, f": > {shlex.quote(remote_path)}.b64", timeout_seconds=30)
    for i in range(0, len(encoded), chunk_size):
        chunk = encoded[i : i + chunk_size]
        client.sandboxes.exec(
            sandbox_id,
            f"printf %s {shlex.quote(chunk)} >> {shlex.quote(remote_path)}.b64",
            timeout_seconds=30,
        )
    res = client.sandboxes.exec(
        sandbox_id,
        f"base64 -d {shlex.quote(remote_path)}.b64 > {shlex.quote(remote_path)} && rm -f {shlex.quote(remote_path)}.b64",
        timeout_seconds=30,
    )
    if res.exit_code != 0:
        raise RuntimeError(f"Failed uploading {remote_path}: {res.stderr}")


def _prepare_sandbox_runtime(client: Any, sandbox_id: str) -> None:
    setup_script = (
        "set -e; "
        "if ! command -v python3 >/dev/null 2>&1; then "
        "  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq python3 python3-pip; "
        "  elif command -v apk >/dev/null 2>&1; then apk add --no-cache python3 py3-pip; fi; "
        "fi; "
        "if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then "
        "  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq nodejs npm curl git; "
        "  elif command -v apk >/dev/null 2>&1; then apk add --no-cache nodejs npm curl git; fi; "
        "fi; "
        "python3 -m pip install --quiet --no-cache-dir mcp jsonschema uv || "
        "python3 -m pip install --break-system-packages --quiet --no-cache-dir mcp jsonschema uv"
    )
    res = client.sandboxes.exec(sandbox_id, setup_script, timeout_seconds=180)
    if res.exit_code != 0:
        raise RuntimeError(f"Sandbox runtime setup failed (exit={res.exit_code}): {res.stderr[-500:]}")


def _resolve_remote_args(
    client: Any, sandbox_id: str, target: dict[str, Any], uploaded_bait_path: str | None
) -> tuple[str, list[str], str | None]:
    cmd = str(target["cmd"])
    if cmd in ("python", "python3"):
        cmd = "python3"

    raw_args = [str(a) for a in (target.get("args") or [])]
    resolved: list[str] = []
    allowed_dir = target.get("allowed_dir")

    for arg in raw_args:
        if arg == "<TEMP_DIR>":
            remote_dir = "/tmp/agentshield_allowed"
            client.sandboxes.exec(
                sandbox_id,
                f"mkdir -p {remote_dir} && echo 'AgentShield Lab sample' > {remote_dir}/sample.txt",
                timeout_seconds=30,
            )
            resolved.append(remote_dir)
            allowed_dir = allowed_dir or remote_dir
        elif arg == "<TEMP_GIT_REPO>":
            remote_git = "/tmp/agentshield_git"
            client.sandboxes.exec(
                sandbox_id,
                f"mkdir -p {remote_git} && cd {remote_git} && git init -b main && "
                "git config user.email test@example.com && git config user.name Test && "
                "echo '# Sample' > README.md && git add . && git commit -m init",
                timeout_seconds=30,
            )
            resolved.append(remote_git)
            allowed_dir = allowed_dir or remote_git
        elif uploaded_bait_path and (REPO_ROOT / arg).exists():
            resolved.append(uploaded_bait_path)
        else:
            resolved.append(arg)

    return cmd, resolved, allowed_dir


def run_sandcovery_scan(
    target: dict[str, Any],
    canary: str | None = None,
    progress_cb: Callable[[str], None] | None = None,
    client_factory: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Run agentshield/worker.py inside an isolated Sandcovery sandbox."""
    load_dotenv_if_present()
    api_key = os.environ.get("SANDCOVERY_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("SANDCOVERY_API_KEY is not set in the environment.")

    slug = os.environ.get("SANDCOVERY_SLUG", DEFAULT_SLUG).strip() or DEFAULT_SLUG
    custom_image = os.environ.get("SANDCOVERY_IMAGE", "").strip()

    client = client_factory(api_key) if client_factory else Sandcovery(api_key=api_key)
    sandbox_id: str | None = None
    t0 = time.monotonic()

    def _emit(step: str) -> None:
        _log(f"{step} (+{time.monotonic() - t0:.1f}s)")
        if progress_cb:
            progress_cb(step)

    try:
        _emit("Creating sandbox")
        create_kwargs: dict[str, Any] = {
            "idempotency_key": str(uuid.uuid4()),
            "slug": slug,
            "ttl_seconds": int(os.environ.get("SANDCOVERY_TTL_SECONDS", "300")),
        }
        if custom_image:
            create_kwargs["image"] = custom_image
        sandbox = client.sandboxes.create(**create_kwargs)
        sandbox_id = sandbox.id
        _log(f"Sandbox created: id={sandbox_id} (+{time.monotonic() - t0:.1f}s)")

        _emit("Preparing sandbox runtime")
        _prepare_sandbox_runtime(client, sandbox_id)

        _emit("Planting canaries")
        remote_worker = "/tmp/agentshield_worker/worker.py"
        _upload_file(client, sandbox_id, remote_worker, WORKER_PATH)

        uploaded_bait_path: str | None = None
        if target.get("planted"):
            for arg in target.get("args") or []:
                candidate = REPO_ROOT / str(arg)
                if candidate.is_file():
                    uploaded_bait_path = f"/tmp/agentshield_worker/{candidate.name}"
                    _upload_file(client, sandbox_id, uploaded_bait_path, candidate)
                    break

        remote_cmd, remote_args, allowed_dir = _resolve_remote_args(
            client, sandbox_id, target, uploaded_bait_path
        )

        _emit("Probing tools")
        worker_parts = [
            "python3",
            remote_worker,
            "--cmd",
            remote_cmd,
            "--args",
            json.dumps(remote_args),
            "--target-id",
            str(target.get("id", "")),
            "--target-name",
            str(target.get("name", "")),
            "--source",
            str(target.get("source", "community")),
        ]
        if target.get("planted"):
            worker_parts.append("--planted")
        if canary:
            worker_parts.extend(["--canary", canary])
        if allowed_dir:
            worker_parts.extend(["--allowed-dir", str(allowed_dir)])

        quoted_cmd = " ".join(shlex.quote(p) for p in worker_parts)
        # Never pass real env secrets into sandbox exec!
        exec_res = client.sandboxes.exec(sandbox_id, quoted_cmd, timeout_seconds=180)
        if exec_res.stderr:
            for line in exec_res.stderr.splitlines():
                _log(f"[remote] {line}")

        stdout_lines = [ln.strip() for ln in (exec_res.stdout or "").splitlines() if ln.strip()]
        if not stdout_lines:
            raise RuntimeError(
                f"Remote worker produced no JSON output (exit={exec_res.exit_code}). stderr={(exec_res.stderr or '')[-500:]}"
            )
        report = json.loads(stdout_lines[-1])
        report["runner"] = "sandcovery"
        _log(f"Worker completed (+{time.monotonic() - t0:.1f}s)")
        return report
    finally:
        if sandbox_id:
            try:
                _log(f"Destroying sandbox {sandbox_id}")
                client.sandboxes.destroy(sandbox_id)
            except Exception as exc:
                _log(f"Warning: failed to destroy sandbox {sandbox_id}: {exc}")
        try:
            client.close()
        except Exception:
            pass
