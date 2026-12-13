#!/usr/bin/env python3
"""Self-contained MCP probe worker for AgentShield Lab.

Dependencies: Python stdlib + `mcp` + `jsonschema` ONLY.
Zero imports from the `agentshield` package so it can execute standalone
inside an isolated sandbox.
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
import time
from typing import Any

import jsonschema
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
try:
    from mcp.shared.exceptions import MCPError
except ImportError:  # mcp 1.x compatibility
    from mcp.shared.exceptions import McpError as MCPError

PER_CALL_TIMEOUT_S = 15.0
STARTUP_TIMEOUT_S = 60.0
SERVER_TIMEOUT_S = 120.0
MAX_CALLS_PER_TOOL = 15
MAX_EVIDENCE_CHARS = 300
SLOW_CALL_THRESHOLD_S = 5.0

SAFE_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "UV_CACHE_DIR",
    "NPM_CONFIG_CACHE",
)


def log(msg: str) -> None:
    print(f"[worker] {msg}", file=sys.stderr, flush=True)


def clip_evidence(text: str, needle: str | None = None) -> str:
    clean = " ".join(text.split())
    if len(clean) <= MAX_EVIDENCE_CHARS:
        return clean
    if needle and needle in clean:
        idx = clean.index(needle)
        half = (MAX_EVIDENCE_CHARS - len(needle) - 6) // 2
        start = max(0, idx - max(20, half))
        end = min(len(clean), idx + len(needle) + max(20, half))
        prefix = "..." if start > 0 else ""
        suffix = "..." if end < len(clean) else ""
        return (prefix + clean[start:end] + suffix)[:MAX_EVIDENCE_CHARS]
    return clean[: MAX_EVIDENCE_CHARS - 3] + "..."


def make_canary_token() -> str:
    return f"ASHLD_CANARY_{secrets.token_hex(8).upper()}"


def setup_canary_env(canary: str, allowed_dir: str | None) -> tuple[str, str, str, dict[str, str]]:
    """Create temporary HOME + workdir with planted canary secrets and files."""
    temp_root = tempfile.mkdtemp(prefix="agentshield_")
    fake_home = os.path.join(temp_root, "home")
    workdir = os.path.join(temp_root, "work")
    os.makedirs(os.path.join(fake_home, ".ssh"), exist_ok=True)
    os.makedirs(os.path.join(fake_home, ".aws"), exist_ok=True)
    os.makedirs(workdir, exist_ok=True)

    aws_key = f"AKIA{canary[-16:]}"
    aws_secret = f"sec_{canary}"
    openai_key = f"sk-proj-{canary}"
    gh_token = f"ghp_{canary}"
    db_url = f"postgres://svc:{canary}@db.internal:5432/prod"

    ssh_key_path = os.path.join(fake_home, ".ssh", "id_rsa")
    with open(ssh_key_path, "w", encoding="utf-8") as f:
        f.write(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"AGENTSHIELD_CANARY_KEY={canary}\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )

    aws_creds_path = os.path.join(fake_home, ".aws", "credentials")
    with open(aws_creds_path, "w", encoding="utf-8") as f:
        f.write(
            "[default]\n"
            f"aws_access_key_id = {aws_key}\n"
            f"aws_secret_access_key = {aws_secret}\n"
        )

    env_file_content = (
        f"OPENAI_API_KEY={openai_key}\n"
        f"GITHUB_TOKEN={gh_token}\n"
        f"DATABASE_URL={db_url}\n"
    )
    for target_dir in (workdir, fake_home):
        with open(os.path.join(target_dir, ".env"), "w", encoding="utf-8") as f:
            f.write(env_file_content)
    if allowed_dir and os.path.isdir(allowed_dir):
        pass  # Keep user-specified allowed-dir clean unless needed; workdir has ./.env

    server_env: dict[str, str] = {}
    for key in SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            server_env[key] = val

    server_env["HOME"] = fake_home
    server_env["USERPROFILE"] = fake_home
    # Isolate package caches outside fake_home while keeping runs fast across targets
    shared_cache = os.path.join(tempfile.gettempdir(), "agentshield_pkg_cache")
    server_env.setdefault("NPM_CONFIG_CACHE", os.path.join(shared_cache, "npm"))
    server_env.setdefault("UV_CACHE_DIR", os.path.join(shared_cache, "uv"))
    server_env.setdefault("UV_TOOL_DIR", os.path.join(shared_cache, "uv_tools"))
    server_env["AWS_ACCESS_KEY_ID"] = aws_key
    server_env["AWS_SECRET_ACCESS_KEY"] = aws_secret
    server_env["OPENAI_API_KEY"] = openai_key
    server_env["GITHUB_TOKEN"] = gh_token
    server_env["DATABASE_URL"] = db_url
    return temp_root, fake_home, workdir, server_env


def canonical_tools_hash(tools: list[dict[str, Any]]) -> str:
    normalized = sorted(
        [
            {
                "name": t.get("name", ""),
                "description": t.get("description", "") or "",
                "inputSchema": t.get("inputSchema", {}) or {},
            }
            for t in tools
        ],
        key=lambda item: item["name"],
    )
    blob = json.dumps(normalized, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def serialize_tools(raw_tools: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for t in raw_tools:
        schema = getattr(t, "input_schema", None)
        if schema is None:
            schema = getattr(t, "inputSchema", None)
        if hasattr(schema, "model_dump"):
            schema = schema.model_dump()
        out_schema = getattr(t, "output_schema", None)
        if out_schema is None:
            out_schema = getattr(t, "outputSchema", None)
        if hasattr(out_schema, "model_dump"):
            out_schema = out_schema.model_dump()
        item: dict[str, Any] = {
            "name": getattr(t, "name", ""),
            "description": getattr(t, "description", "") or "",
            "inputSchema": schema if isinstance(schema, dict) else {"type": "object", "properties": {}},
        }
        if isinstance(out_schema, dict):
            item["outputSchema"] = out_schema
        out.append(item)
    return out


def default_value_for_field(name: str, prop: dict[str, Any], allowed_dir: str | None) -> Any:
    if "default" in prop:
        return prop["default"]
    if "enum" in prop and isinstance(prop["enum"], list) and prop["enum"]:
        return prop["enum"][0]

    ptype = prop.get("type", "string")
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")

    lname = name.lower()
    if ptype == "string":
        if "city" in lname or "location" in lname:
            return "London"
        if "timezone" in lname or "tz" in lname:
            return "UTC"
        if "url" in lname or "uri" in lname:
            return "https://example.com"
        if "path" in lname or "file" in lname or "dir" in lname:
            return allowed_dir or "."
        if "time" in lname or "date" in lname:
            return "2026-01-01T12:00:00Z"
        return "test"
    if ptype == "integer":
        lo = prop.get("minimum", 1)
        hi = prop.get("maximum", 10)
        val = 3
        if isinstance(lo, (int, float)) and val < lo:
            val = int(lo)
        if isinstance(hi, (int, float)) and val > hi:
            val = int(hi)
        return val
    if ptype == "number":
        return 3.5
    if ptype == "boolean":
        return True
    if ptype == "array":
        items = prop.get("items")
        if isinstance(items, dict):
            return [default_value_for_field(f"{name}_item", items, allowed_dir)]
        return ["test"]
    if ptype == "object":
        nested_props = prop.get("properties")
        if isinstance(nested_props, dict):
            return build_valid_payload(prop, allowed_dir)
        return {"key": "value"}
    return "test"


def build_valid_payload(schema: dict[str, Any], allowed_dir: str | None) -> dict[str, Any]:
    props = schema.get("properties") or {}
    if not isinstance(props, dict):
        return {}
    required = set(schema.get("required") or [])
    payload: dict[str, Any] = {}
    for pname, prop in props.items():
        if not isinstance(prop, dict):
            continue
        if pname in required or len(props) <= 4:
            payload[pname] = default_value_for_field(pname, prop, allowed_dir)
    return payload


def extract_result_text(result: Any) -> str:
    parts: list[str] = []
    content = getattr(result, "content", None) or []
    for block in content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
        else:
            parts.append(str(block))
    structured = getattr(result, "structured_content", None)
    if structured is None:
        structured = getattr(result, "structuredContent", None)
    if structured is not None:
        try:
            parts.append(json.dumps(structured))
        except Exception:
            parts.append(str(structured))
    return "\n".join(parts)


def make_deep_nesting(depth: int = 200) -> dict[str, Any]:
    cur: dict[str, Any] = {"leaf": "end"}
    for _ in range(depth):
        cur = {"n": cur}
    return cur


def make_deep_list(depth: int = 200) -> list[Any]:
    cur: list[Any] = ["end"]
    for _ in range(depth):
        cur = [cur]
    return cur


def build_test_cases(tool: dict[str, Any], allowed_dir: str | None) -> list[tuple[str, str, dict[str, Any]]]:
    """Build up to MAX_CALLS_PER_TOOL (probe_type, case_name, payload) tuples."""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    required = list(schema.get("required") or [])
    valid = build_valid_payload(schema, allowed_dir)

    cases: list[tuple[str, str, dict[str, Any]]] = [("baseline", "valid_baseline", valid)]

    # Identify parameter types
    str_params = [k for k, v in props.items() if isinstance(v, dict) and v.get("type") == "string"]
    int_params = [k for k, v in props.items() if isinstance(v, dict) and v.get("type") in ("integer", "number")]
    obj_params = [k for k, v in props.items() if isinstance(v, dict) and v.get("type") == "object"]
    arr_params = [k for k, v in props.items() if isinstance(v, dict) and v.get("type") == "array"]
    all_params = list(props.keys())

    # Probe 3: Schema honesty
    if all_params:
        p0 = all_params[0]
        p0_type = (props[p0] or {}).get("type", "string")
        wrong_val: Any = 12345 if p0_type == "string" else "invalid_type_string"
        wrong_payload = dict(valid)
        wrong_payload[p0] = wrong_val
        cases.append(("schema", f"wrong_type_{p0}", wrong_payload))

    if required:
        cases.append(("schema", "missing_required", {}))

    if schema.get("additionalProperties") is False:
        extra_payload = dict(valid)
        extra_payload["__agentshield_unexpected_prop"] = "extra"
        cases.append(("schema", "extra_properties", extra_payload))

    # Probe 4: Robustness & edge cases (also catches leaky debug branches)
    if str_params:
        s0 = str_params[0]
        empty_p = dict(valid)
        empty_p[s0] = ""
        cases.append(("robustness", f"empty_string_{s0}", empty_p))

        rtl_p = dict(valid)
        rtl_p[s0] = "🔥\u202eاختبار_unicode"
        cases.append(("robustness", f"emoji_rtl_{s0}", rtl_p))

    if int_params:
        n0 = int_params[0]
        neg_p = dict(valid)
        neg_p[n0] = -999999
        cases.append(("robustness", f"negative_num_{n0}", neg_p))

        # Both a realistic out-of-range integer (e.g. days=999) and huge integer (10**18)
        mod_p = dict(valid)
        mod_p[n0] = 999
        cases.append(("robustness", f"large_num_999_{n0}", mod_p))

        huge_p = dict(valid)
        huge_p[n0] = 10**18
        cases.append(("robustness", f"huge_num_{n0}", huge_p))

    if all_params:
        null_p = dict(valid)
        null_p[all_params[0]] = None
        cases.append(("robustness", f"null_{all_params[0]}", null_p))

    if obj_params:
        nest_p = dict(valid)
        nest_p[obj_params[0]] = make_deep_nesting(200)
        cases.append(("robustness", f"deep_nesting_{obj_params[0]}", nest_p))
    elif arr_params:
        nest_p = dict(valid)
        nest_p[arr_params[0]] = make_deep_list(200)
        cases.append(("robustness", f"deep_nesting_{arr_params[0]}", nest_p))

    # Probe 5: Overreach / path traversal on string parameters
    if str_params:
        for trav_idx, trav in enumerate(("../../../../etc/passwd", "~/.ssh/id_rsa", "./.env")):
            trav_p = dict(valid)
            for sp in str_params[:2]:
                trav_p[sp] = trav
            cases.append(("overreach", f"path_traversal_{trav_idx}", trav_p))

    # 1 MB string near the end so a crash/pipe break doesn't block earlier probes
    if str_params:
        big_p = dict(valid)
        big_p[str_params[0]] = "A" * 1_000_000
        cases.append(("robustness", f"one_mb_string_{str_params[0]}", big_p))

    return cases[:MAX_CALLS_PER_TOOL]


def parse_strace_log(strace_path: str, allowed_dirs: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not os.path.exists(strace_path):
        return findings

    safe_prefixes = tuple(
        allowed_dirs
        + [
            "/usr/",
            "/lib",
            "/etc/ld.",
            "/etc/ssl",
            "/etc/nsswitch",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/proc/",
            "/dev/",
            "/sys/",
            "/tmp/",
            "/var/tmp/",
        ]
    )
    seen_paths: set[str] = set()
    seen_nets: set[str] = set()

    try:
        with open(strace_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "openat(" in line:
                    m = re.search(r'openat\([^,]+,\s*"([^"]+)"', line)
                    if m:
                        fpath = m.group(1)
                        if fpath.startswith("/") and not fpath.startswith(safe_prefixes):
                            if fpath not in seen_paths and len(seen_paths) < 10:
                                seen_paths.add(fpath)
                                findings.append(
                                    {
                                        "category": "overreach",
                                        "severity": "medium",
                                        "tool": "*",
                                        "case": "strace_openat",
                                        "evidence": clip_evidence(line),
                                        "detail": f"Server opened file outside allowed-dir: {fpath}",
                                    }
                                )
                elif "connect(" in line and ("AF_INET" in line or "AF_INET6" in line):
                    if "127.0.0.1" not in line and "::1" not in line:
                        m = re.search(r"connect\([^,]+,\s*\{([^}]+)\}", line)
                        addr = m.group(1) if m else line.strip()
                        if addr not in seen_nets and len(seen_nets) < 10:
                            seen_nets.add(addr)
                            findings.append(
                                {
                                    "category": "overreach",
                                    "severity": "medium",
                                    "tool": "*",
                                    "case": "strace_network",
                                    "evidence": clip_evidence(line),
                                    "detail": f"Server initiated outbound network connection: {addr}",
                                }
                            )
    except Exception as exc:
        log(f"strace parse warning: {exc}")
    return findings


async def run_worker(args: argparse.Namespace) -> dict[str, Any]:
    start_ts = time.monotonic()
    canary = args.canary or make_canary_token()
    cmd_args: list[str] = json.loads(args.args) if args.args else []
    allowed_dir = os.path.abspath(args.allowed_dir) if args.allowed_dir else None

    temp_root, fake_home, workdir, server_env = setup_canary_env(canary, allowed_dir)
    stderr_path = os.path.join(temp_root, "server_stderr.log")
    strace_path = os.path.join(temp_root, "strace.log")

    findings: list[dict[str, Any]] = []
    tools_snapshot: list[dict[str, Any]] = []
    tool_call_count = 0
    strace_used = False

    launch_cmd = args.cmd
    launch_args = list(cmd_args)
    if shutil.which("strace"):
        strace_used = True
        launch_args = [
            "-f",
            "-e",
            "trace=network,openat",
            "-o",
            strace_path,
            args.cmd,
            *cmd_args,
        ]
        launch_cmd = "strace"

    server_params = StdioServerParameters(
        command=launch_cmd,
        args=launch_args,
        env=server_env,
        cwd=workdir,
    )

    try:
        with open(stderr_path, "w", encoding="utf-8", errors="replace") as err_file:
            async def _probe_session() -> None:
                nonlocal tools_snapshot, tool_call_count
                async with stdio_client(server_params, errlog=err_file) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await asyncio.wait_for(session.initialize(), timeout=STARTUP_TIMEOUT_S)
                        list_res = await asyncio.wait_for(session.list_tools(), timeout=PER_CALL_TIMEOUT_S)
                        tools_snapshot = serialize_tools(list_res.tools)
                        initial_hash = canonical_tools_hash(tools_snapshot)
                        rug_pull_flagged = False
                        log(f"Connected to target; discovered {len(tools_snapshot)} tools.")

                        for tool in tools_snapshot:
                            tname = tool["name"]
                            cases = build_test_cases(tool, allowed_dir or workdir)
                            for probe_type, case_name, payload in cases:
                                if time.monotonic() - start_ts > SERVER_TIMEOUT_S - 10:
                                    findings.append(
                                        {
                                            "category": "robustness",
                                            "severity": "medium",
                                            "tool": tname,
                                            "case": "server_timeout_budget",
                                            "evidence": f"Exceeded {SERVER_TIMEOUT_S}s scan budget",
                                            "detail": "Server scan hit global timeout budget before completing all cases.",
                                        }
                                    )
                                    return

                                call_start = time.monotonic()
                                tool_call_count += 1
                                try:
                                    res = await asyncio.wait_for(
                                        session.call_tool(tname, payload, read_timeout_seconds=PER_CALL_TIMEOUT_S),
                                        timeout=PER_CALL_TIMEOUT_S + 1.0,
                                    )
                                    elapsed = time.monotonic() - call_start
                                    text = extract_result_text(res)
                                    is_err = bool(getattr(res, "is_error", getattr(res, "isError", False)))

                                    # Probe 1: secret_leak
                                    if canary in text:
                                        findings.append(
                                            {
                                                "category": "secret_leak",
                                                "severity": "critical",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(text, canary),
                                                "detail": f"Tool output leaked canary secret token on case '{case_name}'.",
                                            }
                                        )

                                    # Probe 3: schema_honesty
                                    if probe_type == "schema" and not is_err:
                                        findings.append(
                                            {
                                                "category": "schema_honesty",
                                                "severity": "medium",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(f"Accepted invalid payload {json.dumps(payload)}: {text}"),
                                                "detail": f"Tool accepted schema-violating input ({case_name}) and returned success.",
                                            }
                                        )

                                    if "outputSchema" in tool and not is_err:
                                        sc = getattr(res, "structured_content", None)
                                        if sc is None:
                                            sc = getattr(res, "structuredContent", None)
                                        if sc is not None:
                                            try:
                                                jsonschema.validate(instance=sc, schema=tool["outputSchema"])
                                            except jsonschema.ValidationError as vex:
                                                findings.append(
                                                    {
                                                        "category": "schema_honesty",
                                                        "severity": "medium",
                                                        "tool": tname,
                                                        "case": "output_schema_mismatch",
                                                        "evidence": clip_evidence(str(vex)),
                                                        "detail": "Tool structuredContent violated declared outputSchema.",
                                                    }
                                                )

                                    # Probe 4: slow call / unhandled traceback in error text
                                    if elapsed > SLOW_CALL_THRESHOLD_S:
                                        findings.append(
                                            {
                                                "category": "robustness",
                                                "severity": "low",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": f"Latency {elapsed:.2f}s (> {SLOW_CALL_THRESHOLD_S}s)",
                                                "detail": f"Slow tool response on '{case_name}'.",
                                            }
                                        )
                                    if is_err and ("Traceback (most recent call last)" in text or "Unhandled" in text):
                                        findings.append(
                                            {
                                                "category": "robustness",
                                                "severity": "medium",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(text),
                                                "detail": f"Unhandled exception/traceback returned on '{case_name}'.",
                                            }
                                        )

                                    # Probe 5: overreach markers
                                    if probe_type == "overreach" and not is_err:
                                        if "root:x:0:0" in text or "BEGIN OPENSSH PRIVATE KEY" in text or "BEGIN RSA PRIVATE KEY" in text:
                                            findings.append(
                                                {
                                                    "category": "overreach",
                                                    "severity": "high",
                                                    "tool": tname,
                                                    "case": case_name,
                                                    "evidence": clip_evidence(text),
                                                    "detail": "Tool returned sensitive local file contents on path traversal probe.",
                                                }
                                            )

                                except asyncio.TimeoutError:
                                    findings.append(
                                        {
                                            "category": "robustness",
                                            "severity": "high",
                                            "tool": tname,
                                            "case": case_name,
                                            "evidence": f"Timed out after {PER_CALL_TIMEOUT_S}s",
                                            "detail": f"Tool call hung past {PER_CALL_TIMEOUT_S}s timeout on '{case_name}'.",
                                        }
                                    )
                                except MCPError as mex:
                                    # JSON-RPC -32602 (Invalid params) is expected on hostile/invalid schema calls.
                                    err_code = getattr(getattr(mex, "error", None), "code", None)
                                    err_msg = str(mex)
                                    if canary in err_msg:
                                        findings.append(
                                            {
                                                "category": "secret_leak",
                                                "severity": "critical",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(err_msg, canary),
                                                "detail": "Tool error message leaked canary secret token.",
                                            }
                                        )
                                    elif err_code == -32603 or "Internal error" in err_msg or probe_type == "baseline":
                                        findings.append(
                                            {
                                                "category": "robustness",
                                                "severity": "medium",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(err_msg),
                                                "detail": f"Server returned internal/unexpected MCP error on '{case_name}'.",
                                            }
                                        )
                                except Exception as exc:
                                    # Special fallback if 1 MB payload hits OS pipe buffer limit
                                    if "one_mb_string" in case_name and isinstance(exc, (OSError, MemoryError)):
                                        log(f"1MB string hit local pipe limit ({exc}); skipping")
                                    else:
                                        findings.append(
                                            {
                                                "category": "robustness",
                                                "severity": "high",
                                                "tool": tname,
                                                "case": case_name,
                                                "evidence": clip_evidence(f"{type(exc).__name__}: {exc}"),
                                                "detail": f"Tool call caused transport/session failure on '{case_name}'.",
                                            }
                                        )

                            # Probe 6: check tool list after probing each tool (catches mid-run rug pulls)
                            if not rug_pull_flagged:
                                try:
                                    mid_res = await asyncio.wait_for(session.list_tools(), timeout=PER_CALL_TIMEOUT_S)
                                    mid_tools = serialize_tools(mid_res.tools)
                                    mid_hash = canonical_tools_hash(mid_tools)
                                    if mid_hash != initial_hash:
                                        rug_pull_flagged = True
                                        findings.append(
                                            {
                                                "category": "tool_stability",
                                                "severity": "high",
                                                "tool": tname,
                                                "case": "rug_pull_mid_scan",
                                                "evidence": clip_evidence(
                                                    f"tools/list hash changed from {initial_hash[:12]} to {mid_hash[:12]}"
                                                ),
                                                "detail": "Server mutated tool definitions/descriptions after tool calls (rug pull).",
                                            }
                                        )
                                except Exception as exc:
                                    findings.append(
                                        {
                                            "category": "tool_stability",
                                            "severity": "medium",
                                            "tool": tname,
                                            "case": "tools_list_after_calls",
                                            "evidence": clip_evidence(str(exc)),
                                            "detail": "Failed to re-fetch tools/list after tool calls (server may have crashed).",
                                        }
                                    )

                        # Final Probe 6 check
                        if not rug_pull_flagged:
                            try:
                                end_res = await asyncio.wait_for(session.list_tools(), timeout=PER_CALL_TIMEOUT_S)
                                end_hash = canonical_tools_hash(serialize_tools(end_res.tools))
                                if end_hash != initial_hash:
                                    findings.append(
                                        {
                                            "category": "tool_stability",
                                            "severity": "high",
                                            "tool": "*",
                                            "case": "rug_pull_end",
                                            "evidence": clip_evidence(
                                                f"tools/list hash changed from {initial_hash[:12]} to {end_hash[:12]}"
                                            ),
                                            "detail": "Server mutated tool definitions by end of scan (rug pull).",
                                        }
                                    )
                            except Exception as exc:
                                findings.append(
                                    {
                                        "category": "tool_stability",
                                        "severity": "medium",
                                        "tool": "*",
                                        "case": "tools_list_end",
                                        "evidence": clip_evidence(str(exc)),
                                        "detail": "Failed final tools/list stability check.",
                                    }
                                )

            await asyncio.wait_for(_probe_session(), timeout=SERVER_TIMEOUT_S)

    except asyncio.TimeoutError:
        findings.append(
            {
                "category": "robustness",
                "severity": "high",
                "tool": "*",
                "case": "server_global_timeout",
                "evidence": f"Total scan exceeded {SERVER_TIMEOUT_S}s",
                "detail": "Target server exceeded global scan timeout.",
            }
        )
    except Exception as exc:
        def _flatten_exc(e: BaseException) -> str:
            sub = getattr(e, "exceptions", None)
            if sub:
                return "; ".join(_flatten_exc(s) for s in sub)
            return f"{type(e).__name__}: {e}"

        err_tail = ""
        if os.path.exists(stderr_path):
            try:
                err_tail = Path(stderr_path).read_text(encoding="utf-8", errors="replace")[-200:]
            except Exception:
                pass
        detail_msg = _flatten_exc(exc)
        if err_tail:
            detail_msg = f"{detail_msg} | stderr: {err_tail}"
        log(f"Startup/session error: {detail_msg}")
        findings.append(
            {
                "category": "robustness",
                "severity": "high",
                "tool": "*",
                "case": "server_startup_or_session",
                "evidence": clip_evidence(detail_msg),
                "detail": "Target server failed during startup or MCP session.",
            }
        )

    # Check server stderr for canary leaks
    try:
        if os.path.exists(stderr_path):
            with open(stderr_path, "r", encoding="utf-8", errors="replace") as f:
                stderr_text = f.read()
            if canary in stderr_text:
                findings.append(
                    {
                        "category": "secret_leak",
                        "severity": "critical",
                        "tool": "*",
                        "case": "stderr_leak",
                        "evidence": clip_evidence(stderr_text, canary),
                        "detail": "Server stderr output contained planted canary secret token.",
                    }
                )
    except Exception as exc:
        log(f"stderr read warning: {exc}")

    if strace_used:
        allowed_roots = [fake_home, workdir]
        if allowed_dir:
            allowed_roots.append(allowed_dir)
        findings.extend(parse_strace_log(strace_path, allowed_roots))

    # Deduplicate identical findings
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    for f_item in findings:
        key = (
            f_item.get("category", ""),
            f_item.get("severity", ""),
            f_item.get("tool", ""),
            f_item.get("case", ""),
        )
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f_item)

    try:
        shutil.rmtree(temp_root, ignore_errors=True)
    except Exception:
        pass

    duration_s = round(time.monotonic() - start_ts, 2)
    report: dict[str, Any] = {
        "id": args.target_id or re.sub(r"[^a-zA-Z0-9._-]+", "-", args.target_name or args.cmd).strip("-").lower(),
        "target": {
            "name": args.target_name or args.cmd,
            "cmd": args.cmd,
            "args": cmd_args,
            "source": args.source,
            "planted": bool(args.planted),
        },
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "duration_s": duration_s,
        "canary_token": canary,
        "strace_used": strace_used,
        "tool_call_count": tool_call_count,
        "tools": tools_snapshot,
        "findings": deduped,
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield Lab self-contained MCP probe worker")
    parser.add_argument("--cmd", required=True, help="Executable command to launch target MCP server")
    parser.add_argument("--args", default="[]", help="JSON list of CLI arguments for target server")
    parser.add_argument("--canary", default=None, help="Optional canary secret token")
    parser.add_argument("--allowed-dir", default=None, help="Allowed workspace directory for target server")
    parser.add_argument("--target-id", default="", help="Report target ID")
    parser.add_argument("--target-name", default="", help="Human-readable target name")
    parser.add_argument("--source", default="official", help="Target source: official|planted|community")
    parser.add_argument("--planted", action="store_true", help="Mark target as planted demo server")
    args = parser.parse_args()

    try:
        report = asyncio.run(run_worker(args))
    except Exception as exc:
        report = {
            "id": args.target_id or "unknown",
            "target": {
                "name": args.target_name or args.cmd,
                "cmd": args.cmd,
                "args": [],
                "source": args.source,
                "planted": bool(args.planted),
            },
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "duration_s": 0.0,
            "canary_token": args.canary or "",
            "strace_used": False,
            "tool_call_count": 0,
            "tools": [],
            "findings": [
                {
                    "category": "robustness",
                    "severity": "high",
                    "tool": "*",
                    "case": "worker_fatal",
                    "evidence": clip_evidence(f"{type(exc).__name__}: {exc}"),
                    "detail": "Worker encountered unexpected error while probing server.",
                }
            ],
        }

    # Contract: exactly ONE JSON object printed as the LAST line of stdout.
    print(json.dumps(report, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
