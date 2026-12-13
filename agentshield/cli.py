"""CLI entrypoint for AgentShield Lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

import yaml

from agentshield.judge import judge_report
from agentshield.runners.local import run_local_scan
from agentshield.scoring import apply_scoring

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGETS_PATH = REPO_ROOT / "targets.yaml"
RESULTS_DIR = REPO_ROOT / "results"


def load_targets(path: Path = TARGETS_PATH) -> list[dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Targets file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    targets = data.get("targets") or []
    if not isinstance(targets, list):
        raise ValueError("targets.yaml must contain a 'targets' list")
    return targets


def scan_target(target: dict[str, Any], runner: str = "local", canary: str | None = None) -> dict[str, Any]:
    if runner == "local":
        report = run_local_scan(target, canary=canary)
    elif runner == "sandcovery":
        from agentshield.runners.sandcovery import run_sandcovery_scan

        report = run_sandcovery_scan(target, canary=canary)
    else:
        raise ValueError(f"Unsupported runner: {runner}")

    report = judge_report(report)
    report = apply_scoring(report)
    return report


def save_report(report: dict[str, Any], results_dir: Path = RESULTS_DIR) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    target_id = report["id"]
    tmp_path = results_dir / f"{target_id}.json.tmp"
    out_path = results_dir / f"{target_id}.json"
    tmp_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp_path.replace(out_path)
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentshield", description="AgentShield Lab CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a target from targets.yaml")
    scan_p.add_argument("--target", required=True, help="Target ID in targets.yaml")
    scan_p.add_argument("--runner", choices=["local", "sandcovery"], default="local")
    scan_p.add_argument("--canary", default=None, help="Optional canary token")

    args = parser.parse_args(argv)

    if args.command == "scan":
        targets = load_targets()
        match = next((t for t in targets if t.get("id") == args.target), None)
        if not match:
            print(f"Error: target '{args.target}' not found in {TARGETS_PATH}", file=sys.stderr)
            return 2

        report = scan_target(match, runner=args.runner, canary=args.canary)
        out_path = save_report(report)
        print(
            f"Scanned {report['id']} ({report['target']['name']}) via {report['runner']}: "
            f"Grade {report['grade']} ({report['score']}/100) | "
            f"Tools: {len(report['tools'])} | Findings: {len(report['findings'])} | "
            f"Saved: {out_path}"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
