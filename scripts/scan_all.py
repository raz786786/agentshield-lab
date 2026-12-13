"""Batch scanner and leaderboard index builder for AgentShield Lab."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentshield.cli import RESULTS_DIR, TARGETS_PATH, load_targets, save_report, scan_target

GRADE_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}


def rebuild_index(results_dir: Path = RESULTS_DIR) -> list[dict[str, Any]]:
    """Rebuild results/index.json from all saved results/<id>.json reports."""
    results_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []

    for path in sorted(results_dir.glob("*.json")):
        if path.name == "index.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[scan_all] skipping unreadable {path.name}: {exc}", file=sys.stderr)
            continue

        target = data.get("target") or {}
        findings = data.get("findings") or []
        critical_count = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
        entries.append(
            {
                "id": data.get("id", path.stem),
                "name": target.get("name", path.stem),
                "source": target.get("source", "official"),
                "planted": bool(target.get("planted", False)),
                "grade": data.get("grade", "F"),
                "score": data.get("score", 0),
                "critical_count": critical_count,
                "finding_count": len(findings),
                "tool_count": len(data.get("tools") or []),
                "scanned_at": data.get("scanned_at", ""),
                "runner": data.get("runner", "local"),
                "duration_s": data.get("duration_s", 0.0),
            }
        )

    entries.sort(key=lambda e: (GRADE_ORDER.get(e["grade"], 9), -int(e["score"]), e["id"]))
    index_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(entries),
        "servers": entries,
    }
    tmp_path = results_dir / "index.json.tmp"
    out_path = results_dir / "index.json"
    tmp_path.write_text(json.dumps(index_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp_path.replace(out_path)
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan targets from targets.yaml and rebuild leaderboard index.")
    parser.add_argument("--runner", choices=["local", "sandcovery"], default="local")
    parser.add_argument("--only", default="", help="Comma-separated list of target IDs")
    parser.add_argument("--source", choices=["official", "planted", "community"], default=None)
    parser.add_argument("--index-only", action="store_true", help="Only rebuild results/index.json from existing reports")
    args = parser.parse_args(argv)

    if args.index_only:
        entries = rebuild_index()
        print(f"Rebuilt results/index.json with {len(entries)} servers.")
        return 0

    if args.runner == "local" and args.source == "community":
        print("Safety refusal: community targets must never run on the local runner. Use --runner sandcovery.", file=sys.stderr)
        return 2

    targets = load_targets(TARGETS_PATH)
    only_ids = {x.strip() for x in args.only.split(",") if x.strip()} if args.only else set()

    selected: list[dict[str, Any]] = []
    for t in targets:
        if only_ids and t.get("id") not in only_ids:
            continue
        if args.source and t.get("source") != args.source:
            continue
        if args.runner == "local" and t.get("source") == "community":
            print(f"Safety refusal: skipping community target '{t.get('id')}' on local runner.", file=sys.stderr)
            return 2
        selected.append(t)

    if not selected:
        print("No matching targets selected.", file=sys.stderr)
        return 1

    for t in selected:
        tid = t.get("id", "unknown")
        print(f"[scan_all] Scanning {tid} via {args.runner}...", flush=True)
        try:
            report = scan_target(t, runner=args.runner)
            save_report(report)
            print(
                f"[scan_all] {tid}: Grade {report['grade']} ({report['score']}/100) | "
                f"Tools={len(report['tools'])} Findings={len(report['findings'])} Duration={report['duration_s']}s",
                flush=True,
            )
        except Exception as exc:
            print(f"[scan_all] ERROR scanning {tid}: {exc}", file=sys.stderr)

    entries = rebuild_index()
    print(f"[scan_all] Rebuilt results/index.json ({len(entries)} servers).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
