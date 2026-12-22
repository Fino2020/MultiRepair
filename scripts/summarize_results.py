#!/usr/bin/env python3
"""Summarise MultiRepair results from each case directory (read-only).

``results/summary.json`` is maintained incrementally by the runner, but it is
not authoritative when several runner processes wrote to the same results
tree: each process only knows the entries loaded at startup plus its own
completions.  The per-case artifacts (``core_report.json`` and ``report.json``)
are written once and never rewritten by another case, so this script rebuilds
the inventory from them.

Examples
--------
    python3 scripts/summarize_results.py --results results
    python3 scripts/summarize_results.py --json-out results/audit_summary.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List


ROOT = Path(__file__).resolve().parents[1]


def classify_case(case_dir: Path) -> Dict[str, Any]:
    """Return one entry derived only from files inside ``case_dir``."""
    project = case_dir.parent.name
    vuln = case_dir.name
    entry: Dict[str, Any] = {
        "project": project,
        "vuln": vuln,
        "key": f"{project}/{vuln}",
        "status": "incomplete",
        "case_dir": str(case_dir),
    }
    core_path = case_dir / "core_report.json"
    report_path = case_dir / "report.json"
    if core_path.is_file():
        try:
            core = json.loads(core_path.read_text(encoding="utf-8"))
        except Exception as exc:
            entry["status"] = "parse_error"
            entry["detail"] = f"core_report.json: {type(exc).__name__}: {exc}"
            return entry
        entry["status"] = "repaired" if core.get("success") is True else "unrepaired"
        for field in (
            "success", "stopped_reason", "llm_calls", "candidates_tried",
        ):
            entry[field] = core.get(field)
        entry["rounds"] = len(core.get("rounds") or [])
        entry["negatives"] = len(core.get("negatives") or [])
        patch = core.get("patch")
        if isinstance(patch, dict):
            entry["patch_id"] = patch.get("id")
            entry["patch_location"] = patch.get("location")
    elif report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception as exc:
            entry["status"] = "parse_error"
            entry["detail"] = f"report.json: {type(exc).__name__}: {exc}"
            return entry
        error = report.get("error")
        if error:
            entry["status"] = "scenario_error"
            entry["error"] = error
        else:
            generation = report.get("generation") or {}
            if isinstance(generation, dict) and generation.get("error"):
                entry["status"] = "scenario_error"
                entry["error"] = generation.get("error")
            else:
                entry["status"] = "partial"
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            entry["report_duration"] = report.get("duration_seconds")
        except Exception:
            pass
    return entry


def collect(results_dir: Path) -> List[Dict[str, Any]]:
    """Collect entries for every ``<project>/<vuln>/`` case directory."""
    entries: List[Dict[str, Any]] = []
    if not results_dir.is_dir():
        return entries
    for project_dir in sorted(p for p in results_dir.iterdir() if p.is_dir()):
        if project_dir.name.startswith("."):
            continue
        for case_dir in sorted(p for p in project_dir.iterdir() if p.is_dir()):
            if case_dir.name.startswith("."):
                continue
            entries.append(classify_case(case_dir))
    return entries


def build_payload(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = Counter(entry["status"] for entry in entries)
    return {
        "total": len(entries),
        "counts": dict(sorted(counts.items())),
        "results": entries,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", default=str(ROOT / "results"))
    parser.add_argument("--json-out", help="write the rebuilt inventory to this path")
    parser.add_argument("--show-incomplete", action="store_true")
    args = parser.parse_args(argv)
    results_dir = Path(args.results).resolve()
    entries = collect(results_dir)
    payload = build_payload(entries)
    print(f"total={payload['total']} counts={json.dumps(payload['counts'], ensure_ascii=False)}")
    for entry in entries:
        status = entry["status"]
        if status in ("repaired", "unrepaired"):
            detail = "tried=%s stop=%s" % (
                entry.get("candidates_tried"), entry.get("stopped_reason"))
            print(f"  {status:14} {entry['key']} {detail}")
        elif status == "scenario_error":
            error = entry.get("error") or {}
            kind = error.get("kind") if isinstance(error, dict) else str(error)[:80]
            print(f"  {status:14} {entry['key']} kind={kind}")
        elif status in ("parse_error", "partial") or args.show_incomplete:
            print(f"  {status:14} {entry['key']} {entry.get('detail', '')}")
    if args.json_out:
        out_path = Path(args.json_out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[written] {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
