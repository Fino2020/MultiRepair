# -*- coding: utf-8 -*-
"""Load the dynamic-analysis trace produced by VulnLoc/CrashRepair.

Priority:
  1. ``taint-analysis-summary.json`` -> ``fix-line-list`` (paper's trace input).
  2. KLEE taint log (``klee-out-taint-0/taint.log`` etc.).
  3. An explicit trace file or ``localization.json`` locations (last resort).
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Iterable, List, Optional, Tuple

from .models import SourceLocation

_TAINT_RE = re.compile(
    r"KLEE:\s*TaintTrack:\s*(?P<file>.+?):(?P<line>\d+):\d+:\d+\s*:"
)


def _coerce_location(item: Any) -> Optional[SourceLocation]:
    if item is None:
        return None
    if isinstance(item, SourceLocation):
        return item
    if isinstance(item, dict):
        if ("file" in item or "filename" in item) and item.get("line") is not None:
            try:
                return SourceLocation(str(item.get("file") or item.get("filename")), int(item.get("line")))
            except (TypeError, ValueError):
                return None
        item = item.get("location") or item.get("fix_location") or item.get("line")
        if isinstance(item, dict):
            file_ = item.get("file") or item.get("filename")
            line_ = item.get("line")
            if file_ is None or line_ is None:
                return None
            return SourceLocation(str(file_), int(line_))
    if isinstance(item, (list, tuple)) and len(item) >= 2:
        try:
            return SourceLocation(str(item[0]), int(item[1]))
        except (TypeError, ValueError):
            return None
    if isinstance(item, str):
        try:
            return SourceLocation.parse(item.strip())
        except ValueError:
            return None
    return None


def _dedupe(locations: Iterable[SourceLocation]) -> List[SourceLocation]:
    result: List[SourceLocation] = []
    seen = set()
    for loc in locations:
        key = (os.path.normpath(loc.file), loc.line)
        if key in seen:
            continue
        seen.add(key)
        result.append(loc)
    return result


def parse_taint_log(path: str) -> List[SourceLocation]:
    locations: List[SourceLocation] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            match = _TAINT_RE.search(raw)
            if not match:
                continue
            file_ = match.group("file").strip()
            # Taint lines sometimes carry a trailing colon or whitespace before the line number.
            file_ = file_.rstrip(":")
            try:
                locations.append(SourceLocation(file_, int(match.group("line"))))
            except ValueError:
                continue
    return _dedupe(locations)


def _find_taint_logs(analysis_dir: str) -> List[str]:
    logs: List[str] = []
    if not os.path.isdir(analysis_dir):
        return logs
    preferred = ["klee-out-taint-0", "klee-out-concrete-0", "klee-out-taint", "klee-out-concrete"]
    for name in preferred:
        candidate = os.path.join(analysis_dir, name, "taint.log")
        if os.path.isfile(candidate) and candidate not in logs:
            logs.append(candidate)
    # Any other klee-out*/taint.log
    try:
        for entry in sorted(os.listdir(analysis_dir)):
            candidate = os.path.join(analysis_dir, entry, "taint.log")
            if os.path.isfile(candidate) and candidate not in logs:
                logs.append(candidate)
    except OSError:
        pass
    return logs


def load_trace_from_summary(analysis_dir: str) -> Tuple[List[SourceLocation], str]:
    direct = os.path.join(analysis_dir, "taint-analysis-summary.json")
    candidate_files = [direct]
    # Some builds store the summary inside the analysis subdirectory.
    if os.path.isdir(analysis_dir):
        for entry in os.listdir(analysis_dir):
            sub = os.path.join(analysis_dir, entry, "taint-analysis-summary.json")
            if os.path.isfile(sub):
                candidate_files.append(sub)
    for path in candidate_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        items = None
        if isinstance(data, dict):
            for key in ("fix-line-list", "fix_line_list", "taint-lines", "locations"):
                if key in data:
                    items = data[key]
                    break
        elif isinstance(data, list):
            items = data
        if not items:
            continue
        locations = []
        for item in items:
            loc = _coerce_location(item)
            if loc is not None:
                locations.append(loc)
        if locations:
            return _dedupe(locations), path
    return [], ""


def load_trace_from_logs(analysis_dir: str) -> Tuple[List[SourceLocation], str]:
    logs = _find_taint_logs(analysis_dir)
    if not logs:
        return [], ""
    # Prefer a taint-specific log; combine in deterministic order if several exist.
    merged: List[SourceLocation] = []
    used: List[str] = []
    taint_logs = [p for p in logs if "taint" in os.path.basename(os.path.dirname(p))]
    for path in taint_logs or logs[:1]:
        parsed = parse_taint_log(path)
        if parsed:
            merged.extend(parsed)
            used.append(path)
    if not merged:
        return [], ""
    return _dedupe(merged), ";".join(used)


def load_trace(
    analysis_dir: Optional[str] = None,
    trace_file: Optional[str] = None,
    localization_path: Optional[str] = None,
) -> Tuple[List[SourceLocation], str]:
    """Return ``(trace, source_description)`` following the documented priority."""
    if trace_file:
        if not os.path.isfile(trace_file):
            raise FileNotFoundError(trace_file)
        if trace_file.endswith(".json"):
            with open(trace_file, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                data = data.get("trace") or data.get("fix-line-list") or []
            locs = [loc for loc in (_coerce_location(i) for i in data) if loc is not None]
            return _dedupe(locs), trace_file
        locs = parse_taint_log(trace_file)
        if not locs:
            # plain text: one location per line
            with open(trace_file, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    try:
                        locs.append(SourceLocation.parse(raw.strip()))
                    except ValueError:
                        continue
        return _dedupe(locs), trace_file

    if analysis_dir:
        locations, source = load_trace_from_summary(analysis_dir)
        if locations:
            return locations, source
        locations, source = load_trace_from_logs(analysis_dir)
        if locations:
            return locations, source

    if localization_path and os.path.isfile(localization_path):
        try:
            with open(localization_path, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            entries = data if isinstance(data, list) else data.get("locations", [])
            locations = []
            for item in entries:
                if isinstance(item, dict) and item.get("ignore"):
                    continue
                loc = _coerce_location(item)
                if loc is not None:
                    locations.append(loc)
            if locations:
                return _dedupe(locations), localization_path + " (fallback)"
        except (OSError, ValueError):
            pass
    return [], ""


def load_taint_arguments(analysis_dir: str) -> List[Tuple[SourceLocation, str, str]]:
    """Optional detailed taint arguments (location, marker, value) for diagnostics."""
    result: List[Tuple[SourceLocation, str, str]] = []
    for path in _find_taint_logs(analysis_dir):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    match = _TAINT_RE.search(raw)
                    if not match:
                        continue
                    rest = raw[match.end():].strip()
                    loc = SourceLocation(match.group("file").strip().rstrip(":"), int(match.group("line")))
                    result.append((loc, "taint", rest))
        except OSError:
            continue
    return result
