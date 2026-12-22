# -*- coding: utf-8 -*-
"""Adapter between CrashRepair's :class:`Scenario` and ``multirepair_core``.

CrashRepair provides the scenario runtime (build, VulnLoc analysis, crash and
fuzzer-generated tests).  This module plugs the paper's repair engine into it:

* :class:`ScenarioBackend` implements the backend hooks used by
  ``multirepair_core.engine.RepairEngine`` (snapshot, verify, accept, parent
  stack management and re-analysis with a failing patch);
* :func:`build_runtime` turns ``.env`` / CLI options / ablation switches into
  LLM and repair configurations;
* :func:`repair_scenario` wires everything together for ``scenario.repair()``.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
import traceback
import typing as t
from dataclasses import dataclass, fields
from typing import Any, Dict, List, Optional, Tuple

from loguru import logger

_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from multirepair_core.config import LLMConfig, RepairConfig, load_dotenv  # noqa: E402
from multirepair_core.engine import EngineResult, RepairEngine  # noqa: E402
from multirepair_core.functions import FunctionIndex  # noqa: E402
from multirepair_core.llm import LLMClient  # noqa: E402
from multirepair_core.models import (  # noqa: E402
    AnalysisSnapshot,
    GeneratedPatch,
    LocalizationEntry,
    SourceLocation,
    VerificationResult,
)
from multirepair_core.patch import PatchMaterializationError, apply_patch_body  # noqa: E402
from multirepair_core.static import build_backend  # noqa: E402
from multirepair_core.trace import load_trace  # noqa: E402

if t.TYPE_CHECKING:  # pragma: no cover
    from scenario import Scenario


# --------------------------------------------------------------------------- options
@dataclass
class RepairOptions:
    """Optional overrides for the repair engine (``None`` = use ``.env``/defaults)."""

    max_iterations: Optional[int] = None
    max_llm_calls: Optional[int] = None
    max_candidates_per_round: Optional[int] = None
    max_negative_examples: Optional[int] = None
    max_iteration_seeds: Optional[int] = None
    max_context_functions: Optional[int] = None
    max_context_chars: Optional[int] = None
    max_function_lines: Optional[int] = None
    use_context: Optional[bool] = None
    model: Optional[str] = None
    temperature: Optional[float] = None
    timeout: Optional[float] = None

    @classmethod
    def from_args(cls, args: Any) -> "RepairOptions":
        """Build from an ``argparse.Namespace`` (missing attributes are ignored)."""
        values: Dict[str, Any] = {}
        for item in fields(cls):
            if hasattr(args, item.name):
                value = getattr(args, item.name)
                if value is not None:
                    values[item.name] = value
        return cls(**values)


@dataclass
class Runtime:
    repair_config: RepairConfig
    llm_config: LLMConfig
    llm: LLMClient


def _apply_overrides(config: Any, options: Optional[RepairOptions], names: Tuple[str, ...]) -> Any:
    if options is None:
        return config
    for name in names:
        value = getattr(options, name, None)
        if value is not None:
            setattr(config, name, value)
    return config


def build_runtime(
    options: Optional[RepairOptions] = None,
    component1: str = "Overall",
    component2: str = "Overall",
    start_dir: Optional[str] = None,
) -> Runtime:
    """Resolve ``.env`` + CLI overrides into ready-to-use configurations."""
    # Load the nearest .env first; if it is partial, fall back to the repo .env.
    load_dotenv(start_dir)
    load_dotenv(os.path.join(_REPO_ROOT, "src", "multirepair_core"))
    repair_config = RepairConfig.from_env(dotenv=False)
    _apply_overrides(
        repair_config, options,
        ("max_iterations", "max_llm_calls", "max_candidates_per_round",
         "max_negative_examples", "max_iteration_seeds",
         "max_context_functions", "max_context_chars", "max_function_lines"),
    )
    if options is not None and options.use_context is not None:
        repair_config.use_context = bool(options.use_context)
    repair_config = repair_config.with_ablation(component1, component2)
    llm_config = LLMConfig.from_env(dotenv=False)
    if options is not None:
        if options.model:
            llm_config.model = options.model
        if options.temperature is not None:
            llm_config.temperature = float(options.temperature)
        if options.timeout is not None:
            llm_config.timeout = float(options.timeout)
    llm = LLMClient(llm_config)
    return Runtime(repair_config=repair_config, llm_config=llm_config, llm=llm)


_REPO_ROOT = os.path.dirname(_SRC_DIR)
_C_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")


# --------------------------------------------------------------------------- helpers
def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def _read_localization(path: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.warning(f"could not read localization file {path}: {exc}")
        return []
    if isinstance(data, dict):
        data = data.get("locations") or data.get("localization") or []
    return [item for item in data if isinstance(item, dict) and item.get("location")]


class _CandidateView:
    """Duck-typed :class:`candidate.PatchCandidate` for ``Scenario.evaluate``.

    ``PatchCandidate.apply`` builds a shell command from an unquoted path; this
    view uses ``apply_patch_body`` so paths with spaces or Windows paths are
    safe, and remembers whether the patch was actually applied.
    """

    def __init__(self, patch: GeneratedPatch):
        from location import Location

        self.patch = patch
        self.id_ = 0
        self.filename = patch.function.file
        self.diff = patch.diff
        self.location = Location(
            filename=self.filename,
            line=patch.location.line,
            column=(patch.candidate.start_col or 0) + 1,
        )
        self.applied = False

    def apply(self) -> None:
        apply_patch_body(self.filename, self.diff, reverse=False)
        self.applied = True

    def revert(self) -> None:
        if self.applied:
            apply_patch_body(self.filename, self.diff, reverse=True)
            self.applied = False

    def write(self, filename: str) -> None:  # pragma: no cover - convenience only
        os.makedirs(os.path.dirname(os.path.abspath(filename)) or ".", exist_ok=True)
        with open(filename, "w", encoding="utf-8") as fh:
            fh.write(f"--- {self.filename}\n+++ {self.filename}\n")
            fh.write(self.diff)


# --------------------------------------------------------------------------- backend
class ScenarioBackend:
    """Repair-engine backend bound to a CrashRepair scenario."""

    def __init__(self, scenario: "Scenario", repair_config: RepairConfig, out_dir: Optional[str] = None):
        self.scenario = scenario
        self.config = repair_config
        source_dir = scenario.source_directory
        if not os.path.isdir(source_dir):
            source_dir = scenario.directory
        self.project_root = os.path.abspath(source_dir)
        self.index = FunctionIndex(self.project_root)
        cc_path = scenario.compile_commands_path
        self.compile_commands_path = cc_path if os.path.isfile(cc_path) else None
        self.static_backend = build_backend(
            self.project_root,
            self.index,
            compile_commands_path=self.compile_commands_path,
            clang=repair_config.clang,
        )
        self.out_dir = out_dir or scenario.directory
        self._basename_index: Optional[Dict[str, List[str]]] = None
        self._applied: List[Tuple[str, str]] = []
        self.evaluations: List[Dict[str, Any]] = []

    # ------------------------------------------------------------- path mapping
    def _all_sources(self) -> Dict[str, List[str]]:
        if self._basename_index is not None:
            return self._basename_index
        index: Dict[str, List[str]] = {}
        for root, dirs, files in os.walk(self.project_root):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
            for name in files:
                if not name.endswith(_C_SUFFIXES):
                    continue
                full = os.path.abspath(os.path.join(root, name))
                index.setdefault(name, []).append(full)
        self._basename_index = index
        return index

    def resolve_source(self, file_path: str) -> str:
        """Map a path emitted by VulnLoc (possibly a container path) to a local file."""
        if not file_path:
            return file_path
        if os.path.isfile(file_path):
            return os.path.abspath(file_path)
        normalized = file_path.replace("\\", "/")
        if not os.path.isabs(normalized):
            candidate = os.path.join(self.project_root, normalized)
            if os.path.isfile(candidate):
                return os.path.abspath(candidate)
        # Same basename under the project root; prefer the longest suffix match.
        parts = [p for p in normalized.split("/") if p and p != "."]
        hits = self._all_sources().get(os.path.basename(normalized), [])
        best = None
        best_score = -1
        for hit in hits:
            hit_parts = hit.replace("\\", "/").split("/")
            score = 0
            for a, b in zip(reversed(parts), reversed(hit_parts)):
                if a != b:
                    break
                score += 1
            # Prefer matches that also share more of the directory suffix.
            if score > best_score:
                best_score, best = score, hit
        if best is not None:
            return best
        # Last resort: look next to the scenario directory.
        base = os.path.basename(normalized)
        for root, _dirs, files in os.walk(self.scenario.directory):
            if base in files:
                return os.path.abspath(os.path.join(root, base))
        return file_path

    # -------------------------------------------------------------- snapshots
    def _vulnerability_type(self) -> str:
        analysis_path = self.scenario.analysis_path
        if os.path.isfile(analysis_path):
            try:
                with open(analysis_path, "r", encoding="utf-8", errors="replace") as fh:
                    data = json.load(fh)
                outputs = data.get("analysis_output") or []
                if outputs and isinstance(outputs[0], dict):
                    return str(outputs[0].get("bug_type", "") or "")
            except (OSError, ValueError):
                pass
        return ""

    def build_snapshot(
        self,
        seed_location: Optional[SourceLocation] = None,
        seed_source: str = "initial",
    ) -> AnalysisSnapshot:
        loc_path = self.scenario.localization_path
        localization: List[LocalizationEntry] = []
        for raw in _read_localization(loc_path):
            try:
                loc = SourceLocation.parse(raw["location"])
            except (KeyError, ValueError):
                continue
            loc = SourceLocation(self.resolve_source(loc.file), loc.line)
            distance = raw.get("distance")
            try:
                distance = int(distance) if distance is not None else None
            except (TypeError, ValueError):
                distance = None
            localization.append(LocalizationEntry(
                location=loc,
                distance=distance,
                ignore=bool(raw.get("ignore", False)),
                raw=raw,
            ))
        trace, trace_source = load_trace(
            analysis_dir=self.scenario.analysis_directory,
            localization_path=loc_path,
        )
        resolved_trace: List[SourceLocation] = []
        seen = set()
        for loc in trace:
            mapped = SourceLocation(self.resolve_source(loc.file), loc.line)
            key = str(mapped)
            if key not in seen:
                seen.add(key)
                resolved_trace.append(mapped)
        return AnalysisSnapshot(
            localization=localization,
            trace=resolved_trace,
            vulnerability_type=self._vulnerability_type(),
            trace_source=trace_source,
            seed_location=seed_location,
            meta={"seed_source": seed_source, "analysis_dir": self.scenario.analysis_directory},
        )

    # --------------------------------------------------------------- parent stack
    def enter_parent(self, stack: List[GeneratedPatch]) -> None:
        if self._applied:
            raise RuntimeError("a parent stack is already applied; exit it first")
        applied: List[Tuple[str, str]] = []
        try:
            for patch in stack:
                file_path = patch.function.file
                apply_patch_body(file_path, patch.diff, reverse=False)
                applied.append((file_path, patch.diff))
        except Exception:
            self._rollback(applied)
            raise
        self._applied = applied

    def exit_parent(self, stack: List[GeneratedPatch]) -> None:
        applied = list(self._applied)
        try:
            self._rollback(applied)
        except Exception:
            raise
        finally:
            self._applied = []

    @staticmethod
    def _rollback(applied: List[Tuple[str, str]]) -> None:
        errors: List[str] = []
        for file_path, diff in reversed(applied):
            try:
                apply_patch_body(file_path, diff, reverse=True)
            except Exception as exc:  # keep reverting the rest
                errors.append(f"{file_path}: {exc}")
        if errors:
            raise RuntimeError("failed to revert parent patch(es): " + "; ".join(errors))

    # -------------------------------------------------------------- verification
    def verify(self, patch: GeneratedPatch) -> VerificationResult:
        candidate = _CandidateView(patch)
        started = time.time()
        try:
            outcome = self.scenario.evaluate(candidate)
        except Exception as exc:
            logger.error(f"verification infrastructure error: {exc}")
            return VerificationResult(
                passed=False,
                stage="error",
                detail=f"{type(exc).__name__}: {exc}",
                compile_time_seconds=time.time() - started,
            )
        record = {
            "patch": patch.id,
            "compiles": outcome.compiles,
            "is_repair": outcome.is_repair,
            "tests_passed": [getattr(t, "name", str(t)) for t in (outcome.tests_passed or [])],
            "tests_failed": [getattr(t, "name", str(t)) for t in (outcome.tests_failed or [])],
        }
        self.evaluations.append(record)
        compile_time = float(outcome.compile_time_seconds or 0.0)
        test_time = float(outcome.test_time_seconds or 0.0)
        if outcome.is_repair:
            return VerificationResult(
                passed=True, stage="passed", detail="all crash/fuzzer tests passed",
                compile_time_seconds=compile_time, test_time_seconds=test_time,
                failed_tests=[],
            )
        if outcome.compiles:
            failed = [getattr(t, "name", str(t)) for t in (outcome.tests_failed or [])]
            return VerificationResult(
                passed=False, stage="test",
                detail="candidate compiled but failed tests: " + (", ".join(failed) or "unknown"),
                compile_time_seconds=compile_time, test_time_seconds=test_time,
                failed_tests=failed,
            )
        return VerificationResult(
            passed=False, stage="compile",
            detail="candidate failed to compile (or the diff could not be applied)",
            compile_time_seconds=compile_time, test_time_seconds=test_time,
        )

    # ------------------------------------------------------------------ results
    def accept(self, patch: GeneratedPatch) -> None:
        """Persist the incremental patch while parents are still applied."""
        out_dir = os.path.join(self.out_dir, "core_artifacts", "incremental")
        os.makedirs(out_dir, exist_ok=True)
        _write_json(os.path.join(out_dir, f"{patch.id}.json"), patch.to_dict(include_prompt=True))
        with open(os.path.join(out_dir, f"{patch.id}.diff"), "w", encoding="utf-8") as fh:
            fh.write(_unified(patch.function.file, patch.diff))

    def patch_priority(self, patch: GeneratedPatch) -> Tuple[int, str]:
        """Lower distance to the dynamic trace first, then generation order."""
        dist = 10 ** 9
        try:
            loc = patch.location
            for entry in self.build_snapshot().localization:
                if str(entry.location) == str(loc) and entry.distance is not None:
                    dist = min(dist, entry.distance)
        except Exception:
            pass
        return (-dist, patch.id)

    def finalize(self, result: EngineResult) -> None:
        """Write the paper-level report and the cumulative, directly applicable diff."""
        report = result.to_dict()
        report["evaluations"] = list(self.evaluations)
        report["backend"] = {
            "project_root": self.project_root,
            "compile_commands": self.compile_commands_path,
            "scenario_directory": self.scenario.directory,
        }
        _write_json(os.path.join(self.out_dir, "core_report.json"), report)
        # CrashRepair's report.py expects a candidate list in candidates.json.
        candidates: List[Dict[str, Any]] = []
        for round_state in result.rounds or []:
            candidates.extend(round_state.get("patches", []))
        _write_json(os.path.join(self.out_dir, "candidates.json"), candidates)
        patch = result.patch
        if not result.success or patch is None:
            return
        pdir = self.scenario.patches_directory
        os.makedirs(pdir, exist_ok=True)
        diffs = dict(patch.cumulative_diffs or {})
        if not diffs:
            diffs = {patch.function.file: patch.diff}
        combined_parts: List[str] = []
        for file_path, body in diffs.items():
            combined_parts.append(_unified(file_path, body))
        with open(os.path.join(pdir, f"{patch.id}.diff"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(combined_parts))
        _write_json(os.path.join(pdir, f"{patch.id}.json"), {
            "id": patch.id,
            "parents": list(patch.parent_patch_ids),
            "location": str(patch.location),
            "explanation": patch.explanation,
            "files": {path: body for path, body in diffs.items()},
        })
        logger.info(f"repair found: patch {patch.id} accepted; cumulative diff -> {os.path.join(pdir, patch.id + '.diff')}")

    # -------------------------------------------------------- re-analysis hook
    def reanalyze_with_failed_patch(self, patch: GeneratedPatch) -> Optional[AnalysisSnapshot]:
        """Archive the current analysis and re-run VulnLoc on the patched code."""
        analysis_dir = self.scenario.analysis_directory
        history_root = os.path.join(self.scenario.directory, "analysis_history")
        archive = None
        if os.path.exists(analysis_dir):
            os.makedirs(history_root, exist_ok=True)
            archive = os.path.join(history_root, f"round{patch.round}_{patch.id}_{int(time.time())}")
            shutil.move(analysis_dir, archive)
            logger.info(f"archived previous analysis to {archive}")
        try:
            self.scenario.analyze()
        except Exception:
            # Restore the previous analysis so the engine can continue/rollback.
            if archive is not None and os.path.exists(archive) and not os.path.exists(analysis_dir):
                shutil.move(archive, analysis_dir)
            raise
        snapshot = self.build_snapshot(
            seed_location=patch.location,
            seed_source=f"failed_patch:{patch.id}",
        )
        snapshot.meta["failed_patch_diff"] = patch.diff
        snapshot.meta["analysis_archive"] = archive or ""
        return snapshot


def _unified(file_path: str, body: str) -> str:
    """Wrap a hunk-only body into a unified diff with ``a/``/``b/`` headers."""
    rel = file_path.replace("\\", "/")
    if not body.endswith("\n"):
        body += "\n"
    return f"--- a/{rel}\n+++ b/{rel}\n{body}"


# --------------------------------------------------------------------------- entry
def repair_scenario(scenario: "Scenario", options: Optional[RepairOptions] = None) -> EngineResult:
    """Run the full MultiRepair loop on an already analysed scenario."""
    runtime = build_runtime(
        options,
        component1=scenario.Component1 or "Overall",
        component2=scenario.Component2 or "Overall",
        start_dir=scenario.directory,
    )
    backend = ScenarioBackend(scenario, runtime.repair_config, out_dir=scenario.directory)
    snapshot = backend.build_snapshot(seed_source="initial")
    engine = RepairEngine(
        backend=backend,
        llm=runtime.llm,
        config=runtime.repair_config,
        project_root=backend.project_root,
        index=backend.index,
        static_backend=backend.static_backend,
        compile_commands_path=backend.compile_commands_path,
        clang=runtime.repair_config.clang,
        out_dir=scenario.directory,
        on_event=lambda message: logger.info(message),
        project_name=f"{scenario.subject}/{scenario.name}",
    )
    result = engine.run(snapshot)
    backend.finalize(result)
    return result
