# -*- coding: utf-8 -*-
"""Contrastive CoT iterative repair engine (paper Steps 3 & 4).

For every search node (a failing-patch stack):
  * build the trace-level inter-procedural context from the current dynamic analysis;
  * enumerate multi-granularity candidate causes in pre-order for each localization site;
  * generate a patch with the positive cause and all accumulated negative examples;
  * verify the patch through the injected backend; passing patches are accepted,
    failing ones are appended to the negative examples;
  * after exhausting the node's candidate causes, the highest-priority
    test-failing patches ``P`` (at most ``max_iteration_seeds``, default 2 as in
    the official iterative workflow) are applied on top of their parent stack
    and the project is re-analysed (localization + execution trace) to obtain
    child seeds.  The search therefore *broadens* over failing patches while
    bounding the number of iteration branches; it continues until a patch passes
    verification or the depth reaches ``max_iterations`` (Max_i).
"""
from __future__ import annotations

import json
import os
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import RepairConfig
from .context import TraceContextBuilder, format_context
from .functions import FunctionIndex
from .llm import LLMError, ResponseParseError
from .models import (
    AnalysisSnapshot,
    GeneratedPatch,
    VerificationResult,
)
from .patch import PatchMaterializationError, materialize_patch
from .prompts import SYSTEM_PROMPT, NegativeExample, build_user_prompt
from .rootcause import split_location


@dataclass
class EngineResult:
    success: bool
    patch: Optional[GeneratedPatch]
    stopped_reason: str
    rounds: List[Dict[str, Any]]
    negatives: List[NegativeExample]
    llm_calls: int
    candidates_tried: int
    state: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "stopped_reason": self.stopped_reason,
            "llm_calls": self.llm_calls,
            "candidates_tried": self.candidates_tried,
            "patch": self.patch.to_dict() if self.patch else None,
            "rounds": self.rounds,
            "negatives": [n.to_dict() for n in self.negatives],
        }


class RepairEngine:
    def __init__(
        self,
        backend,
        llm,
        config: Optional[RepairConfig] = None,
        project_root: str = ".",
        index: Optional[FunctionIndex] = None,
        static_backend=None,
        compile_commands_path: Optional[str] = None,
        clang: Optional[str] = None,
        out_dir: Optional[str] = None,
        on_event: Optional[Callable[[str], None]] = None,
        project_name: str = "",
    ):
        self.backend = backend
        self.llm = llm
        self.config = config or RepairConfig()
        self.project_root = project_root
        self.index = index or FunctionIndex(project_root)
        self.static_backend = static_backend
        self.compile_commands_path = compile_commands_path
        self.clang = clang or self.config.clang
        self.out_dir = out_dir
        self.on_event = on_event
        self.project_name = project_name
        self.state: Dict[str, Any] = {}
        self._llm_calls = 0
        self._patch_seq = 0
        self._negatives: List[NegativeExample] = []
        self._stop_reason: Optional[str] = None

    # ------------------------------------------------------------------ utils
    def _log(self, message: str) -> None:
        if self.on_event is not None:
            try:
                self.on_event(message)
            except Exception:
                pass

    def _save_state(self) -> None:
        if not self.out_dir:
            return
        try:
            os.makedirs(self.out_dir, exist_ok=True)
            path = os.path.join(self.out_dir, "repair_trace.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.state, fh, indent=2, ensure_ascii=False)
        except OSError as exc:
            self._log("failed to persist repair_trace.json: %s" % exc)

    def _llm_budget_exhausted(self) -> bool:
        return bool(self.config.max_llm_calls) and self._llm_calls >= self.config.max_llm_calls

    def _record_negative(self, negative: NegativeExample) -> None:
        self._negatives.append(negative)
        if self.config.max_negative_examples and len(self._negatives) > self.config.max_negative_examples:
            self._negatives = self._negatives[-self.config.max_negative_examples:]
        self.state["negatives"] = [n.to_dict() for n in self._negatives]

    def _invalidate_caches(self) -> None:
        invalidate = getattr(self.index, "invalidate", None)
        if invalidate is not None:
            try:
                invalidate()
            except Exception:
                pass
        clear = getattr(self.static_backend, "clear_cache", None)
        if clear is not None:
            try:
                clear()
            except Exception:
                pass

    def _enter_stack(self, stack: List[GeneratedPatch], round_state: Dict[str, Any]) -> None:
        """Make the source tree reflect ``stack`` (parents applied) and refresh caches."""
        if stack:
            hook = getattr(self.backend, "enter_parent", None)
            if hook is not None:
                hook(stack)
        self._invalidate_caches()

    def _exit_stack(self, stack: List[GeneratedPatch], round_state: Dict[str, Any]) -> None:
        """Revert ``stack`` so the source tree is back to its original state."""
        if stack:
            hook = getattr(self.backend, "exit_parent", None)
            if hook is not None:
                hook(stack)
        self._invalidate_caches()

    def _finalize_success(self, patch: GeneratedPatch, stack: List[GeneratedPatch]) -> None:
        """Combine the whole stack into cumulative diffs against the original files.

        Called after the parent stack has been reverted, so disk holds original code.
        Every function touched along the stack contributes its latest patched text;
        hunk bodies for the same file are concatenated into one cumulative body.
        """
        touched: Dict[Tuple[str, str], Tuple[Any, str]] = {}
        for item in list(stack) + [patch]:
            fn = item.function
            touched[(fn.file, fn.name)] = (fn, item.function_code)
        fresh = FunctionIndex(self.project_root)
        diffs: Dict[str, str] = {}
        warnings: List[str] = []
        for (_, name), (last_fn, code) in touched.items():
            candidates = [f for f in fresh.functions_in(last_fn.file) if f.name == name]
            if not candidates:
                warnings.append("original function not found: %s (%s)" % (name, last_fn.file))
                continue
            orig = min(candidates, key=lambda f: abs(f.start_line - last_fn.start_line))
            try:
                _, body = materialize_patch(orig, code)
            except PatchMaterializationError as exc:
                if "identical" not in str(exc):
                    warnings.append("%s: %s" % (name, exc))
                continue
            diffs[orig.file] = diffs.get(orig.file, "") + body
        patch.parent_patch_ids = [str(p.id) for p in stack]
        if diffs:
            patch.cumulative_diffs = diffs
        self.state["final_patch_id"] = patch.id
        self.state["final_patch"] = patch.to_dict()
        self.state["final_cumulative_files"] = sorted(diffs.keys())
        if warnings:
            self.state["finalize_warnings"] = warnings
            for warning in warnings:
                self._log("[finalize] " + warning)

    # -------------------------------------------------------------------- run
    def run(self, snapshot: AnalysisSnapshot) -> EngineResult:
        cfg = self.config
        self._llm_calls = 0
        self._patch_seq = 0
        self._negatives = []
        self._stop_reason = None
        self.state = {
            "project": self.project_name,
            "config": {
                "max_iterations": cfg.max_iterations,
                "temperature": getattr(getattr(self.llm, "config", None), "temperature", getattr(cfg, "temperature", 0.0)),
                "model": getattr(getattr(self.llm, "config", None), "model", ""),
                "granularities": list(cfg.granularities),
                "use_context": cfg.use_context,
                "max_negative_examples": cfg.max_negative_examples,
                "max_iteration_seeds": cfg.max_iteration_seeds,
            },
            "success": False,
            "stopped_reason": "",
            "llm_calls": 0,
            "candidates_tried": 0,
            "rounds": [],
            "negatives": [],
        }
        if snapshot is None:
            snapshot = AnalysisSnapshot(localization=[])
        frontier: List[Dict[str, Any]] = [
            {"stack": [], "snapshot": snapshot, "label": "root"},
        ]
        success_patch: Optional[GeneratedPatch] = None
        success_stack: List[GeneratedPatch] = []
        stopped_reason = "max_iterations"
        try:
            for round_idx in range(1, cfg.max_iterations + 1):
                if not frontier or self._stop_reason:
                    break
                next_frontier: List[Dict[str, Any]] = []
                for node in frontier:
                    if self._stop_reason:
                        break
                    stack: List[GeneratedPatch] = node["stack"]
                    analysis: AnalysisSnapshot = node["snapshot"]
                    label: str = node.get("label", "root")
                    round_state: Dict[str, Any] = {
                        "round": round_idx,
                        "branch": label,
                        "parent_patch_ids": [str(p.id) for p in stack],
                        "seed_location": str(analysis.seed_location) if analysis.seed_location else "",
                        "seed_source": analysis.meta.get("seed_source", ""),
                        "trace_length": len(analysis.trace),
                        "trace_source": analysis.trace_source,
                        "vulnerability_type": analysis.vulnerability_type,
                        "context": None,
                        "lines": [],
                        "patches": [],
                        "skipped": [],
                        "errors": [],
                        "seed_trials": [],
                    }
                    self.state["rounds"].append(round_state)
                    self._log("[round %d] branch=%s parents=%s localization sites=%d trace=%d (%s)" % (
                        round_idx, label, len(stack), len(analysis.localization),
                        len(analysis.trace), analysis.trace_source,
                    ))
                    entered = False
                    ok_patch: Optional[GeneratedPatch] = None
                    local_stop = ""
                    failures: List[GeneratedPatch] = []
                    exit_error: Optional[str] = None
                    try:
                        try:
                            self._enter_stack(stack, round_state)
                            entered = True
                            failures, ok_patch, local_stop = self._run_node(
                                round_idx, analysis, round_state, stack, label,
                            )
                        except Exception as exc:
                            if entered:
                                raise
                            round_state["errors"].append({
                                "stage": "enter_parent",
                                "detail": "%s: %s" % (type(exc).__name__, exc),
                            })
                            self._log("[round %d] branch=%s could not apply parent stack: %s" % (
                                round_idx, label, exc,
                            ))
                            self._stop_reason = "enter_parent_failed"
                    finally:
                        if entered:
                            try:
                                self._exit_stack(stack, round_state)
                            except Exception as exc:
                                exit_error = "%s: %s" % (type(exc).__name__, exc)
                                round_state["errors"].append({"stage": "exit_parent", "detail": exit_error})
                                self._log("[round %d] branch=%s could not revert parent stack: %s" % (
                                    round_idx, label, exit_error,
                                ))
                    if exit_error:
                        if ok_patch is not None:
                            ok_patch = None
                            self.state["success"] = False
                        self._stop_reason = "exit_parent_failed"
                        break
                    if local_stop == "no_localization":
                        stopped_reason = "no_localization"
                        break
                    if ok_patch is not None:
                        success_patch = ok_patch
                        success_stack = list(stack)
                        stopped_reason = "repaired"
                        break
                    if self._stop_reason:
                        break
                    if round_idx >= cfg.max_iterations:
                        continue

                    # Every test-failing patch becomes a seed of a deeper branch:
                    # apply parent stack + failed patch, then re-analyse the project.
                    seed_candidates = [
                        p for p in failures
                        if p.verification is not None and p.verification.stage == "test"
                    ]
                    priority_fn = getattr(self.backend, "patch_priority", None)
                    if priority_fn is not None:
                        try:
                            seed_candidates.sort(key=priority_fn, reverse=True)
                        except Exception as exc:
                            round_state["errors"].append({"stage": "priority", "detail": str(exc)})
                    if cfg.max_iteration_seeds and cfg.max_iteration_seeds > 0:
                        seed_candidates = seed_candidates[:cfg.max_iteration_seeds]
                    trials = round_state["seed_trials"]
                    for failed_patch in seed_candidates:
                        if self._llm_budget_exhausted():
                            self._stop_reason = "max_llm_calls"
                            break
                        child_stack = stack + [failed_patch]
                        trial: Dict[str, Any] = {
                            "patch": str(failed_patch.id),
                            "location": str(failed_patch.location),
                            "branch_depth": len(child_stack),
                        }
                        trials.append(trial)
                        self._log("[round %d] branch=%s re-analyze with failing patch %s" % (
                            round_idx, label, failed_patch.id,
                        ))
                        child_snapshot: Optional[AnalysisSnapshot] = None
                        child_entered = False
                        try:
                            self._enter_stack(child_stack, round_state)
                            child_entered = True
                            child_snapshot = self.backend.reanalyze_with_failed_patch(failed_patch)
                        except Exception as exc:
                            trial["error"] = "%s: %s" % (type(exc).__name__, exc)
                            child_snapshot = None
                        finally:
                            if child_entered:
                                try:
                                    self._exit_stack(child_stack, round_state)
                                except Exception as exc:
                                    trial["revert_error"] = "%s: %s" % (type(exc).__name__, exc)
                                    self._stop_reason = "exit_parent_failed"
                        if child_snapshot is not None and child_snapshot.localization:
                            trial["new_seed"] = str(child_snapshot.seed_location) if child_snapshot.seed_location else ""
                            trial["new_trace_length"] = len(child_snapshot.trace)
                            child_label = "%s/%s" % (label, failed_patch.id)
                            next_frontier.append({
                                "stack": child_stack,
                                "snapshot": child_snapshot,
                                "label": child_label,
                            })
                            self._save_state()
                        else:
                            trial.setdefault("error", "re-analysis produced no localization")
                        if self._stop_reason:
                            break
                if stopped_reason == "no_localization":
                    break
                if success_patch is not None:
                    break
                if self._stop_reason:
                    stopped_reason = self._stop_reason
                    break
                if not next_frontier:
                    stopped_reason = "no_failing_patch_seed"
                    break
                frontier = next_frontier

            if success_patch is not None and stopped_reason == "repaired":
                self._finalize_success(success_patch, success_stack)
        except KeyboardInterrupt:
            stopped_reason = "interrupted"
            raise
        finally:
            self.state["success"] = success_patch is not None
            self.state["stopped_reason"] = stopped_reason
            self.state["llm_calls"] = self._llm_calls
            self.state["candidates_tried"] = self.state.get("candidates_tried", 0)
            self._save_state()
        return EngineResult(
            success=success_patch is not None,
            patch=success_patch,
            stopped_reason=stopped_reason,
            rounds=self.state.get("rounds", []),
            negatives=list(self._negatives),
            llm_calls=self._llm_calls,
            candidates_tried=self.state.get("candidates_tried", 0),
            state=self.state,
        )

    # ------------------------------------------------------------- single node
    def _run_node(
        self,
        round_idx: int,
        analysis: AnalysisSnapshot,
        round_state: Dict[str, Any],
        stack: List[GeneratedPatch],
        label: str,
    ) -> Tuple[List[GeneratedPatch], Optional[GeneratedPatch], str]:
        cfg = self.config
        new_failures: List[GeneratedPatch] = []
        context = None
        if cfg.use_context and analysis.trace:
            try:
                builder = TraceContextBuilder(
                    self.project_root,
                    self.index,
                    backend=self.static_backend,
                    compile_commands_path=self.compile_commands_path,
                    clang=self.clang,
                    config=cfg,
                )
                context = builder.build(analysis.trace)
                round_state["context"] = context.to_dict()
                self._log(
                    "[round %d] branch=%s context: functions=%d transitions=%d backend=%s" % (
                        round_idx, label, len(context.functions), len(context.transitions),
                        context.backend or "none",
                    )
                )
            except Exception as exc:
                round_state["context_error"] = "%s: %s" % (type(exc).__name__, exc)
                self._log("[round %d] branch=%s context construction failed: %s" % (
                    round_idx, label, exc,
                ))
        self._save_state()

        if not analysis.localization:
            self._save_reverted_parents_notice(round_state)
            return new_failures, None, "no_localization"

        tried_this_round = 0
        for entry in analysis.localization:
            if self._stop_reason:
                break
            if entry.ignore:
                round_state["skipped"].append({"location": str(entry.location), "reason": "ignore"})
                continue
            loc = entry.location
            function = self.index.find_function(loc.file, loc.line)
            if function is None:
                round_state["skipped"].append({"location": str(loc), "reason": "function not found"})
                continue
            line_text = self.index.line_text(loc.file, loc.line)
            if line_text is None:
                round_state["skipped"].append({"location": str(loc), "reason": "line not found"})
                continue
            candidates = split_location(
                loc.file, loc.line,
                index=self.index,
                granularities=cfg.granularities,
            )
            line_record: Dict[str, Any] = {
                "location": str(loc),
                "function": function.name,
                "candidates": [c.to_dict() for c in candidates],
                "attempted": [],
            }
            round_state["lines"].append(line_record)
            if not candidates:
                line_record["error"] = "no candidate causes could be constructed"
                continue
            context_text = ""
            if context is not None:
                context_text = format_context(
                    context, self.index, exclude_function_key=function.key, config=cfg
                )
            for cand in candidates:
                if self._stop_reason:
                    break
                if cfg.max_candidates_per_round and tried_this_round >= cfg.max_candidates_per_round:
                    self._stop_reason = "max_candidates_per_round"
                    break
                if self._llm_budget_exhausted():
                    self._stop_reason = "max_llm_calls"
                    break
                prompt = build_user_prompt(
                    function,
                    loc.line,
                    line_text,
                    cand,
                    vulnerability_type=analysis.vulnerability_type,
                    negative_examples=self._negatives,
                    context_text=context_text,
                    project=self.project_name,
                )
                patch: Optional[GeneratedPatch] = None
                last_error = ""
                for attempt in range(max(0, cfg.llm_max_parse_retries) + 1):
                    if self._llm_budget_exhausted():
                        self._stop_reason = "max_llm_calls"
                        break
                    self._llm_calls += 1
                    self.state["llm_calls"] = self._llm_calls
                    self._log("[round %d] branch=%s generate candidate %s %s (%s) attempt %d" % (
                        round_idx, label, cand.id, cand.text[:80], function.name, attempt + 1,
                    ))
                    try:
                        code, explanation, raw = self.llm.generate(SYSTEM_PROMPT, prompt)
                    except ResponseParseError as exc:
                        last_error = "response parse error: %s" % exc
                        round_state["errors"].append(
                            {"location": str(loc), "candidate": cand.id, "stage": "parse", "detail": last_error}
                        )
                        continue
                    except LLMError as exc:
                        last_error = "LLM error: %s" % exc
                        round_state["errors"].append(
                            {"location": str(loc), "candidate": cand.id, "stage": "llm", "detail": last_error}
                        )
                        break
                    except Exception as exc:
                        last_error = "unexpected LLM error: %s: %s" % (type(exc).__name__, exc)
                        round_state["errors"].append(
                            {"location": str(loc), "candidate": cand.id, "stage": "llm", "detail": last_error}
                        )
                        break
                    try:
                        normalized, diff_body = materialize_patch(function, code)
                    except PatchMaterializationError as exc:
                        last_error = "patch materialization error: %s" % exc
                        round_state["errors"].append(
                            {"location": str(loc), "candidate": cand.id, "stage": "materialize", "detail": last_error}
                        )
                        break
                    self._patch_seq += 1
                    patch = GeneratedPatch(
                        id="r%d-p%03d" % (round_idx, self._patch_seq),
                        location=loc,
                        function=function,
                        candidate=cand,
                        function_code=normalized,
                        explanation=explanation,
                        diff=diff_body,
                        round=round_idx,
                        raw_response=raw,
                        seed_location=analysis.seed_location,
                        prompt=prompt,
                    )
                    break
                if self._stop_reason:
                    break
                if patch is None:
                    if last_error:
                        line_record["attempted"].append({"candidate": cand.id, "status": "generation_failed", "error": last_error})
                    continue
                tried_this_round += 1
                self.state["candidates_tried"] = self.state.get("candidates_tried", 0) + 1
                self._log("[round %d] branch=%s verify %s patch %s (lines +%d -%d)" % (
                    round_idx, label, patch.id, function.name,
                    sum(1 for l in patch.diff.splitlines() if l.startswith("+")),
                    sum(1 for l in patch.diff.splitlines() if l.startswith("-")),
                ))
                try:
                    verification = self.backend.verify(patch)
                except Exception as exc:
                    verification = VerificationResult(
                        passed=False, stage="error",
                        detail="%s: %s" % (type(exc).__name__, exc),
                    )
                    round_state["errors"].append(
                        {"candidate": cand.id, "patch": patch.id, "stage": "verify", "detail": traceback.format_exc()[-500:]}
                    )
                if verification is None:
                    verification = VerificationResult(passed=False, stage="error", detail="backend returned None")
                if verification.passed:
                    try:
                        self.backend.accept(patch)
                    except Exception as exc:
                        verification = VerificationResult(
                            passed=False, stage="error",
                            detail="accept failed: %s: %s" % (type(exc).__name__, exc),
                        )
                self._invalidate_caches()
                patch.verification = verification
                status = "passed" if verification.passed else "failed"
                line_record["attempted"].append({
                    "candidate": cand.id, "candidate_text": cand.text,
                    "patch": patch.id, "status": status,
                    "stage": verification.stage, "detail": verification.detail,
                })
                round_state["patches"].append(patch.to_dict())
                self._save_state()
                self._log("[round %d] branch=%s %s patch %s: %s/%s" % (
                    round_idx, label, status, patch.id, verification.stage, (verification.detail or "")[:160],
                ))
                if verification.passed:
                    self.state["success"] = True
                    self.state["stopped_reason"] = "repaired"
                    self.state["final_patch_id"] = patch.id
                    self._save_state()
                    return new_failures, patch, ""
                negative = NegativeExample(
                    candidate=cand, location=loc, function_name=function.name,
                    function_code=patch.function_code, explanation=patch.explanation,
                    stage=verification.stage, detail=verification.detail,
                )
                self._record_negative(negative)
                new_failures.append(patch)
        return new_failures, None, ""

    def _save_reverted_parents_notice(self, round_state: Dict[str, Any]) -> None:
        round_state["skipped"].append({"reason": "no_localization"})
