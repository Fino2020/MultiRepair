# -*- coding: utf-8 -*-
"""Trace-level context construction (paper Step 2).

Combines the dynamic-analysis trace with static actual-to-formal parameter
mapping.  ``TraceContextBuilder.build`` yields the structured context;
``format_context`` renders the two prompt sections used by the paper:
Vulnerability-Relevant Functions and Actual-Formal Parameter Mapping.
"""
from __future__ import annotations

import os
from typing import Dict, List, Optional, Sequence, Tuple

from .config import RepairConfig
from .functions import FunctionIndex
from .models import CallTransition, FunctionInfo, SourceLocation, TraceContext, normalize_code
from .static import build_backend


class TraceContextBuilder:
    def __init__(
        self,
        project_root: str,
        index: Optional[FunctionIndex] = None,
        backend=None,
        compile_commands_path: Optional[str] = None,
        clang: str = "clang",
        config: Optional[RepairConfig] = None,
    ):
        self.project_root = project_root
        self.index = index or FunctionIndex(project_root)
        self.config = config or RepairConfig()
        self.backend = backend or build_backend(
            project_root, self.index, compile_commands_path=compile_commands_path, clang=clang
        )

    def build(self, trace: Sequence[SourceLocation]) -> TraceContext:
        context = TraceContext(trace=list(trace))
        sequence: List[Tuple[SourceLocation, FunctionInfo]] = []
        seen_functions = set()
        for loc in trace:
            function = self.index.find_function(loc.file, loc.line)
            if function is None:
                context.notes.append("no enclosing function found for %s" % loc)
                continue
            if function.key not in seen_functions:
                seen_functions.add(function.key)
                context.functions.append(function)
            sequence.append((loc, function))
        # Adjacent trace entries in different functions: the caller's last executed
        # line is the call site of the callee.
        previous = None
        for loc, function in sequence:
            if previous is not None:
                prev_loc, prev_function = previous
                same_function = prev_function.key == function.key
                should_try = (not same_function) or (same_function and prev_loc.line != loc.line)
                if should_try:
                    try:
                        transition = self.backend.enrich_transition(
                            prev_function, function, prev_loc.line, loc.line
                        )
                    except Exception as exc:
                        transition = None
                        context.notes.append(
                            "mapping failed for %s@%d -> %s@%d: %s"
                            % (prev_function.name, prev_loc.line, function.name, loc.line, str(exc)[:200])
                        )
                    if transition is not None and transition.mappings:
                        context.transitions.append(transition)
            previous = (loc, function)
        backends = []
        for transition in context.transitions:
            if transition.backend and transition.backend not in backends:
                backends.append(transition.backend)
        context.backend = ",".join(backends)
        if not context.transitions:
            context.notes.append("no inter-procedural actual-formal mapping was identified")
        return context


def _numbered_lines(source: str, start_line: int, max_lines: int) -> Tuple[str, bool]:
    lines = source.splitlines()
    truncated = False
    if max_lines and len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True
    rendered = ["%4d | %s" % (start_line + i, line) for i, line in enumerate(lines)]
    if truncated:
        rendered.append("     | ... [truncated]")
    return "\n".join(rendered), truncated


def format_context(
    context: Optional[TraceContext],
    index: FunctionIndex,
    exclude_function_key: Optional[str] = None,
    config: Optional[RepairConfig] = None,
) -> str:
    """Render the Inter-Procedural Vulnerability Context prompt block."""
    if context is None:
        return ""
    config = config or RepairConfig()
    parts: List[str] = []
    parts.append("### Vulnerability-Relevant Functions")
    included = 0
    used_chars = 0
    skipped_for_budget = 0
    # Prioritise functions that participate in mappings, then remaining trace order.
    priority_keys: List[str] = []
    for transition in context.transitions:
        for fn in (transition.caller, transition.callee):
            if fn.key not in priority_keys:
                priority_keys.append(fn.key)
    ordered: List[FunctionInfo] = []
    for fn in context.functions:
        if fn.key in priority_keys:
            ordered.append(fn)
    for fn in context.functions:
        if fn.key not in priority_keys:
            ordered.append(fn)
    for fn in ordered:
        if exclude_function_key and fn.key == exclude_function_key:
            continue
        if config.max_context_functions and included >= config.max_context_functions:
            skipped_for_budget += 1
            continue
        source = index.source_text(fn.file) or fn.source
        lines = source.splitlines()
        source = "\n".join(lines[fn.start_line - 1:fn.end_line])
        block, _ = _numbered_lines(source, fn.start_line, config.max_function_lines)
        entry = "Function: `%s`  (%s:%d-%d)\n```c\n%s\n```" % (
            fn.name, fn.file, fn.start_line, fn.end_line, block,
        )
        if config.max_context_chars and used_chars + len(entry) > config.max_context_chars and included > 0:
            skipped_for_budget += 1
            continue
        parts.append(entry)
        used_chars += len(entry)
        included += 1
    if included == 0:
        parts.append("(none)")
    if skipped_for_budget:
        parts.append(
            "_%d more relevant function(s) omitted due to the context budget._" % skipped_for_budget
        )

    parts.append("")
    parts.append("### Actual-Formal Parameter Mapping")
    if not context.transitions:
        parts.append("(no inter-procedural call transitions were identified from the trace)")
    for idx, transition in enumerate(context.transitions, start=1):
        caller, callee = transition.caller, transition.callee
        lines = [
            "%d. `%s` (%s:%d) calls `%s` (%s:%d)." % (
                idx, caller.name, caller.file, transition.call_line,
                callee.name, callee.file, transition.callee_entry_line,
            ),
            "   Call site statement: `%s`" % normalize_code(transition.call_text or "")[:300],
        ]
        if transition.note:
            lines.append("   Note: %s" % transition.note)
        if not transition.mappings:
            lines.append("   (no parameter mapping could be constructed)")
        for mapping in transition.mappings:
            lines.append(
                "   - formal parameter `%s`%s  <-  actual argument `%s`" % (
                    mapping.formal,
                    (" (%s)" % mapping.formal_type) if mapping.formal_type else "",
                    normalize_code(mapping.actual)[:200],
                )
            )
            lines.append("     - lines in caller with data dependency on actual argument: %s" % (
                ", ".join(str(n) for n in mapping.caller_dependencies) or "(none)"
            ))
            lines.append("     - lines in callee with data dependency on formal parameter: %s" % (
                ", ".join(str(n) for n in mapping.callee_dependencies) or "(none)"
            ))
            if mapping.caller_snippet:
                indent = "\n".join("         " + line for line in mapping.caller_snippet.splitlines())
                lines.append("     - caller slice:\n" + indent)
            if mapping.callee_snippet:
                indent = "\n".join("         " + line for line in mapping.callee_snippet.splitlines())
                lines.append("     - callee slice:\n" + indent)
        parts.append("\n".join(lines))
    return "\n".join(parts)
