# -*- coding: utf-8 -*-
"""Shared (JSON-serialisable) data models for the MultiRepair core."""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


_WS = re.compile(r"\s+")


def normalize_code(text: str) -> str:
    return _WS.sub(" ", text).strip()


@dataclass(frozen=True)
class SourceLocation:
    """A ``path:line`` location as emitted by VulnLoc / taint analysis."""

    file: str
    line: int

    @classmethod
    def parse(cls, value: Any) -> "SourceLocation":
        if isinstance(value, SourceLocation):
            return value
        if isinstance(value, dict):
            value = value.get("location") or value.get("file")
            if value is None:
                raise ValueError("location object without 'location'")
        text = str(value).strip()
        # Windows drive letters contain ':' so split from the right.
        # Non-greedy file part so that ``file:line:col`` is not mis-parsed as
        # ``file:line`` + column (the line group must take the first trailing
        # number after the path).
        match = re.match(r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)*$", text)
        if not match:
            raise ValueError("not a path:line location: %r" % (text,))
        line = int(match.group("line"))
        if line <= 0:
            raise ValueError("line must be positive: %r" % (text,))
        return cls(match.group("file"), line)

    def __str__(self) -> str:
        return "%s:%d" % (self.file, self.line)

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "line": self.line}


@dataclass
class FunctionInfo:
    """A function definition located in a source file (1-based inclusive lines)."""

    name: str
    file: str
    start_line: int
    end_line: int
    params: List[str] = field(default_factory=list)
    param_types: List[str] = field(default_factory=list)
    source: str = ""
    return_type: str = ""

    @property
    def key(self) -> str:
        return "%s:%s:%d" % (self.file, self.name, self.start_line)

    @property
    def location(self) -> str:
        return "%s:%d" % (self.file, self.start_line)

    def to_dict(self) -> Dict[str, Any]:
        result = dataclasses.asdict(self)
        result["key"] = self.key
        return result

    def signature(self) -> str:
        params = ", ".join(
            ("%s %s" % (t, n)).strip() for t, n in zip(self.param_types, self.params)
        ) if self.params else ("void" if self.source else "")
        prefix = (self.return_type + " ") if self.return_type else ""
        return "%s%s(%s)" % (prefix, self.name, params)


@dataclass
class ParameterMapping:
    """Mapping between one actual argument and one formal parameter plus slicing."""

    index: int
    formal: str
    formal_type: str
    actual: str
    caller_dependencies: List[int] = field(default_factory=list)
    callee_dependencies: List[int] = field(default_factory=list)
    caller_snippet: str = ""
    callee_snippet: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def compact(self) -> Dict[str, Any]:
        """Paper-style output ``{formal: {actual, slicing}}``."""
        return {
            self.formal: {
                "actual": self.actual,
                "type": self.formal_type,
                "caller_dependencies": self.caller_dependencies,
                "callee_dependencies": self.callee_dependencies,
            }
        }


@dataclass
class CallTransition:
    """A caller -> callee transition observed in the dynamic trace."""

    caller: FunctionInfo
    callee: FunctionInfo
    call_line: int
    callee_entry_line: int
    mappings: List[ParameterMapping] = field(default_factory=list)
    call_text: str = ""
    backend: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "caller": self.caller.to_dict(),
            "callee": self.callee.to_dict(),
            "call_line": self.call_line,
            "callee_entry_line": self.callee_entry_line,
            "call_text": self.call_text,
            "backend": self.backend,
            "note": self.note,
            "mappings": [m.to_dict() for m in self.mappings],
        }


@dataclass
class TraceContext:
    trace: List[SourceLocation] = field(default_factory=list)
    functions: List[FunctionInfo] = field(default_factory=list)
    transitions: List[CallTransition] = field(default_factory=list)
    backend: str = ""
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace": [loc.to_dict() for loc in self.trace],
            "functions": [fn.to_dict() for fn in self.functions],
            "transitions": [tr.to_dict() for tr in self.transitions],
            "backend": self.backend,
            "notes": self.notes,
        }

    def mapping_table(self) -> List[Dict[str, Any]]:
        table = []
        for transition in self.transitions:
            for mapping in transition.mappings:
                table.append(mapping.compact())
        return table


@dataclass
class CauseCandidate:
    granularity: str  # statement | expression | token
    index: int
    text: str
    line: int
    start_col: int = 0
    end_col: int = 0
    label: str = ""

    @property
    def normalized(self) -> str:
        return normalize_code(self.text)

    @property
    def id(self) -> str:
        return "%s-%d" % (self.granularity, self.index)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "granularity": self.granularity,
            "index": self.index,
            "text": self.text,
            "line": self.line,
            "start_col": self.start_col,
            "end_col": self.end_col,
        }


@dataclass
class VerificationResult:
    passed: bool
    stage: str = ""  # compile | test | passed | error
    detail: str = ""
    compile_time_seconds: float = 0.0
    test_time_seconds: float = 0.0
    failed_tests: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class GeneratedPatch:
    id: str
    location: SourceLocation
    function: FunctionInfo
    candidate: CauseCandidate
    function_code: str
    explanation: str
    diff: str
    round: int = 1
    raw_response: str = ""
    verification: Optional[VerificationResult] = None
    seed_location: Optional[SourceLocation] = None
    prompt: str = ""
    parent_patch_ids: List[str] = field(default_factory=list)
    cumulative_diffs: Dict[str, str] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return bool(self.verification and self.verification.passed)

    def to_dict(self, include_prompt: bool = False) -> Dict[str, Any]:
        result = {
            "id": self.id,
            "round": self.round,
            "location": str(self.location),
            "function": self.function.key,
            "candidate": self.candidate.to_dict(),
            "explanation": self.explanation,
            "function_code": self.function_code,
            "diff": self.diff,
            "verification": self.verification.to_dict() if self.verification else None,
        }
        if self.seed_location is not None:
            result["seed_location"] = str(self.seed_location)
        if self.parent_patch_ids:
            result["parent_patch_ids"] = list(self.parent_patch_ids)
        if self.cumulative_diffs:
            result["cumulative_diffs"] = dict(self.cumulative_diffs)
        if include_prompt:
            result["raw_response"] = self.raw_response
            result["prompt"] = self.prompt
        return result


@dataclass
class LocalizationEntry:
    location: SourceLocation
    distance: Optional[int] = None
    ignore: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LocalizationEntry":
        return cls(
            location=SourceLocation.parse(data["location"]),
            distance=data.get("distance"),
            ignore=bool(data.get("ignore", False)),
            raw=dict(data),
        )


@dataclass
class AnalysisSnapshot:
    """Everything Step 1 provides to a repair round."""

    localization: List[LocalizationEntry]
    trace: List[SourceLocation]
    vulnerability_type: str = ""
    trace_source: str = ""
    seed_location: Optional[SourceLocation] = None
    meta: Dict[str, Any] = field(default_factory=dict)
