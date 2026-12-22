# -*- coding: utf-8 -*-
"""Contrastive Chain-of-Thought prompt construction (paper Step 3)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from string import Template
from typing import List, Optional, Sequence

from .models import CauseCandidate, FunctionInfo, SourceLocation

SYSTEM_PROMPT = "You are now playing the role of a vulnerability repair expert."

_TEMPLATE_PATH = Path(__file__).resolve().parents[1] / "templates" / "contrastive_cot.txt"


@dataclass
class NegativeExample:
    """A previously generated candidate whose patch failed verification."""

    candidate: CauseCandidate
    location: SourceLocation
    function_name: str
    function_code: str
    explanation: str = ""
    stage: str = "test"
    detail: str = ""

    def to_dict(self):
        return {
            "candidate": self.candidate.to_dict(),
            "location": str(self.location),
            "function_name": self.function_name,
            "function_code": self.function_code,
            "explanation": self.explanation,
            "stage": self.stage,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            candidate=CauseCandidate(**data["candidate"]),
            location=SourceLocation.parse(data["location"]),
            function_name=data.get("function_name", ""),
            function_code=data.get("function_code", ""),
            explanation=data.get("explanation", ""),
            stage=data.get("stage", "test"),
            detail=data.get("detail", ""),
        )


def load_template() -> Template:
    try:
        return Template(_TEMPLATE_PATH.read_text(encoding="utf-8"))
    except OSError:
        # Minimal embedded fallback identical in structure to the template file.
        return Template(
            "You are now playing the role of a vulnerability repair expert.\n\n"
            "[Project]\n$project\n\n[Vulnerability Type]\n$vulnerability_type\n\n"
            "[Vulnerable Function]\n$function_block\n\n[Suspicious Line]\n$line_block\n\n"
            "[Inter-Procedural Vulnerability Context]\n$context_block\n\n"
            "[Contrastive Example]\nQuestion: Given the vulnerable function V (`$function_name`) "
            "and the suspicious line L (`$suspicious_line`), which part of L is the most likely "
            "root cause of the vulnerability?\nPositive Candidate Cause ($positive_granularity): "
            "`$positive_candidate`\nNegative Candidate Causes:\n$negative_block\n\n"
            "[Task]\nRepair the vulnerability by changing the code corresponding to the Positive "
            "Candidate Cause. Use the Positive Candidate Cause and contrast it with the Negative "
            "Candidate Causes and their failing patches above.\nRespond with ONLY a single JSON "
            "object without markdown fences: {\"explanation\": \"<brief reason>\", "
            "\"function\": \"<complete patched C function source>\"}\n"
        )


def _numbered_source(function: FunctionInfo, source: str) -> str:
    return "\n".join(
        "%4d | %s" % (function.start_line + i, line)
        for i, line in enumerate(source.splitlines())
    )


def _clip(code: str, max_lines: int = 140) -> str:
    lines = code.splitlines()
    if len(lines) <= max_lines:
        return code
    return "\n".join(lines[:max_lines] + ["/* ... [truncated for prompt] ... */"])


def build_user_prompt(
    function: FunctionInfo,
    suspicious_line: int,
    suspicious_line_text: str,
    candidate: CauseCandidate,
    vulnerability_type: str = "",
    negative_examples: Optional[Sequence[NegativeExample]] = None,
    context_text: str = "",
    project: str = "",
    function_source: Optional[str] = None,
) -> str:
    """Build the user prompt for one candidate cause (positive vs negative demos)."""
    source = function_source if function_source is not None else function.source
    function_block = "File: %s (lines %d-%d)\n```c\n%s\n```" % (
        function.file, function.start_line, function.end_line,
        _numbered_source(function, source),
    )
    line_block = "File: %s:%d\n```c\n%d | %s\n```" % (
        function.file, suspicious_line, suspicious_line, suspicious_line_text,
    )
    negatives: List[NegativeExample] = list(negative_examples or [])
    if not negatives:
        negative_block = "  (none yet)"
    else:
        blocks = []
        for idx, example in enumerate(negatives, start=1):
            blocks.append(
                "  %d. Negative Candidate Cause (%s): `%s` (from %s)\n"
                "     Failing Patch:\n```c\n%s\n```\n"
                "     Failure: %s%s"
                % (
                    idx,
                    example.candidate.granularity,
                    example.candidate.text,
                    example.location,
                    _clip(example.function_code),
                    example.stage or "failed",
                    (": " + _clip(example.detail, 8)) if example.detail else "",
                )
            )
        negative_block = "\n".join(blocks)
    context = context_text.strip() if context_text and context_text.strip() else "(not available)"
    template = load_template()
    return template.safe_substitute(
        project=project or function.file,
        vulnerability_type=vulnerability_type or "(not specified)",
        function_block=function_block,
        line_block=line_block,
        context_block=context,
        function_name=function.name,
        suspicious_line=suspicious_line_text.strip(),
        positive_granularity=candidate.granularity,
        positive_candidate=candidate.text,
        negative_block=negative_block,
    )


def build_ablation_user_prompt(function, suspicious_line, suspicious_line_text, vulnerability_type="", project="", function_source=None):
    """Vanilla prompt without contrastive examples or context (for sanity checks)."""
    source = function_source if function_source is not None else function.source
    return (
        "You are now playing the role of a vulnerability repair expert.\n\n"
        "[Project]\n%s\n\n[Vulnerability Type]\n%s\n\n[Vulnerable Function]\n%s\n\n"
        "[Suspicious Line]\n`%s`\n\n[Task]\nRepair the vulnerability at the suspicious line "
        "and return ONLY a JSON object: {\"explanation\": \"...\", \"function\": \"<complete patched function>\"}\n"
        % (project or function.file, vulnerability_type or "(not specified)",
           _numbered_source(function, source), suspicious_line_text.strip())
    )
