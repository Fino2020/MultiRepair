# -*- coding: utf-8 -*-
"""Materialise LLM-produced functions into unified diffs and verify integrity."""
from __future__ import annotations

import difflib
import os
import re
import subprocess
import tempfile
from typing import Tuple

from .models import FunctionInfo


class PatchMaterializationError(ValueError):
    pass


_FENCE_RE = re.compile(r"^```[A-Za-z0-9_+\-]*\s*\n|\n```\s*$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def _defines_function(code: str, name: str) -> bool:
    """Whether *code* defines *name* directly or through a declaration macro.

    Functions such as libtiff's ``cpContig2SeparateByRow`` are written as
    ``DECLAREcpFunc(cpContig2SeparateByRow) { ... }``.  The parser reports the
    expanded C function name, so validating only ``name(`` would reject faithful
    patches that preserve the macro-based definition.
    """
    if re.search(r"\b%s\s*\(" % re.escape(name), code):
        return True
    # A macro invocation taking the function name as an argument followed by
    # the function body.  Keep the match strict enough not to accept a mere
    # call site or a mention in a comment.
    macro_definition = re.compile(
        r"\b[A-Za-z_]\w*\s*\([^;{}]*\b%s\b[^;{}]*\)\s*\{" % re.escape(name),
        re.DOTALL,
    )
    return bool(macro_definition.search(code))


def clean_function_code(code: str) -> str:
    code = (code or "").strip()
    if code.startswith("```"):
        lines = code.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        code = "\n".join(lines)
    return code.strip("\n") + "\n"


def materialize_patch(function: FunctionInfo, new_code: str) -> Tuple[str, str]:
    """Validate ``new_code`` and return ``(normalised_code, diff_body)``.

    ``diff_body`` starts at the first ``@@`` hunk (no ---/+++ header), which is the
    format consumed by CrashRepair's ``PatchCandidate.write``/``apply``.  Hunk line
    numbers are shifted to absolute file line numbers (``function.start_line``) so
    the body applies cleanly with ``patch -u FILE`` without position fuzz.
    """
    original = (function.source or "").rstrip("\n") + "\n"
    cleaned = clean_function_code(new_code)
    if not cleaned.strip():
        raise PatchMaterializationError("empty patched function")
    if not _defines_function(cleaned, function.name):
        raise PatchMaterializationError(
            "patched code does not define function %s" % function.name
        )
    if cleaned.strip() == original.strip():
        raise PatchMaterializationError("patch is identical to the original function")
    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(),
            cleaned.splitlines(),
            fromfile=function.file,
            tofile=function.file,
            lineterm="",
            n=3,
        )
    )
    # Drop ---/+++ headers; keep hunks.
    hunk_start = None
    for idx, line in enumerate(diff_lines):
        if line.startswith("@@"):
            hunk_start = idx
            break
    if hunk_start is None:
        raise PatchMaterializationError("no textual change between original and patched function")
    offset = max(function.start_line - 1, 0)
    body = []
    for line in diff_lines[hunk_start:]:
        if offset:
            match = _HUNK_RE.match(line)
            if match:
                old_start = int(match.group(1)) + offset
                new_start = int(match.group(3)) + offset
                old_count = ",%s" % match.group(2) if match.group(2) is not None else ""
                new_count = ",%s" % match.group(4) if match.group(4) is not None else ""
                line = "@@ -%d%s +%d%s @@%s" % (old_start, old_count, new_start, new_count, match.group(5))
        body.append(line)
    return cleaned, "\n".join(body) + "\n"


def apply_patch_body(target_file: str, diff_body: str, reverse: bool = False) -> None:
    """Apply/revert a hunk-only diff body to ``target_file`` using GNU patch."""
    full = "--- %s\n+++ %s\n%s" % (target_file, target_file, diff_body)
    fd, patch_path = tempfile.mkstemp(suffix=".diff")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(full)
        command = ["patch", "-u", "--batch", "--forward"]
        if reverse:
            command.append("-R")
        command.extend([target_file, patch_path])
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if completed.returncode != 0:
            raise RuntimeError(
                "patch failed (%d): %s" % (
                    completed.returncode,
                    (completed.stderr or completed.stdout).decode("utf-8", errors="replace")[:300],
                )
            )
    finally:
        try:
            os.remove(patch_path)
        except OSError:
            pass
