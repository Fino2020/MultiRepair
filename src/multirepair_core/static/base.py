# -*- coding: utf-8 -*-
"""Static backend interface + auto selection (Clang AST JSON, tree-sitter fallback)."""
from __future__ import annotations

import os
from typing import Optional

from ..models import CallTransition, FunctionInfo


class StaticBackendError(RuntimeError):
    """Raised when a backend cannot analyse a caller/callee pair."""


class StaticBackend:
    name = "base"

    def enrich_transition(
        self,
        caller: FunctionInfo,
        callee: FunctionInfo,
        call_line: int,
        callee_entry_line: int,
    ) -> Optional[CallTransition]:
        raise NotImplementedError


class AutoStaticBackend(StaticBackend):
    """Prefer Clang AST JSON; fall back to tree-sitter on any backend failure."""

    name = "auto"

    def __init__(self, project_root: str, index, compile_commands_path: Optional[str] = None, clang: str = "clang", timeout: int = 180):
        self.project_root = project_root
        self.index = index
        self.clang_name = clang
        self.timeout = timeout
        self._clang = None
        self._treesitter = None
        self._clang_error: Optional[str] = None
        self.compile_commands_path = compile_commands_path
        self.last_backend = ""

    def _get_clang(self):
        if self._clang is None:
            from .clang_ast import ClangAstAnalyzer

            self._clang = ClangAstAnalyzer(
                project_root=self.project_root,
                index=self.index,
                compile_commands_path=self.compile_commands_path,
                clang=self.clang_name,
                timeout=self.timeout,
            )
        return self._clang

    def _get_treesitter(self):
        if self._treesitter is None:
            from .treesitter_backend import TreeSitterAnalyzer

            self._treesitter = TreeSitterAnalyzer(self.index)
        return self._treesitter

    def clear_cache(self) -> None:
        """Drop every cached AST/source so patched files are re-read."""
        for analyzer in (self._clang, self._treesitter):
            clear = getattr(analyzer, "clear_cache", None)
            if clear is not None:
                clear()

    def enrich_transition(self, caller, callee, call_line, callee_entry_line):
        clang_note = None
        try:
            clang = self._get_clang()
            transition = clang.enrich_transition(caller, callee, call_line, callee_entry_line)
            if transition is not None and transition.mappings:
                self.last_backend = clang.name
                return transition
            clang_note = "clang-ast produced no mapping"
        except Exception as exc:  # fallback is deliberate and recorded in the transition note
            self._clang_error = str(exc)
            clang_note = "clang-ast unavailable: %s" % str(exc)[:200]
        try:
            ts = self._get_treesitter()
            transition = ts.enrich_transition(caller, callee, call_line, callee_entry_line)
            if transition is not None:
                if clang_note:
                    transition.note = (transition.note + "; " if transition.note else "") + clang_note
                self.last_backend = ts.name
                return transition
            return None
        except Exception as exc:
            if clang_note:
                raise StaticBackendError("%s; tree-sitter failed: %s" % (clang_note, exc))
            raise StaticBackendError("static backends failed: %s" % exc)


def build_backend(project_root: str, index, compile_commands_path: Optional[str] = None, clang: str = "clang") -> AutoStaticBackend:
    if compile_commands_path is None:
        for candidate in (
            os.path.join(project_root, "compile_commands.json"),
            os.path.join(project_root, "build", "compile_commands.json"),
        ):
            if os.path.isfile(candidate):
                compile_commands_path = candidate
                break
    return AutoStaticBackend(project_root, index, compile_commands_path=compile_commands_path, clang=clang)
