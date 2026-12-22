# -*- coding: utf-8 -*-
"""Clang AST JSON backend: actual/formal parameter mapping + data-dependency slicing.

For a caller/callee pair observed in the dynamic trace:

1. Locate the ``CallExpr`` in the caller at the trace-indicated call line whose
   callee is the enclosing callee function, extract argument expressions.
2. Bind arguments to the callee's ``ParmVarDecl`` list by position.
3. Slice the callee forward from each formal parameter (statements data-dependent
   on it) and slice the caller backward from each actual argument.

Clang is invoked with the compile flags from ``compile_commands.json`` in
``-ast-dump=json -fsyntax-only`` mode.  Any failure raises ``ClangError`` so the
auto backend can fall back to tree-sitter.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ..models import CallTransition, FunctionInfo, ParameterMapping
from .dataflow import StatementEvent, backward_slice, forward_slice


class ClangError(RuntimeError):
    pass


@dataclass
class _Param:
    id: str
    name: str
    type: str


def _walk(node: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    """Yield ``node`` and all nested ``inner`` nodes depth-first."""
    if not isinstance(node, dict):
        return
    yield node
    inner = node.get("inner")
    if isinstance(inner, list):
        for child in inner:
            if isinstance(child, dict):
                for sub in _walk(child):
                    yield sub


def _kind(node: Dict[str, Any]) -> str:
    return node.get("kind", "") if isinstance(node, dict) else ""


class ClangAstAnalyzer:
    name = "clang-ast"

    _SKIP_FLAG_WITH_VALUE = {
        "-o", "-MF", "-MT", "-MQ", "--serialize-diagnostics", "-dependency-file",
        "-fmodule-file", "-include-pch", "-working-directory", "-Xclang",
    }
    _SKIP_FLAGS = {
        "-c", "-S", "-E", "-MD", "-MMD", "-MP", "-MG", "-M", "-MM", "-save-temps",
        "-fsyntax-only", "-emit-obj", "-Winvalid-pch", "-Werror",
    }
    _CALLEE_WRAPPERS = {
        "ImplicitCastExpr", "ParenExpr", "CStyleCastExpr", "CXXStaticCastExpr",
        "CXXFunctionalCastExpr", "CXXConstCastExpr", "CXXReinterpretCastExpr",
        "CXXDynamicCastExpr", "MaterializeTemporaryExpr", "ExprWithCleanups",
    }
    _CONTAINER_STMTS = {
        "IfStmt", "ForStmt", "WhileStmt", "DoStmt", "SwitchStmt", "CXXForRangeStmt",
        "CXXTryStmt", "TryStmt", "CXXCatchStmt", "SEHTryStmt", "SEHExceptStmt",
        "SEHFinallyStmt", "CaseStmt", "DefaultStmt", "LabelStmt", "AttributedStmt",
        "CoroutineBodyStmt",
    }
    _ASSIGN_OPCODES = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}

    def __init__(
        self,
        project_root: str,
        index,
        compile_commands_path: Optional[str] = None,
        clang: str = "clang",
        timeout: int = 180,
    ):
        self.project_root = os.path.abspath(project_root) if project_root else os.getcwd()
        self.index = index
        self.clang = clang
        self.timeout = timeout
        self.compile_commands_path = compile_commands_path or self._find_compile_db()
        self._tu_cache: Dict[str, Dict[str, Any]] = {}
        self._events_cache: Dict[Tuple[str, str, int], List[StatementEvent]] = {}
        self._fn_cache: Dict[Tuple[str, str, int], Optional[Dict[str, Any]]] = {}
        self._source_cache: Dict[str, bytes] = {}

    def clear_cache(self) -> None:
        """Drop cached translation units/events so patched files are re-parsed."""
        self._tu_cache.clear()
        self._events_cache.clear()
        self._fn_cache.clear()
        self._source_cache.clear()

    # ------------------------------------------------------------------ setup
    def _find_compile_db(self) -> Optional[str]:
        candidates = [
            os.path.join(self.project_root, "compile_commands.json"),
            os.path.join(self.project_root, "build", "compile_commands.json"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
        return None

    def _load_compile_db(self) -> List[Dict[str, Any]]:
        if not self.compile_commands_path or not os.path.isfile(self.compile_commands_path):
            return []
        try:
            with open(self.compile_commands_path, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            return [entry for entry in data if isinstance(entry, dict)] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _entry_for(self, abs_file: str) -> Optional[Dict[str, Any]]:
        db = self._load_compile_db()
        if not db:
            return None
        target = os.path.realpath(abs_file)
        basename_match = None
        for entry in db:
            name = entry.get("file")
            if not name:
                continue
            directory = entry.get("directory") or self.project_root
            candidate = name if os.path.isabs(name) else os.path.join(directory, name)
            if os.path.realpath(candidate) == target:
                return entry
            if basename_match is None and os.path.basename(name) == os.path.basename(abs_file):
                basename_match = entry
        return basename_match

    # --------------------------------------------------------------- clang run
    def _compile_flags(self, entry: Dict[str, Any], abs_file: str) -> Tuple[List[str], str]:
        tokens: List[str] = []
        if entry.get("arguments"):
            tokens = list(entry["arguments"])
        elif entry.get("command"):
            try:
                tokens = shlex.split(entry["command"])
            except ValueError:
                tokens = entry["command"].split()
        if tokens and (
            (not tokens[0].startswith("-") and "/" in tokens[0])
            or tokens[0] in ("cc", "gcc", "clang", "c++", "g++", "clang++")
        ):
            tokens = tokens[1:]
        cwd = entry.get("directory") or self.project_root
        result: List[str] = []
        i = 0
        while i < len(tokens):
            token = tokens[i]
            if token in ("-o", "-MF", "-MT", "-MQ", "--serialize-diagnostics", "-dependency-file", "-include-pch", "-working-directory"):
                i += 2
                continue
            if token == "-Xclang":
                if i + 1 < len(tokens) and "ast-dump" in tokens[i + 1]:
                    i += 2
                    continue
                result.extend(tokens[i:i + 2])
                i += 2
                continue
            if token in self._SKIP_FLAGS:
                i += 1
                continue
            if token.startswith("-Werror"):
                i += 1
                continue
            if token.startswith("-M") and token in ("-MD", "-MMD", "-MP", "-MG", "-M", "-MM", "-MF", "-MT", "-MQ"):
                i += 1
                continue
            if not token.startswith("-"):
                ext = os.path.splitext(token)[1]
                if ext in (".c", ".cc", ".cpp", ".cxx", ".C", ".m", ".mm", ".i", ".ii") or token == entry.get("file") or token == abs_file:
                    i += 1
                    continue
            result.append(token)
            i += 1
        return result, cwd

    def _tu(self, file_path: str) -> Dict[str, Any]:
        abs_file = os.path.realpath(file_path)
        if abs_file in self._tu_cache:
            return self._tu_cache[abs_file]
        entry = self._entry_for(abs_file)
        if entry is not None:
            flags, cwd = self._compile_flags(entry, abs_file)
        else:
            flags = ["-I%s" % os.path.dirname(abs_file), "-I%s" % os.path.join(self.project_root, "include")]
            cwd = self.project_root
        command = [
            self.clang, "-Xclang", "-ast-dump=json", "-fsyntax-only",
            "-Wno-everything", "-Wno-error", "-Qunused-arguments",
        ] + flags + [abs_file]
        try:
            completed = subprocess.run(
                command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=self.timeout, check=False,
            )
        except FileNotFoundError as exc:
            raise ClangError("clang executable not found: %s" % self.clang) from exc
        except subprocess.TimeoutExpired as exc:
            raise ClangError("clang AST dump timed out after %ss for %s" % (self.timeout, abs_file)) from exc
        stdout = completed.stdout.decode("utf-8", errors="replace") if completed.stdout else ""
        stderr = completed.stderr.decode("utf-8", errors="replace") if completed.stderr else ""
        if not stdout.strip():
            raise ClangError("clang produced no AST for %s: %s" % (abs_file, stderr.strip()[:300]))
        try:
            root = json.loads(stdout)
        except ValueError:
            # Tolerate leading warning text before the JSON document.
            start = stdout.find("{")
            try:
                root = json.loads(stdout[start:]) if start >= 0 else None
            except ValueError:
                root = None
            if root is None:
                raise ClangError("cannot parse clang JSON AST for %s: %s" % (abs_file, stderr.strip()[:300]))
        if not isinstance(root, dict) or root.get("kind") != "TranslationUnitDecl":
            raise ClangError("unexpected clang AST root for %s" % abs_file)
        state: List[Optional[str]] = [abs_file]
        self._annotate(root, state)
        self._tu_cache[abs_file] = root
        return root

    def _annotate(self, node: Any, state: List[Optional[str]]) -> None:
        if not isinstance(node, dict):
            return
        loc = node.get("loc")
        if isinstance(loc, dict):
            file_, line = self._resolve_loc(loc, state)
            if line is not None:
                node["_loc_file"] = file_
                node["_loc_line"] = line
                node.setdefault("_begin_file", file_)
                node.setdefault("_begin_line", line)
                node.setdefault("_end_file", file_)
                node.setdefault("_end_line", line)
        rng = node.get("range")
        if isinstance(rng, dict):
            begin = rng.get("begin")
            end = rng.get("end")
            if isinstance(begin, dict):
                file_, line = self._resolve_loc(begin, state)
                if line is not None:
                    node["_begin_file"] = file_
                    node["_begin_line"] = line
            if isinstance(end, dict):
                file_, line = self._resolve_loc(end, state)
                if line is not None:
                    node["_end_file"] = file_
                    node["_end_line"] = line
        inner = node.get("inner")
        if isinstance(inner, list):
            for child in inner:
                self._annotate(child, state)

    def _resolve_loc(self, loc: Dict[str, Any], state: List[Optional[str]]) -> Tuple[Optional[str], Optional[int]]:
        target: Dict[str, Any] = loc
        for key in ("expansionLoc", "spellingLoc"):
            nested = loc.get(key)
            if isinstance(nested, dict):
                target = nested
                if key == "expansionLoc":
                    break
        file_ = target.get("file")
        if file_:
            state[0] = file_
        resolved_file = file_ or state[0]
        line = target.get("line")
        if line is None:
            line = loc.get("line")
        # Clang's JSON dumper omits "line"/"file" when they equal the previously
        # emitted location, but always emits byte "offset".  Derive the line from
        # the offset so that nested AST nodes keep accurate locations.
        offset = target.get("offset")
        if line is not None:
            return resolved_file, line
        if offset is not None and resolved_file:
            try:
                data = self._source_bytes(resolved_file)
                offset = int(offset)
                if 0 <= offset <= len(data):
                    return resolved_file, data.count(b"\n", 0, offset) + 1
            except (OSError, ValueError):
                pass
        return resolved_file, line

    # ---------------------------------------------------------- node helpers
    @staticmethod
    def _begin_line(node: Dict[str, Any]) -> Optional[int]:
        return node.get("_begin_line", node.get("_loc_line"))

    @staticmethod
    def _end_line(node: Dict[str, Any]) -> Optional[int]:
        return node.get("_end_line", node.get("_loc_line"))

    def _source_bytes(self, file_path: str) -> bytes:
        abs_file = os.path.realpath(file_path)
        if abs_file not in self._source_cache:
            with open(abs_file, "rb") as fh:
                self._source_cache[abs_file] = fh.read()
        return self._source_cache[abs_file]

    def _node_slice(self, node: Dict[str, Any], default_file: str) -> str:
        begin_line = self._begin_line(node)
        end_line = self._end_line(node)
        if begin_line is None or end_line is None:
            return ""
        file_path = node.get("_begin_file") or default_file
        if file_path != default_file and not os.path.isfile(file_path):
            file_path = default_file
        try:
            data = self._source_bytes(file_path)
            rng = node.get("range", {})
            begin_loc = rng.get("begin") if isinstance(rng.get("begin"), dict) else {}
            end_loc = rng.get("end") if isinstance(rng.get("end"), dict) else {}
            if "offset" in begin_loc and "offset" in end_loc:
                # Byte offsets are the most robust way to cut the exact token.
                start_offset = max(0, int(begin_loc["offset"]))
                # Clang's range end points at the *start* of the last token;
                # its tokLen gives the token width (e.g. ')' or ';').
                end_offset = int(end_loc["offset"]) + int(end_loc.get("tokLen") or 0)
                end_offset = min(len(data), end_offset)
                if end_offset == start_offset:
                    tok_len = int(begin_loc.get("tokLen") or end_loc.get("tokLen") or 0)
                    if tok_len > 0:
                        end_offset = min(len(data), start_offset + tok_len)
                if end_offset >= start_offset:
                    return data[start_offset:end_offset].decode("utf-8", errors="replace").strip()
            lines = data.splitlines(keepends=True)
            if begin_line < 1 or end_line > len(lines) or end_line < begin_line:
                return ""
            rng = node.get("range", {})
            begin_col = int(self._loc_col(rng.get("begin")) or 1)
            end_col = int(self._loc_col(rng.get("end")) or (len(lines[end_line - 1]) + 1))
            start_offset = sum(len(lines[i]) for i in range(begin_line - 1)) + max(begin_col - 1, 0)
            end_offset = sum(len(lines[i]) for i in range(end_line - 1)) + max(end_col - 1, 0)
            # clang columns are 1-based; end column is exclusive (points one past the token).
            end_offset = min(max(end_offset, start_offset), len(data))
            return data[start_offset:end_offset].decode("utf-8", errors="replace").strip()
        except (OSError, IndexError, ValueError):
            return ""

    @staticmethod
    def _loc_col(loc: Any) -> Optional[int]:
        if not isinstance(loc, dict):
            return None
        if "col" in loc:
            return loc.get("col")
        for key in ("expansionLoc", "spellingLoc"):
            nested = loc.get(key)
            if isinstance(nested, dict) and "col" in nested:
                return nested.get("col")
        return None

    def _snippet(self, file_path: str, lines: List[int], limit: int = 40) -> str:
        if not lines:
            return ""
        try:
            text = self.index.source_text(file_path) if self.index is not None else None
            if text is None:
                text = open(file_path, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            return ""
        source_lines = text.splitlines()
        rendered = []
        for line in lines[:limit]:
            if 1 <= line <= len(source_lines):
                rendered.append("%d: %s" % (line, source_lines[line - 1].strip()))
        if len(lines) > limit:
            rendered.append("... (%d more lines)" % (len(lines) - limit))
        return "\n".join(rendered)

    # -------------------------------------------------------------- functions
    def _find_fn_node(self, tu: Dict[str, Any], function: FunctionInfo) -> Optional[Dict[str, Any]]:
        key = (os.path.realpath(function.file), function.name, function.start_line)
        if key in self._fn_cache:
            return self._fn_cache[key]
        candidates: List[Tuple[int, Dict[str, Any]]] = []
        for node in _walk(tu):
            if _kind(node) != "FunctionDecl" or node.get("name") != function.name:
                continue
            if not any(_kind(child) == "CompoundStmt" for child in node.get("inner", []) if isinstance(child, dict)):
                continue
            begin = self._begin_line(node)
            end = self._end_line(node)
            if begin is None:
                continue
            end = end if end is not None else begin
            if begin <= function.start_line <= end or function.start_line <= begin <= function.end_line:
                span = end - begin
                distance = abs(begin - function.start_line)
                candidates.append(((distance, span), node))
        result = min(candidates, key=lambda item: item[0])[1] if candidates else None
        self._fn_cache[key] = result
        return result

    def _params(self, fn_node: Dict[str, Any]) -> List[_Param]:
        params: List[_Param] = []
        for child in fn_node.get("inner", []):
            if not isinstance(child, dict) or _kind(child) != "ParmVarDecl":
                continue
            if child.get("isImplicit"):
                continue
            type_ = ""
            type_info = child.get("type")
            if isinstance(type_info, dict):
                type_ = str(type_info.get("qualType", ""))
            params.append(_Param(id=str(child.get("id", "")), name=str(child.get("name", "")), type=type_))
        return params

    def _callee_name(self, call: Dict[str, Any]) -> Optional[str]:
        inner = call.get("inner")
        if not isinstance(inner, list) or not inner:
            return None
        node = inner[0]
        guard = 0
        while isinstance(node, dict) and node.get("kind") in self._CALLEE_WRAPPERS and node.get("inner") and guard < 20:
            node = node["inner"][0]
            guard += 1
        if not isinstance(node, dict):
            return None
        kind = node.get("kind")
        if kind == "DeclRefExpr":
            ref = node.get("referencedDecl") or {}
            return ref.get("name")
        if kind in ("MemberExpr", "UnresolvedMemberExpr"):
            if node.get("name"):
                return node.get("name")
        if kind in ("UnresolvedLookupExpr",):
            return node.get("name")
        return None

    def _find_call(self, fn_node: Dict[str, Any], callee_name: str, call_line: int) -> Optional[Dict[str, Any]]:
        best = None
        alternatives = []
        for node in _walk(fn_node):
            if _kind(node) != "CallExpr":
                continue
            if self._callee_name(node) != callee_name:
                continue
            begin = self._begin_line(node)
            end = self._end_line(node)
            if begin is None:
                continue
            end = end if end is not None else begin
            alternatives.append((abs(begin - call_line), begin, node))
            if begin <= call_line <= end:
                distance = 0.0
            elif abs(begin - call_line) <= 1:
                distance = 0.5 + abs(begin - call_line)
            else:
                continue
            score = (distance, abs(begin - call_line), begin)
            if best is None or score < best[0]:
                best = (score, node)
        if best is not None:
            return best[1]
        # Dynamic traces may end at the last instruction of a loop body rather
        # than at the call instruction.  Resolve the transition from the static
        # index when the caller contains exactly one (or one nearest) call to
        # the observed callee.
        if alternatives:
            alternatives.sort(key=lambda item: (item[0], item[1]))
            if len(alternatives) == 1 or alternatives[0][0] < alternatives[1][0]:
                return alternatives[0][2]
        return None

    def _args(self, call: Dict[str, Any]) -> List[Dict[str, Any]]:
        inner = call.get("inner")
        if not isinstance(inner, list):
            return []
        args: List[Dict[str, Any]] = []
        for child in inner[1:]:
            if not isinstance(child, dict):
                continue
            if _kind(child) == "CXXDefaultArgExpr":
                continue
            args.append(child)
        return args

    # ----------------------------------------------------------- data flow
    def _collect_refs(self, node: Any, refs: Set[str]) -> None:
        if not isinstance(node, dict):
            return
        if _kind(node) == "DeclRefExpr":
            ref = node.get("referencedDecl") or {}
            if ref.get("id"):
                refs.add(str(ref["id"]))
        for child in node.get("inner", []) or []:
            self._collect_refs(child, refs)

    def _lvalue_ids(self, node: Any, defs: Set[str]) -> None:
        if not isinstance(node, dict):
            return
        kind = _kind(node)
        if kind == "DeclRefExpr":
            ref = node.get("referencedDecl") or {}
            if ref.get("id"):
                defs.add(str(ref["id"]))
            return
        if kind in ("MemberExpr", "ArraySubscriptExpr", "ParenExpr", "CStyleCastExpr", "ImplicitCastExpr"):
            inner = node.get("inner") or []
            if inner:
                self._lvalue_ids(inner[0], defs)
                # For array subscripts the index does not define anything.
            if kind in ("ParenExpr", "CStyleCastExpr", "ImplicitCastExpr") and len(inner) > 1:
                for extra in inner[1:]:
                    self._lvalue_ids(extra, defs)
            return
        if kind == "BinaryOperator" and node.get("opcode") == ",":
            inner = node.get("inner") or []
            if inner:
                self._lvalue_ids(inner[0], defs)
            return
        if kind == "UnaryOperator":
            inner = node.get("inner") or []
            if inner:
                self._lvalue_ids(inner[0], defs)
            return
        self._collect_refs(node, defs)

    def _collect_defs(self, node: Any, defs: Set[str]) -> None:
        if not isinstance(node, dict):
            return
        kind = _kind(node)
        if kind == "VarDecl":
            var_id = node.get("id")
            inner = node.get("inner")
            if var_id and inner:
                defs.add(str(var_id))
        elif kind in ("BinaryOperator", "CompoundAssignOperator") and node.get("opcode") in self._ASSIGN_OPCODES:
            inner = node.get("inner") or []
            if inner:
                self._lvalue_ids(inner[0], defs)
        elif kind == "UnaryOperator" and node.get("opcode") in ("++", "--"):
            inner = node.get("inner") or []
            if inner:
                self._lvalue_ids(inner[0], defs)
        for child in node.get("inner", []) or []:
            if isinstance(child, dict):
                self._collect_defs(child, defs)

    def _make_event(self, node: Dict[str, Any], order: int) -> StatementEvent:
        refs: Set[str] = set()
        defs: Set[str] = set()
        self._collect_refs(node, refs)
        self._collect_defs(node, defs)
        return StatementEvent(
            line=self._begin_line(node) or 0,
            refs=refs,
            defs=defs,
            kind=_kind(node),
            order=order,
        )

    def _collect_events(self, node: Dict[str, Any], events: List[StatementEvent]) -> None:
        kind = _kind(node)
        if kind == "CompoundStmt":
            for child in node.get("inner", []) or []:
                if isinstance(child, dict):
                    self._collect_events(child, events)
            return
        if kind in self._CONTAINER_STMTS:
            for child in node.get("inner", []) or []:
                if not isinstance(child, dict) or not _kind(child):
                    continue
                ckind = _kind(child)
                if ckind == "CompoundStmt" or ckind in self._CONTAINER_STMTS or ckind.endswith("Stmt") or ckind in ("DeclStmt", "VarDecl"):
                    self._collect_events(child, events)
                else:
                    events.append(self._make_event(child, len(events)))
            return
        events.append(self._make_event(node, len(events)))

    def _function_events(self, fn_node: Dict[str, Any], function: FunctionInfo) -> List[StatementEvent]:
        key = (os.path.realpath(function.file), function.name, function.start_line)
        if key in self._events_cache:
            return self._events_cache[key]
        body = None
        for child in fn_node.get("inner", []) or []:
            if isinstance(child, dict) and _kind(child) == "CompoundStmt":
                body = child
                break
        events: List[StatementEvent] = []
        # Parameters are definitions at the function signature line; they let a
        # backward slice from an argument reach the caller's formal parameter.
        for child in fn_node.get("inner", []) or []:
            if isinstance(child, dict) and _kind(child) == "ParmVarDecl":
                param_id = child.get("id")
                events.append(
                    StatementEvent(
                        line=child.get("_loc_line") or self._begin_line(child) or function.start_line,
                        refs=set(),
                        defs={str(param_id)} if param_id else set(),
                        kind="ParmVarDecl",
                        order=len(events),
                    )
                )
        if body is not None:
            self._collect_events(body, events)
        events.sort(key=lambda e: (e.line, e.order))
        self._events_cache[key] = events
        return events

    # ------------------------------------------------------------- public API
    def enrich_transition(
        self,
        caller: FunctionInfo,
        callee: FunctionInfo,
        call_line: int,
        callee_entry_line: int,
    ) -> Optional[CallTransition]:
        caller_tu = self._tu(caller.file)
        caller_fn_node = self._find_fn_node(caller_tu, caller)
        if caller_fn_node is None:
            raise ClangError("caller function %s not found in clang AST" % caller.name)
        callee_tu = caller_tu if os.path.realpath(callee.file) == os.path.realpath(caller.file) else self._tu(callee.file)
        callee_fn_node = self._find_fn_node(callee_tu, callee)
        if callee_fn_node is None:
            raise ClangError("callee function %s not found in clang AST" % callee.name)
        trace_call_line = call_line
        call = self._find_call(caller_fn_node, callee.name, trace_call_line)
        if call is None:
            return None
        resolved_call_line = self._begin_line(call)
        if resolved_call_line is None:
            return None
        call_line = resolved_call_line
        args = self._args(call)
        params = self._params(callee_fn_node)
        if not params or not args:
            return None
        caller_events = self._function_events(caller_fn_node, caller)
        callee_events = self._function_events(callee_fn_node, callee)
        mappings: List[ParameterMapping] = []
        for idx, formal in enumerate(params):
            if idx >= len(args):
                break
            arg = args[idx]
            formal_name = formal.name or ("arg%d" % idx)
            callee_lines, _ = forward_slice(callee_events, {formal.id} if formal.id else set())
            arg_refs: Set[str] = set()
            self._collect_refs(arg, arg_refs)
            if arg_refs:
                caller_lines, _ = backward_slice(caller_events, arg_refs, call_line)
            else:
                caller_lines = [call_line]
            caller_lines = sorted(set(caller_lines) | {call_line})
            # Implicit casts / parentheses nodes in clang JSON can carry a
            # zero-length range; unwrap them for the actual-argument text.
            text_node = arg
            guard = 0
            while (
                _kind(text_node) in ("ImplicitCastExpr", "ParenExpr", "ExprWithCleanups")
                and text_node.get("inner")
                and guard < 20
                and not self._node_slice(text_node, caller.file)
            ):
                text_node = text_node["inner"][0]
                guard += 1
            actual_text = self._node_slice(text_node, caller.file) or self._node_slice(arg, caller.file)
            mappings.append(
                ParameterMapping(
                    index=idx,
                    formal=formal_name,
                    formal_type=formal.type,
                    actual=actual_text,
                    caller_dependencies=caller_lines,
                    callee_dependencies=callee_lines,
                    caller_snippet=self._snippet(caller.file, caller_lines),
                    callee_snippet=self._snippet(callee.file, callee_lines),
                )
            )
        if not mappings:
            return None
        return CallTransition(
            caller=caller,
            callee=callee,
            call_line=call_line,
            callee_entry_line=callee_entry_line,
            mappings=mappings,
            call_text=self._node_slice(call, caller.file),
            backend=self.name,
            note=(
                "call site resolved statically at line %d (trace line %d)"
                % (call_line, trace_call_line)
                if call_line != trace_call_line
                else ""
            ),
        )
