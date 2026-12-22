# -*- coding: utf-8 -*-
"""tree-sitter based C function index (with a regex fallback).

The index answers: which function definition encloses ``file:line`` and what are
its parameters/source span.  It is shared by the trace-context builder and the
patch materialiser.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .models import FunctionInfo

_PARSER = None
_PARSER_ERROR: Optional[str] = None


def get_parser():
    """Create a tree-sitter C parser across tree-sitter 0.20–0.25 APIs."""
    global _PARSER, _PARSER_ERROR
    if _PARSER is not None:
        return _PARSER
    if _PARSER_ERROR is not None:
        raise RuntimeError(_PARSER_ERROR)
    try:
        import tree_sitter
        language = None
        errors = []
        # 1) standalone grammar package (tree-sitter >= 0.22)
        try:
            import tree_sitter_c  # type: ignore

            language = tree_sitter.Language(tree_sitter_c.language())
        except Exception as exc:  # pragma: no cover - depends on environment
            errors.append("tree_sitter_c: %s" % exc)
        if language is None:
            raise RuntimeError("; ".join(errors) or "no C grammar available")
        try:
            parser = tree_sitter.Parser(language)
        except TypeError:
            parser = tree_sitter.Parser()
            if hasattr(parser, "set_language"):
                parser.set_language(language)
            else:
                parser.language = language
        _PARSER = parser
        return parser
    except Exception as exc:
        _PARSER_ERROR = "tree-sitter unavailable: %s" % exc
        raise RuntimeError(_PARSER_ERROR)


def _text(node) -> str:
    data = node.text
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _declarator_name(node) -> str:
    """Best-effort extraction of the declared identifier."""
    if node is None:
        return ""
    t = node.type
    if t in ("identifier", "field_identifier", "type_identifier"):
        return _text(node).strip()
    child = node.child_by_field_name("declarator")
    if child is not None:
        return _declarator_name(child)
    # parenthesised/attributed/array/pointer wrappers
    for child in getattr(node, "named_children", []):
        name = _declarator_name(child)
        if name:
            return name
    return ""


def _strip_decl_name(text: str, name: str) -> str:
    if name:
        text = re.sub(r"\b%s\b" % re.escape(name), "", text, count=1)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\s*\*\s*", "*", text)
    return text


_DEFINE_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(([^)]*)\)(.*)$"
)


def _macro_template(source_text: str, macro_name: str) -> Optional[Tuple[List[str], str]]:
    """Return (parameter names, expanded body) for one object-like macro.

    Continuation lines are joined so declaration-producing macros such as
    ``DECLAREcpFunc(x)`` can be inspected for the ``x(declaration)`` slot.
    """
    lines = source_text.splitlines()
    for idx, line in enumerate(lines):
        match = _DEFINE_RE.match(line)
        if match is None or match.group(1) != macro_name:
            continue
        params = [part.strip() for part in match.group(2).split(",") if part.strip()]
        body = match.group(3)
        cursor = idx
        while body.rstrip().endswith("\\"):
            body = body.rstrip()[:-1]
            cursor += 1
            if cursor >= len(lines):
                break
            body += " " + lines[cursor].strip()
        return params, body
    return None


def _macro_declaration_params(macro_params: List[str], body: str) -> Optional[str]:
    """Find ``PARAM(type name, ...)`` in a declaration macro's body."""
    for macro_param in macro_params:
        pattern = re.compile(r"\b%s\s*\(" % re.escape(macro_param))
        for match in pattern.finditer(body):
            depth = 1
            cursor = match.end()
            while cursor < len(body) and depth > 0:
                if body[cursor] == "(":
                    depth += 1
                elif body[cursor] == ")":
                    depth -= 1
                cursor += 1
            if depth == 0:
                return body[match.end():cursor - 1]
    return None


def _macro_function_info(node, file_path: str, source_bytes: bytes) -> Optional[FunctionInfo]:
    """Recognise ``MACRO(fn_name) { ... }`` parsed as a function_definition.

    tree-sitter parses a declaration-macro invocation as a function definition
    whose declarator is the literal macro call.  The declared C function is
    named after the invocation argument, and its parameters come from the
    macro template, so resolve both without hard-coding any project macro.
    """
    named = [child for child in getattr(node, "named_children", [])]
    if len(named) < 3 or named[-1].type != "compound_statement":
        return None
    macro_node, invocation_node = named[0], named[1]
    if macro_node.type not in ("type_identifier", "identifier"):
        return None
    if invocation_node.type not in ("parenthesized_declarator", "argument_list", "parameter_list"):
        return None
    invoked = [child for child in getattr(invocation_node, "named_children", []) if child.type == "identifier"]
    if len(invoked) != 1:
        return None
    macro_name = _text(macro_node).strip()
    function_name = _text(invoked[0]).strip()
    if not re.match(r"^[A-Za-z_]\w*$", macro_name) or not re.match(r"^[A-Za-z_]\w*$", function_name):
        return None
    template = _macro_template(source_bytes.decode("utf-8", errors="replace"), macro_name)
    if template is None:
        return None
    declaration = _macro_declaration_params(*template)
    if declaration is None:
        return None
    params: List[str] = []
    param_types: List[str] = []
    for raw in declaration.split(","):
        raw = raw.strip()
        if not raw or raw == "void" or raw == "...":
            continue
        found = re.findall(r"[A-Za-z_]\w*", raw)
        if len(found) < 2:
            continue
        pname = found[-1]
        params.append(pname)
        param_types.append(_strip_decl_name(raw, pname))
    return FunctionInfo(
        name=function_name,
        file=file_path,
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
        params=params,
        param_types=param_types,
        source=source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace"),
    )


def _function_info_from_node(node, file_path: str, source_bytes: bytes) -> Optional[FunctionInfo]:
    declarator = node.child_by_field_name("declarator")
    name = ""
    function_declarator = None
    if declarator is not None:
        function_declarator = declarator
        # walk down to the function_declarator (pointer_declarator wrapper possible)
        while function_declarator is not None and function_declarator.type != "function_declarator":
            inner = function_declarator.child_by_field_name("declarator")
            if inner is None:
                break
            function_declarator = inner
        if function_declarator is not None and function_declarator.type == "function_declarator":
            name = _declarator_name(function_declarator)
    if not name:
        return _macro_function_info(node, file_path, source_bytes)
    params: List[str] = []
    param_types: List[str] = []
    if function_declarator is not None:
        param_list = function_declarator.child_by_field_name("parameters")
        if param_list is not None:
            for child in getattr(param_list, "named_children", []):
                if child.type not in ("parameter_declaration", "optional_parameter_declaration"):
                    continue
                ptext = _text(child).strip()
                pdecl = child.child_by_field_name("declarator")
                pname = _declarator_name(pdecl) if pdecl is not None else ""
                if not pname:
                    # ``void`` or unnamed prototype parameter
                    continue
                ptype = _strip_decl_name(ptext, pname)
                params.append(pname)
                param_types.append(ptype)
    start_line = node.start_point[0] + 1
    end_line = node.end_point[0] + 1
    return FunctionInfo(
        name=name,
        file=file_path,
        start_line=start_line,
        end_line=end_line,
        params=params,
        param_types=param_types,
        source=source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace"),
    )


_REGEX_FUNC = re.compile(
    r"^[ \t]*(?:[A-Za-z_][\w\s\*]*?)\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{",
    re.MULTILINE,
)


class _RegexFile:
    def __init__(self, path: str):
        self.path = path
        self.source_bytes = b""
        self.functions: List[FunctionInfo] = []


def _scan_functions_regex(path: str, source_bytes: bytes) -> List[FunctionInfo]:
    text = source_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    functions: List[FunctionInfo] = []
    for match in _REGEX_FUNC.finditer(text):
        name = match.group(1)
        if name in ("if", "for", "while", "switch", "else", "do", "return", "sizeof"):
            continue
        start_line = text.count("\n", 0, match.start()) + 1
        brace_index = text.find("{", match.end() - 1)
        depth = 0
        end_index = len(text) - 1
        for idx in range(brace_index, len(text)):
            char = text[idx]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end_index = idx
                    break
        end_line = text.count("\n", 0, end_index) + 1
        params: List[str] = []
        param_types: List[str] = []
        for raw in match.group(2).split(","):
            raw = raw.strip()
            if not raw or raw == "void" or raw == "...":
                continue
            found = re.findall(r"[A-Za-z_]\w*", raw)
            if len(found) >= 2:
                params.append(found[-1])
                param_types.append(_strip_decl_name(raw, found[-1]))
        functions.append(
            FunctionInfo(
                name=name,
                file=path,
                start_line=start_line,
                end_line=end_line,
                params=params,
                param_types=param_types,
                source="\n".join(lines[start_line - 1:end_line]),
            )
        )
    return functions


def resolve_source_file(project_root: Optional[str], file_path: str) -> Optional[str]:
    """Resolve a trace/localization path (relative or absolute) to an existing file."""
    candidates = []
    if os.path.isabs(file_path):
        candidates.append(file_path)
    else:
        if project_root:
            candidates.append(os.path.join(project_root, file_path))
        candidates.append(os.path.abspath(file_path))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


class FunctionIndex:
    """Caches parsed functions per source file."""

    def __init__(self, project_root: Optional[str] = None):
        self.project_root = os.path.abspath(project_root) if project_root else None
        self._cache: Dict[str, Tuple[List[FunctionInfo], Dict[str, str]]] = {}
        self.tree_sitter_available: Optional[bool] = None

    def resolve(self, file_path: str) -> Optional[str]:
        return resolve_source_file(self.project_root, file_path)

    def invalidate(self, file_path: Optional[str] = None) -> None:
        """Drop cached parses (e.g. after applying/reverting a parent patch)."""
        if file_path is None:
            self._cache.clear()
            return
        path = self.resolve(file_path) or file_path
        self._cache.pop(path, None)

    def _parse_file(self, path: str) -> Tuple[List[FunctionInfo], Dict[str, str]]:
        if path in self._cache:
            return self._cache[path]
        with open(path, "rb") as fh:
            source_bytes = fh.read()
        functions: List[FunctionInfo] = []
        try:
            parser = get_parser()
            tree = parser.parse(source_bytes)
            self.tree_sitter_available = True
            stack = [tree.root_node]
            while stack:
                node = stack.pop()
                if node.type == "function_definition":
                    info = _function_info_from_node(node, path, source_bytes)
                    if info is not None:
                        functions.append(info)
                    # Do not descend into a function body (nested functions are non-standard).
                    continue
                stack.extend(reversed(node.children))
        except Exception:
            if self.tree_sitter_available is None:
                self.tree_sitter_available = False
            functions = _scan_functions_regex(path, source_bytes)
        functions.sort(key=lambda f: (f.start_line, -f.end_line))
        # source text cache by file is held in FunctionInfo; line lookups read lazily.
        self._cache[path] = (functions, {})
        return self._cache[path]

    def functions_in(self, file_path: str) -> List[FunctionInfo]:
        path = self.resolve(file_path)
        if path is None:
            return []
        return self._parse_file(path)[0]

    def find_function(self, file_path: str, line: int) -> Optional[FunctionInfo]:
        functions = self.functions_in(file_path)
        matches = [f for f in functions if f.start_line <= line <= f.end_line]
        if not matches:
            return None
        # innermost = latest start, then earliest end
        matches.sort(key=lambda f: (-f.start_line, f.end_line))
        return matches[0]

    def source_text(self, file_path: str) -> Optional[str]:
        path = self.resolve(file_path)
        if path is None:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def line_text(self, file_path: str, line: int) -> str:
        text = self.source_text(file_path)
        if text is None:
            return ""
        lines = text.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1]
        return ""

    def function_text(self, function: FunctionInfo) -> str:
        text = self.source_text(function.file)
        if text is None:
            return function.source
        lines = text.splitlines()
        return "\n".join(lines[function.start_line - 1:function.end_line])

    def absolute_path(self, file_path: str) -> str:
        return self.resolve(file_path) or file_path
