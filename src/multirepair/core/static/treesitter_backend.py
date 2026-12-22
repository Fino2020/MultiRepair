# -*- coding: utf-8 -*-
"""tree-sitter fallback backend (same mapping/slicing semantics, name-based dataflow)."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ..functions import _function_info_from_node, get_parser
from ..models import CallTransition, FunctionInfo, ParameterMapping
from .dataflow import StatementEvent, backward_slice, forward_slice


def _walk(node) -> Iterable[Any]:
    yield node
    for child in node.children:
        for sub in _walk(child):
            yield sub


def _text(node) -> str:
    data = node.text
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else str(data)


class TreeSitterAnalyzer:
    name = "tree-sitter"
    _CONTAINER_STATES = {
        "compound_statement", "else_clause", "if_statement", "while_statement",
        "for_statement", "do_statement", "switch_statement", "case_statement",
        "labeled_statement", "for_range_loop",
    }

    def __init__(self, index):
        self.index = index
        self._tree_cache: Dict[str, Any] = {}

    def clear_cache(self) -> None:
        self._tree_cache.clear()

    def _tree(self, file_path: str):
        path = self.index.resolve(file_path)
        if path is None:
            raise FileNotFoundError(file_path)
        if path not in self._tree_cache:
            with open(path, "rb") as fh:
                source = fh.read()
            self._tree_cache[path] = (source, get_parser().parse(source))
        return self._tree_cache[path]

    def _function_node(self, function: FunctionInfo):
        source, tree = self._tree(function.file)
        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            info = _function_info_from_node(node, function.file, source)
            if info is not None and info.name == function.name and info.start_line == function.start_line:
                return node
        # fallback: match by name and enclosing line
        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            if node.start_point[0] + 1 <= function.start_line <= node.end_point[0] + 1:
                info = _function_info_from_node(node, function.file, source)
                if info is not None and info.name == function.name:
                    return node
        return None

    @staticmethod
    def _callee_name(call) -> str:
        fn = call.child_by_field_name("function")
        if fn is None:
            return ""
        text = _text(fn).strip()
        while text.startswith("(") and text.endswith(")"):
            text = text[1:-1].strip()
        # member call / qualified name: take the last identifier
        import re
        names = re.findall(r"[A-Za-z_]\w*", text)
        return names[-1] if names else ""

    def _find_call(self, fn_node, callee_name: str, call_line: int):
        best = None
        alternatives = []
        for node in _walk(fn_node):
            if node.type != "call_expression":
                continue
            if self._callee_name(node) != callee_name:
                continue
            begin = node.start_point[0] + 1
            end = node.end_point[0] + 1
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
        # The dynamic trace often records the last instruction of a loop body
        # or of the preceding statement rather than the call instruction that
        # follows it.  If the caller has a single call to this callee, or a
        # uniquely nearest one, that static call site is the transition.
        if alternatives:
            alternatives.sort(key=lambda item: (item[0], item[1]))
            if len(alternatives) == 1 or alternatives[0][0] < alternatives[1][0]:
                return alternatives[0][2]
        return None

    @staticmethod
    def _identifiers(node) -> Set[str]:
        names: Set[str] = set()
        for sub in _walk(node):
            if sub.type == "identifier":
                names.add(_text(sub))
        return names

    def _defs(self, node, defs: Set[str]) -> None:
        kind = node.type
        if kind == "init_declarator":
            declarator = node.child_by_field_name("declarator")
            if declarator is not None:
                names = self._identifiers(declarator)
                defs.update(names)
        elif kind in ("assignment_expression", "compound_assignment_operator"):
            left = node.child_by_field_name("left")
            if left is not None:
                # identifier directly, or base variable of member/subscript lvalue
                if left.type in ("field_expression", "subscript_expression"):
                    argument = left.child_by_field_name("argument") or left.child_by_field_name("argument")
                    if argument is None and left.named_children:
                        argument = left.named_children[0]
                    if argument is not None:
                        defs.update(self._identifiers(argument))
                else:
                    defs.update(self._identifiers(left))
        elif kind == "update_expression":
            argument = node.child_by_field_name("argument")
            if argument is None and node.named_children:
                argument = node.named_children[0]
            if argument is not None:
                if argument.type in ("field_expression", "subscript_expression"):
                    base = argument.child_by_field_name("argument") or (argument.named_children[0] if argument.named_children else None)
                    if base is not None:
                        defs.update(self._identifiers(base))
                else:
                    defs.update(self._identifiers(argument))
        for child in node.named_children:
            self._defs(child, defs)

    def _make_event(self, node, order: int) -> StatementEvent:
        refs = self._identifiers(node)
        defs: Set[str] = set()
        self._defs(node, defs)
        # An identifier that is only declared without initializer is not tainted.
        return StatementEvent(
            line=node.start_point[0] + 1,
            refs=refs,
            defs=defs,
            kind=node.type,
            order=order,
        )

    def _collect_events(self, node, events: List[StatementEvent]) -> None:
        kind = node.type
        if kind == "compound_statement" or kind == "else_clause":
            for child in node.named_children:
                self._collect_events(child, events)
            return
        if kind in self._CONTAINER_STATES:
            for child in node.named_children:
                ckind = child.type
                if ckind in self._CONTAINER_STATES or ckind.endswith("_statement") or ckind == "declaration":
                    self._collect_events(child, events)
                else:
                    events.append(self._make_event(child, len(events)))
            return
        events.append(self._make_event(node, len(events)))

    def _events(self, fn_node) -> List[StatementEvent]:
        body = fn_node.child_by_field_name("body")
        if body is None:
            for child in getattr(fn_node, "named_children", []):
                if child.type == "compound_statement":
                    body = child
                    break
        events: List[StatementEvent] = []
        if body is not None:
            self._collect_events(body, events)
        events.sort(key=lambda e: (e.line, e.order))
        return events

    def enrich_transition(self, caller, callee, call_line, callee_entry_line):
        caller_node = self._function_node(caller)
        callee_node = self._function_node(callee)
        if caller_node is None or callee_node is None:
            return None
        trace_call_line = call_line
        call = self._find_call(caller_node, callee.name, trace_call_line)
        if call is None:
            return None
        call_line = call.start_point[0] + 1
        arg_list = call.child_by_field_name("arguments")
        if arg_list is None:
            return None
        args = [child for child in arg_list.named_children if child.type not in ("comment",)]
        if not args or not callee.params:
            return None
        caller_events = self._events(caller_node)
        callee_events = self._events(callee_node)
        mappings: List[ParameterMapping] = []
        for idx, formal in enumerate(callee.params):
            if idx >= len(args):
                break
            arg = args[idx]
            callee_lines, _ = forward_slice(callee_events, {formal})
            arg_refs = self._identifiers(arg)
            if arg_refs:
                caller_lines, _ = backward_slice(caller_events, arg_refs, call_line)
            else:
                caller_lines = [call_line]
            caller_lines = sorted(set(caller_lines) | {call_line})
            caller_source = self.index.source_text(caller.file) or ""
            callee_source = self.index.source_text(callee.file) or ""
            mappings.append(
                ParameterMapping(
                    index=idx,
                    formal=formal,
                    formal_type=callee.param_types[idx] if idx < len(callee.param_types) else "",
                    actual=_text(arg).strip(),
                    caller_dependencies=caller_lines,
                    callee_dependencies=callee_lines,
                    caller_snippet=self._snippet_from(caller_source, caller_lines),
                    callee_snippet=self._snippet_from(callee_source, callee_lines),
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
            call_text=_text(call).strip(),
            backend=self.name,
            note=(
                "call site resolved statically at line %d (trace line %d)"
                % (call_line, trace_call_line)
                if call_line != trace_call_line
                else ""
            ),
        )

    @staticmethod
    def _snippet_from(source: str, lines: List[int], limit: int = 40) -> str:
        source_lines = source.splitlines()
        rendered = []
        for line in lines[:limit]:
            if 1 <= line <= len(source_lines):
                rendered.append("%d: %s" % (line, source_lines[line - 1].strip()))
        if len(lines) > limit:
            rendered.append("... (%d more lines)" % (len(lines) - limit))
        return "\n".join(rendered)
