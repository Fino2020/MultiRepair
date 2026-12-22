# -*- coding: utf-8 -*-
"""Multi-granularity root-cause candidate construction (Step 3 of the paper).

Candidates are produced in a fixed order:
    statement(s) -> expression(s) -> token(s)
Within expression and token granularity, nodes are visited in AST pre-order
(left-to-right).  Text is whitespace-normalised and de-duplicated preserving order.
"""
from __future__ import annotations

import re
from typing import List, Optional, Sequence

from .functions import FunctionIndex, get_parser
from .models import CauseCandidate, FunctionInfo, normalize_code

GRANULARITY_ORDER = ("statement", "expression", "token")

# Compound expression nodes treated as expression-level hypotheses.
EXPRESSION_KINDS = {
    "binary_expression",
    "unary_expression",
    "update_expression",
    "call_expression",
    "assignment_expression",
    "conditional_expression",
    "subscript_expression",
    "cast_expression",
    "pointer_expression",
    "sizeof_expression",
    "comma_expression",
    "compound_literal_expression",
    "offsetof_expression",
    "alignof_expression",
    "gnu_asm_expression",
    "new_expression",
    "delete_expression",
    "lambda_expression",
    "parenthesized_expression",  # unwrapped only
}

# Atomic operand nodes treated as token-level hypotheses.
LEAF_TOKEN_KINDS = {
    "identifier",
    "field_identifier",
    "type_identifier",
    "namespace_identifier",
    "number_literal",
    "string_literal",
    "char_literal",
    "true",
    "false",
    "null",
    "nullptr",
    "preproc_arg",
    "system_lib_string",
}

IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")
NUMBER_RE = re.compile(r"\b(?:0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?)\b|[A-Za-z_]\w*")
MEMBER_RE = re.compile(r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)+")


class _Collector:
    def __init__(self, line: int):
        self.line = line
        self.expressions: List[CauseCandidate] = []
        self.tokens: List[CauseCandidate] = []
        self._seen_expr = set()
        self._seen_token = set()

    def add_expression(self, text: str, start_col: int, end_col: int) -> None:
        text = text.strip()
        norm = normalize_code(text)
        if not norm or norm in self._seen_expr:
            return
        self._seen_expr.add(norm)
        self.expressions.append(
            CauseCandidate("expression", len(self.expressions), text, self.line, start_col, end_col)
        )

    def add_token(self, text: str, start_col: int, end_col: int) -> None:
        text = text.strip()
        norm = normalize_code(text)
        if not norm or norm in self._seen_token:
            return
        self._seen_token.add(norm)
        self.tokens.append(
            CauseCandidate("token", len(self.tokens), text, self.line, start_col, end_col)
        )


def _node_text(node) -> str:
    data = node.text
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else str(data)


def _visit(node, collector: _Collector) -> None:
    kind = node.type
    if kind == "field_expression":
        # Member-access chains (``sp->v_sampling``) are atomic operands (paper's token example).
        collector.add_token(_node_text(node), node.start_point[1], node.end_point[1])
        # Still look inside non-trivial bases (calls, subscripts, casts) for nested expressions.
        argument = node.child_by_field_name("argument")
        if argument is not None and argument.type not in ("identifier", "field_expression", "parenthesized_expression"):
            _visit(argument, collector)
        elif argument is not None and argument.type == "parenthesized_expression":
            for child in argument.named_children:
                if child.type not in ("identifier", "field_expression"):
                    _visit(child, collector)
        return
    if kind in LEAF_TOKEN_KINDS:
        collector.add_token(_node_text(node), node.start_point[1], node.end_point[1])
        return
    if kind == "parenthesized_expression":
        for child in node.named_children:
            _visit(child, collector)
        return
    if kind in EXPRESSION_KINDS:
        collector.add_expression(_node_text(node), node.start_point[1], node.end_point[1])
        # fall through to children; mark so we do not add twice
    for child in node.children:
        _visit(child, collector)


def split_line_text(line_text: str, line: int) -> List[CauseCandidate]:
    """Split one suspicious source line into ordered multi-granularity candidates."""
    statement_text = line_text.strip()
    if not statement_text:
        return []
    candidates: List[CauseCandidate] = [
        CauseCandidate("statement", 0, statement_text, line, 0, len(line_text))
    ]
    collector = _Collector(line)
    parsed = False
    try:
        parser = get_parser()
        tree = parser.parse(line_text.encode("utf-8", errors="replace"))
        _visit(tree.root_node, collector)
        parsed = True
    except Exception:
        parsed = False
    if not parsed or (not collector.expressions and not collector.tokens):
        # Degraded regex-based token collection (order preserved).
        for match in NUMBER_RE.finditer(line_text):
            collector.add_token(match.group(0), match.start(), match.end())
    candidates.extend(collector.expressions)
    candidates.extend(collector.tokens)
    for position, candidate in enumerate(candidates):
        prefix = {"statement": "S", "expression": "E", "token": "T"}[candidate.granularity]
        candidate.label = "%s%d" % (prefix, candidate.index + 1)
    return candidates


def split_location(
    file_path: str,
    line: int,
    index: Optional[FunctionIndex] = None,
    granularities: Sequence[str] = GRANULARITY_ORDER,
) -> List[CauseCandidate]:
    """Read the suspicious line from ``file_path`` and return enabled candidates."""
    if index is None:
        index = FunctionIndex()
    line_text = index.line_text(file_path, line)
    candidates = split_line_text(line_text, line)
    enabled = set(granularities)
    return [c for c in candidates if c.granularity in enabled]


def split_function_line(
    function: FunctionInfo, index: FunctionIndex, line: int, granularities: Sequence[str] = GRANULARITY_ORDER
) -> List[CauseCandidate]:
    return split_location(function.file, line, index=index, granularities=granularities)
