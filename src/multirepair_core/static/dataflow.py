# -*- coding: utf-8 -*-
"""Intra-procedural data-dependency slicing on statement events.

Used by both the Clang AST JSON backend (variables identified by declaration IDs)
and the tree-sitter backend (variables identified by names).  An event models one
statement / declaration / control-flow condition:

* ``refs``  -- variables read (used) by the event
* ``defs``  -- variables written/defined by the event
* ``line``  -- 1-based source line
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Hashable, List, Set, Tuple


@dataclass
class StatementEvent:
    line: int
    refs: Set[Hashable] = field(default_factory=set)
    defs: Set[Hashable] = field(default_factory=set)
    kind: str = ""
    order: int = 0
    text: str = ""


def forward_slice(events: List[StatementEvent], tainted: Set[Hashable]) -> Tuple[List[int], Set[Hashable]]:
    """Lines whose statements data-depend on ``tainted`` (forward, fixpoint)."""
    tainted = set(tainted)
    marked: Set[int] = set()
    changed = True
    guard = 0
    while changed and guard < 1000:
        changed = False
        guard += 1
        for event in events:
            if event.refs & tainted or event.defs & tainted:
                if event.line not in marked:
                    marked.add(event.line)
                new = event.defs - tainted
                if new:
                    tainted |= new
                    changed = True
    return sorted(marked), tainted


def backward_slice(
    events: List[StatementEvent],
    tracked: Set[Hashable],
    call_line: int,
) -> Tuple[List[int], Set[Hashable]]:
    """Lines that define values flowing into ``tracked`` at ``call_line``."""
    tracked = set(tracked)
    marked: Set[int] = {call_line}
    changed = True
    guard = 0
    while changed and guard < 1000:
        changed = False
        guard += 1
        for event in reversed(events):
            if event.line >= call_line:
                continue
            if event.defs & tracked:
                if event.line not in marked:
                    marked.add(event.line)
                    changed = True
                new = event.refs - tracked
                if new:
                    tracked |= new
                    changed = True
    return sorted(marked), tracked
