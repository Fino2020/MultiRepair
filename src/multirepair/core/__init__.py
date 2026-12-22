# -*- coding: utf-8 -*-
"""Core algorithms of MultiRepair.

* :mod:`multirepair.core.trace`      -- trace / vulnerability localization loading
* :mod:`multirepair.core.rootcause`  -- multi-granularity candidate causes
* :mod:`multirepair.core.static`     -- static actual-formal mapping (Clang AST, tree-sitter)
* :mod:`multirepair.core.context`    -- trace-level inter-procedural context
* :mod:`multirepair.core.prompts`    -- contrastive Chain-of-Thought prompts
* :mod:`multirepair.core.engine`     -- iterative generate/verify repair loop

The package has no dependency on CrashRepair's runtime.  The adapter in
``src/multirepair/crashrepair/core_adapter.py`` connects it to CrashRepair's
build / analysis / validation machinery.
"""
from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
