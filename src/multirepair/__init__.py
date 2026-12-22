# -*- coding: utf-8 -*-
"""MultiRepair: trace-level context and multi-granularity root-cause repair.

The package is organised into two layers:

* :mod:`multirepair.core` implements the paper's repair algorithms and has no
  dependency on CrashRepair.
* :mod:`multirepair.crashrepair` adapts CrashRepair's build, dynamic-analysis
  and validation runtime to the core engine.
"""
from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
