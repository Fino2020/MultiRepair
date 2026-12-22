# -*- coding: utf-8 -*-
"""Static-analysis backends for actual/formal parameter mapping and slicing."""
from __future__ import annotations

from .base import AutoStaticBackend, StaticBackend, StaticBackendError, build_backend

__all__ = ["AutoStaticBackend", "StaticBackend", "StaticBackendError", "build_backend"]
