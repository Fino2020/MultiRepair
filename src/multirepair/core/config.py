# -*- coding: utf-8 -*-
"""Runtime configuration: ``.env`` loading, LLM settings and repair budgets."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

DEFAULT_MODEL = "deepseek-v4.1-flash"


def find_dotenv(start: Optional[str] = None) -> Optional[Path]:
    """Find a ``.env`` by walking upward from ``start`` / cwd / this package."""
    seen = []
    for base in [start, os.getcwd()]:
        if not base:
            continue
        path = Path(base).resolve()
        candidates = [path] + list(path.parents) if path.is_dir() else list(path.parents)
        for directory in candidates:
            env_file = directory / ".env"
            if env_file not in seen:
                seen.append(env_file)
                if env_file.is_file():
                    return env_file
    # repo layout: <root>/src/multirepair/core/config.py
    env_file = Path(__file__).resolve().parents[3] / ".env"
    return env_file if env_file.is_file() else None


def load_dotenv(start: Optional[str] = None, override: bool = False) -> Optional[Path]:
    """Minimal python-dotenv replacement (no external dependency)."""
    env_file = find_dotenv(start)
    if env_file is None:
        return None
    try:
        lines = env_file.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if override or key not in os.environ:
            os.environ[key] = value
    return env_file


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    return value.strip() if value and value.strip() else default


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return int(value.strip())


def _env_float(name: str, default: float) -> float:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return float(value.strip())


@dataclass
class LLMConfig:
    base_url: str
    api_key: str
    model: str = DEFAULT_MODEL
    temperature: float = 0.0
    timeout: float = 240.0
    max_retries: int = 3

    @classmethod
    def from_env(cls, dotenv: bool = True) -> "LLMConfig":
        if dotenv:
            load_dotenv()
        base_url = _env_str("OPENCODE_URL", _env_str("MULTIREPAIR_BASE_URL", ""))
        api_key = _env_str(
            "OPENCODE_GO_API_KEY",
            _env_str("MULTIREPAIR_API_KEY", _env_str("OPENAI_API_KEY", "")),
        )
        if not base_url:
            raise ValueError("OPENCODE_URL is not configured (see .env.example)")
        if not api_key:
            raise ValueError("OPENCODE_GO_API_KEY is not configured (see .env.example)")
        return cls(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            model=_env_str("MULTIREPAIR_MODEL", _env_str("OPENCODE_MODEL", DEFAULT_MODEL)),
            temperature=_env_float("MULTIREPAIR_TEMPERATURE", 0.0),
            timeout=_env_float("MULTIREPAIR_LLM_TIMEOUT", 240.0),
        )

    def public_dict(self) -> Dict[str, object]:
        return {
            "base_url": self.base_url,
            "model": self.model,
            "temperature": self.temperature,
            "api_key": "***" if self.api_key else "",
        }


@dataclass
class RepairConfig:
    """Budgets shared by the generation engine (paper-faithful defaults)."""

    max_iterations: int = 3
    max_llm_calls: int = 0  # 0 = unlimited
    max_candidates_per_round: int = 0  # 0 = unlimited
    max_negative_examples: int = 8
    max_context_functions: int = 8
    max_context_chars: int = 24000
    max_function_lines: int = 220
    # Official workflow (scenario.iterative_repair -> _preprocess_candidates)
    # keeps at most the two highest-priority failing patches as next-round
    # branches.  0 remains available for an exhaustive (exponential) search.
    max_iteration_seeds: int = 2
    granularities: tuple = ("statement", "expression", "token")
    use_context: bool = True
    llm_max_parse_retries: int = 1
    clang: str = "clang"

    @classmethod
    def from_env(cls, dotenv: bool = True) -> "RepairConfig":
        if dotenv:
            load_dotenv()
        return cls(
            max_iterations=_env_int("MULTIREPAIR_MAX_ITERATIONS", 3),
            max_llm_calls=_env_int("MULTIREPAIR_MAX_LLM_CALLS", 0),
            max_candidates_per_round=_env_int("MULTIREPAIR_MAX_CANDIDATES_PER_ROUND", 0),
            max_negative_examples=_env_int("MULTIREPAIR_MAX_NEGATIVE_EXAMPLES", 8),
            max_context_functions=_env_int("MULTIREPAIR_MAX_CONTEXT_FUNCTIONS", 8),
            max_context_chars=_env_int("MULTIREPAIR_MAX_CONTEXT_CHARS", 24000),
            max_function_lines=_env_int("MULTIREPAIR_MAX_FUNCTION_LINES", 220),
            max_iteration_seeds=_env_int("MULTIREPAIR_MAX_ITERATION_SEEDS", 2),
            clang=_env_str("MULTIREPAIR_CLANG", "clang"),
        )

    def with_ablation(self, component1: str = "Overall", component2: str = "Overall") -> "RepairConfig":
        import dataclasses

        granularities = self.granularities
        use_context = self.use_context
        if component1 == "Remove_Granularity":
            granularities = ("statement",)
        if component2 == "Remove_Context":
            use_context = False
        return dataclasses.replace(self, granularities=granularities, use_context=use_context)
