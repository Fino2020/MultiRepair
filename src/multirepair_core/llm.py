# -*- coding: utf-8 -*-
"""OpenAI-compatible LLM client and robust response parsing.

Network calls go through the official ``openai`` SDK using the endpoint and key
from ``.env`` (``OPENCODE_URL`` / ``OPENCODE_GO_API_KEY``).  No credentials are
hard-coded anywhere in the source tree.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from .config import LLMConfig


class LLMError(RuntimeError):
    pass


class ResponseParseError(ValueError):
    pass


_FENCE_RE = re.compile(r"```(?:json|c|C|cpp|text)?\s*\n?(.*?)```", re.DOTALL)


def _candidate_json_strings(text: str):
    """Yield plausible JSON object substrings from ``text``."""
    stripped = text.strip()
    yield stripped
    for match in _FENCE_RE.finditer(stripped):
        yield match.group(1).strip()
    decoder = json.JSONDecoder()
    for index, char in enumerate(stripped):
        if char != "{":
            continue
        try:
            _, end = decoder.raw_decode(stripped[index:])
        except ValueError:
            continue
        yield stripped[index:index + end]


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """Extract the first JSON object containing a patched function."""
    if not text:
        return None
    seen = set()
    for candidate in _candidate_json_strings(text):
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            parsed = json.loads(candidate)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            for key in ("function", "patch_function", "patched_function", "code"):
                if isinstance(parsed.get(key), str) and parsed.get(key).strip():
                    return parsed
        # json_repair is optional (requirements lists it) for near-JSON outputs.
        try:
            import json_repair  # type: ignore

            repaired = json_repair.loads(candidate)
            if isinstance(repaired, dict):
                for key in ("function", "patch_function", "patched_function", "code"):
                    if isinstance(repaired.get(key), str) and repaired.get(key).strip():
                        return repaired
        except Exception:
            pass
    return None


def _strip_fences(code: str) -> str:
    code = code.strip()
    match = _FENCE_RE.search(code)
    if match and "{" not in match.group(1)[:1]:
        return match.group(1).strip()
    return code


def parse_function_response(text: str) -> Tuple[str, str]:
    """Return ``(function_source, explanation)`` from an LLM response."""
    if not text or not text.strip():
        raise ResponseParseError("empty LLM response")
    obj = extract_json_object(text)
    if obj is not None:
        code = ""
        for key in ("function", "patch_function", "patched_function", "code"):
            if isinstance(obj.get(key), str) and obj[key].strip():
                code = obj[key]
                break
        explanation = obj.get("explanation") or obj.get("reason") or ""
        if not isinstance(explanation, str):
            explanation = json.dumps(explanation, ensure_ascii=False)
        return _strip_fences(code), explanation.strip()
    # Accept a fenced code block containing a complete C function as a final fallback.
    match = _FENCE_RE.search(text)
    if match and ("(" in match.group(1) and "{" in match.group(1)):
        return match.group(1).strip(), ""
    raise ResponseParseError("response did not contain a JSON object with a 'function' field")


class LLMClient:
    """Thin wrapper around ``openai.OpenAI`` chat completions."""

    def __init__(
        self,
        config: LLMConfig,
        client: Any = None,
        session_id: Optional[str] = None,
        user_agent: Optional[str] = None,
    ):
        self.config = config
        # OpenCode Go routes requests per conversation via this header and asks
        # clients to identify themselves with their own user agent.
        self.session_id = (
            session_id
            or os.environ.get("MULTIREPAIR_SESSION_ID")
            or uuid.uuid4().hex
        )
        self.user_agent = (
            user_agent
            or os.environ.get("MULTIREPAIR_USER_AGENT")
            or "MultiRepair/1.0 (+trace-level-root-cause-guided-repair)"
        )
        if client is not None:
            self._client = client
            return
        try:
            from openai import OpenAI  # type: ignore
        except Exception as exc:  # pragma: no cover
            raise LLMError("openai package is required: %s" % exc) from exc
        self._client = OpenAI(
            base_url=config.base_url,
            api_key=config.api_key,
            timeout=config.timeout,
            max_retries=0,
            default_headers={
                "x-opencode-session": self.session_id,
                "User-Agent": self.user_agent,
            },
        )

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        last_error: Optional[Exception] = None
        for attempt in range(1, max(1, self.config.max_retries) + 1):
            try:
                response = self._client.chat.completions.create(
                    model=self.config.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=self.config.temperature,
                )
                choices = getattr(response, "choices", None) or []
                if not choices:
                    raise LLMError("LLM returned no choices")
                message = choices[0].message
                content = getattr(message, "content", None)
                if content is None:
                    reasoning = getattr(message, "reasoning_content", None)
                    content = reasoning
                if not content or not str(content).strip():
                    raise LLMError("LLM returned empty content")
                return str(content)
            except Exception as exc:  # network/API errors: retry with backoff
                last_error = exc
                if attempt < self.config.max_retries:
                    time.sleep(min(2.0 * attempt, 8.0))
        raise LLMError("LLM request failed after %d attempt(s): %s" % (self.config.max_retries, last_error))

    def generate(self, system_prompt: str, user_prompt: str) -> Tuple[str, str, str]:
        raw = self.complete(system_prompt, user_prompt)
        code, explanation = parse_function_response(raw)
        return code, explanation, raw
