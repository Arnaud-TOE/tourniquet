"""Minimal Gemini REST client with function calling, retries and a response cache.

The API key is read from the environment or from the git-ignored ``.env`` file. It is sent only in the
``x-goog-api-key`` header and never logged, cached or written to any artifact.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sys
import time
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
API = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODEL = "gemini-3.5-flash-lite"
RETRY_STATUS = {408, 429, 500, 502, 503, 504}


class LLMError(RuntimeError):
    pass


class QuotaExhausted(LLMError):
    """The free tier allows a fixed number of requests per day and model (500 for gemini-3.5-flash-lite)."""


def _api_key() -> str:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    env = ROOT / ".env"
    if not key and env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            if line.strip().startswith("GEMINI_API_KEY="):
                key = line.split("=", 1)[1].strip().strip('"').strip("'")
    if not key:
        raise LLMError("GEMINI_API_KEY is not set (put it in .env, which git ignores)")
    return key


def _retry_delay(resp: httpx.Response, attempt: int) -> float:
    try:
        for d in resp.json().get("error", {}).get("details", []):
            m = re.match(r"^(\d+(?:\.\d+)?)s$", str(d.get("retryDelay", "")))
            if m:
                return float(m.group(1)) + 1.0
    except (ValueError, AttributeError):
        pass
    return min(60.0, 2.0 * 2 ** attempt) + random.uniform(0, 1.5)


class Gemini:
    def __init__(self, model: str = DEFAULT_MODEL, cache_dir: Path | None = None, min_interval_s: float = 4.5,
                 timeout_s: float = 180.0, retries: int = 7, thinking_level: str | None = "high") -> None:
        self.model = model
        self.thinking_level = thinking_level
        self.cache_dir = cache_dir
        self.min_interval_s = min_interval_s
        self.retries = retries
        self._last = 0.0
        self._http = httpx.Client(timeout=timeout_s)
        self.calls = 0
        self.cache_hits = 0

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Gemini:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def generate(self, system: str, contents: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
                 allowed: list[str] | None = None, seed: int = 0) -> dict[str, Any]:
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": contents,
            "generationConfig": {"seed": seed},
        }
        if self.thinking_level:
            body["generationConfig"]["thinkingConfig"] = {"thinkingLevel": self.thinking_level}
        if tools:
            body["tools"] = [{"functionDeclarations": tools}]
            body["toolConfig"] = {"functionCallingConfig": {"mode": "ANY", **({"allowedFunctionNames": allowed}
                                                                              if allowed else {})}}
        req_sha = hashlib.sha256(json.dumps({"model": self.model, "body": body}, sort_keys=True,
                                            ensure_ascii=False).encode()).hexdigest()
        cpath = self.cache_dir / f"{req_sha}.json" if self.cache_dir else None
        if cpath and cpath.exists():
            self.cache_hits += 1
            cached: dict[str, Any] = json.loads(cpath.read_text(encoding="utf-8"))["response"]
            return cached
        url = API.format(model=self.model)
        headers = {"x-goog-api-key": _api_key(), "Content-Type": "application/json"}
        last_err = ""
        for attempt in range(self.retries):
            wait = self.min_interval_s - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            try:
                resp = self._http.post(url, headers=headers, json=body)
            except httpx.HTTPError as e:
                last_err = type(e).__name__
                print(f"    llm {self.model} attempt {attempt + 1}: {last_err}", file=sys.stderr, flush=True)
                time.sleep(min(60.0, 2.0 * 2 ** attempt))
                continue
            self.calls += 1
            if resp.status_code == 200:
                data: dict[str, Any] = resp.json()
                if cpath:
                    cpath.parent.mkdir(parents=True, exist_ok=True)
                    cpath.write_text(json.dumps({"request_sha256": req_sha, "model_requested": self.model,
                                                 "response": data}, indent=1, ensure_ascii=False), encoding="utf-8")
                return data
            last_err = f"HTTP {resp.status_code}"
            delay = _retry_delay(resp, attempt)
            if resp.status_code == 429 and delay > 600:  # daily free-tier quota: waiting would only hang the run
                raise QuotaExhausted(f"{self.model}: daily request quota exhausted (retry in {delay / 3600:.1f} h)")
            print(f"    llm {self.model} attempt {attempt + 1}: {last_err}, retry in {delay:.0f}s",
                  file=sys.stderr, flush=True)
            if resp.status_code not in RETRY_STATUS:
                break
            time.sleep(min(delay, 90.0))
        raise LLMError(f"{self.model}: {last_err} after {self.retries} attempts")


def function_call(resp: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return (model content to append to the conversation, first function call or None)."""
    cands = resp.get("candidates") or []
    if not cands:
        return {"role": "model", "parts": [{"text": ""}]}, None
    content = cands[0].get("content") or {"role": "model", "parts": []}
    content.setdefault("role", "model")
    for part in content.get("parts", []):
        if "functionCall" in part:
            return content, part["functionCall"]
    return content, None


def usage(resp: dict[str, Any]) -> dict[str, Any]:
    u = resp.get("usageMetadata") or {}
    return {"served_model": resp.get("modelVersion"), "prompt_tokens": u.get("promptTokenCount"),
            "output_tokens": u.get("candidatesTokenCount"), "thinking_tokens": u.get("thoughtsTokenCount")}
