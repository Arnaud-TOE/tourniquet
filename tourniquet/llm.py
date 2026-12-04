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


NIM_API = "https://integrate.api.nvidia.com/v1/chat/completions"
_TYPES = {"OBJECT": "object", "STRING": "string", "ARRAY": "array", "INTEGER": "integer", "BOOLEAN": "boolean",
          "NUMBER": "number"}


def _env_key(name: str) -> str:
    key = os.environ.get(name, "").strip()
    env = ROOT / ".env"
    if not key and env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            if line.strip().startswith(f"{name}="):
                key = line.split("=", 1)[1].strip().strip('"').strip("'")
    if not key:
        raise LLMError(f"{name} is not set (put it in .env, which git ignores)")
    return key


def json_schema(s: Any) -> Any:
    """Gemini function-declaration schema (OBJECT/STRING/...) -> JSON Schema (object/string/...)."""
    if isinstance(s, dict):
        return {k: (_TYPES.get(v, str(v).lower()) if k == "type" and isinstance(v, str) else json_schema(v))
                for k, v in s.items()}
    if isinstance(s, list):
        return [json_schema(x) for x in s]
    return s


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    text = str(raw or "").strip()
    try:
        out = json.loads(text)
        return out if isinstance(out, dict) else {}
    except ValueError:
        m = re.search(r"\{.*\}", text, re.S)  # some models wrap the JSON in prose or code fences
        if m:
            try:
                out = json.loads(m.group(0))
                return out if isinstance(out, dict) else {}
            except ValueError:
                pass
    return {}


class OpenAICompat:
    """Same interface as ``Gemini`` for an OpenAI-compatible endpoint (NVIDIA NIM by default): Gemini-shaped
    contents and tool declarations in, a Gemini-shaped response out, so the agents run unchanged. Free NIM
    endpoints allow about 40 requests a minute; the key is read from NVIDIA_API_KEY and never logged or cached."""

    def __init__(self, model: str, cache_dir: Path | None = None, url: str = NIM_API, key_env: str = "NVIDIA_API_KEY",
                 min_interval_s: float = 1.6, timeout_s: float = 420.0, retries: int = 7, max_tokens: int = 16384,
                 temperature: float = 0.2) -> None:
        self.model = model
        self.thinking_level: str | None = None
        self.cache_dir = cache_dir
        self.url = url
        self.key_env = key_env
        self.min_interval_s = min_interval_s
        self.retries = retries
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.tool_choice = "required"
        self._last = 0.0
        self._http = httpx.Client(timeout=timeout_s)
        self.calls = 0
        self.cache_hits = 0

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> OpenAICompat:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def messages(system: str, contents: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = [{"role": "system", "content": system}]
        for c in contents:
            parts = c.get("parts") or []
            texts = [p["text"] for p in parts if isinstance(p.get("text"), str) and p["text"]]
            if c.get("role") == "model":
                calls = [p["functionCall"] for p in parts if "functionCall" in p][:1]  # the agent answers the first
                msg: dict[str, Any] = {"role": "assistant", "content": "\n".join(texts) or None}
                if calls:
                    msg["tool_calls"] = [{"id": fc.get("id") or f"call_{i}", "type": "function", "function": {
                        "name": fc.get("name", ""), "arguments": json.dumps(fc.get("args") or {}, ensure_ascii=False)}}
                        for i, fc in enumerate(calls)]
                out.append(msg)
                continue
            for p in parts:
                if "functionResponse" in p:
                    fr = p["functionResponse"]
                    out.append({"role": "tool", "tool_call_id": fr.get("id") or "call_0",
                                "content": json.dumps(fr.get("response"), ensure_ascii=False)})
            if texts:
                out.append({"role": "user", "content": "\n".join(texts)})
        return out

    def generate(self, system: str, contents: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
                 allowed: list[str] | None = None, seed: int = 0) -> dict[str, Any]:
        body: dict[str, Any] = {"model": self.model, "messages": self.messages(system, contents),
                                "temperature": self.temperature, "max_tokens": self.max_tokens}
        if tools:
            use = [t for t in tools if not allowed or t["name"] in allowed]
            body["tools"] = [{"type": "function", "function": {
                "name": t["name"], "description": t.get("description", ""),
                "parameters": json_schema(t.get("parameters") or {})}} for t in use]
            body["tool_choice"] = self.tool_choice
        req_sha = hashlib.sha256(json.dumps({"model": self.model, "body": body}, sort_keys=True,
                                            ensure_ascii=False).encode()).hexdigest()
        cpath = self.cache_dir / f"{req_sha}.json" if self.cache_dir else None
        if cpath and cpath.exists():
            self.cache_hits += 1
            cached: dict[str, Any] = json.loads(cpath.read_text(encoding="utf-8"))["response"]
            return cached
        headers = {"Authorization": f"Bearer {_env_key(self.key_env)}", "Content-Type": "application/json",
                   "Accept": "application/json"}
        last_err = ""
        for attempt in range(self.retries):
            wait = self.min_interval_s - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            try:
                resp = self._http.post(self.url, headers=headers, json=body)
            except httpx.HTTPError as e:
                last_err = type(e).__name__
                print(f"    llm {self.model} attempt {attempt + 1}: {last_err}", file=sys.stderr, flush=True)
                time.sleep(min(60.0, 2.0 * 2 ** attempt))
                continue
            self.calls += 1
            if resp.status_code == 200:
                data = self._gemini_shape(resp.json())
                if cpath:
                    cpath.parent.mkdir(parents=True, exist_ok=True)
                    cpath.write_text(json.dumps({"request_sha256": req_sha, "model_requested": self.model,
                                                 "response": data}, indent=1, ensure_ascii=False), encoding="utf-8")
                return data
            last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            if resp.status_code == 400 and body.get("tool_choice") == "required" and "tool_choice" in resp.text:
                body["tool_choice"] = self.tool_choice = "auto"  # endpoint without forced tool use
                continue
            delay = min(90.0, 4.0 * 2 ** attempt) + random.uniform(0, 2.0)
            print(f"    llm {self.model} attempt {attempt + 1}: HTTP {resp.status_code}, retry in {delay:.0f}s",
                  file=sys.stderr, flush=True)
            if resp.status_code not in RETRY_STATUS:
                break
            time.sleep(delay)
        raise LLMError(f"{self.model}: {last_err} after {self.retries} attempts")

    def _gemini_shape(self, r: dict[str, Any]) -> dict[str, Any]:
        msg = ((r.get("choices") or [{}])[0].get("message")) or {}
        parts: list[dict[str, Any]] = []
        if msg.get("content"):
            parts.append({"text": str(msg["content"])})
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            parts.append({"functionCall": {"name": fn.get("name", ""), "args": _parse_args(fn.get("arguments")),
                                           "id": tc.get("id") or f"call_{len(parts)}"}})
        u = r.get("usage") or {}
        thinking = (u.get("completion_tokens_details") or {}).get("reasoning_tokens")
        return {"candidates": [{"content": {"role": "model", "parts": parts or [{"text": ""}]}}],
                "usageMetadata": {"promptTokenCount": u.get("prompt_tokens"),
                                  "candidatesTokenCount": u.get("completion_tokens"), "thoughtsTokenCount": thinking},
                "modelVersion": r.get("model") or self.model}


Client = Gemini | OpenAICompat


def make_client(model: str, cache_dir: Path | None = None) -> Client:
    """Gemini models go to Google AI Studio; any other model id (vendor/model) to NVIDIA NIM."""
    return Gemini(model, cache_dir=cache_dir) if model.startswith(("gemini", "gemma")) else OpenAICompat(
        model, cache_dir=cache_dir)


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
