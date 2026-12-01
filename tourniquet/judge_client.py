"""Client for the Go judge: a long-lived subprocess speaking JSON lines over stdin/stdout.

The judge is the only component allowed to decide whether a request is blocked.
"""

from __future__ import annotations

import itertools
import json
import os
import platform
import queue
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import HttpRequest, JudgeResult

REPO_ROOT = Path(__file__).resolve().parent.parent


class JudgeError(RuntimeError):
    pass


@dataclass(frozen=True)
class Profile:
    crs: bool = True
    pl: int = 1
    rules: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"crs": self.crs, "pl": self.pl, "rules": self.rules}


def default_binary() -> Path:
    env = os.environ.get("TOURNIQUET_JUDGE")
    if env:
        return Path(env)
    name = "judge.exe" if platform.system() == "Windows" else "judge"
    return REPO_ROOT / "judge" / "bin" / name


class Judge:
    """Context manager around the judge subprocess."""

    def __init__(self, binary: Path | None = None, timeout_s: float = 60.0) -> None:
        self.binary = binary or default_binary()
        self.timeout_s = timeout_s
        self._ids = itertools.count(1)
        self._proc: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str] = queue.Queue()
        self._lock = threading.Lock()

    def __enter__(self) -> Judge:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        if not self.binary.exists():
            raise JudgeError(f"judge binary not found at {self.binary} (run `make judge`)")
        self._proc = subprocess.Popen(
            [str(self.binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        threading.Thread(target=self._pump, daemon=True).start()
        if not self._call({"op": "ping"}).get("ok"):
            raise JudgeError("judge did not answer ping")

    def _pump(self) -> None:
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            self._lines.put(line)

    def close(self) -> None:
        if self._proc:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self._proc.kill()
            self._proc = None

    def _call(self, cmd: dict[str, Any]) -> dict[str, Any]:
        if not self._proc or not self._proc.stdin:
            raise JudgeError("judge not started")
        with self._lock:
            cmd = {"id": str(next(self._ids)), **cmd}
            self._proc.stdin.write(json.dumps(cmd) + "\n")
            self._proc.stdin.flush()
            try:
                line = self._lines.get(timeout=self.timeout_s)
            except queue.Empty as e:
                raise JudgeError(f"judge timed out after {self.timeout_s}s on op={cmd['op']}") from e
        reply: dict[str, Any] = json.loads(line)
        if reply.get("id") != cmd["id"]:
            raise JudgeError(f"judge reply id mismatch: {reply.get('id')} != {cmd['id']}")
        return reply

    def versions(self) -> dict[str, str]:
        return dict(self._call({"op": "version"}).get("versions") or {})

    def compile(self, rules: str, crs: bool = False, pl: int = 1) -> str | None:
        """Return None when the rules compile, else the compiler error."""
        reply = self._call({"op": "compile", "profile": Profile(crs, pl, rules).as_dict()})
        return None if reply.get("ok") else str(reply.get("error") or "unknown compile error")

    def evaluate(self, requests: list[HttpRequest], profile: Profile) -> list[JudgeResult]:
        reply = self._call(
            {
                "op": "eval",
                "profile": profile.as_dict(),
                "requests": [r.model_dump() for r in requests],
            }
        )
        if not reply.get("ok"):
            raise JudgeError(str(reply.get("error")))
        return [JudgeResult(**r) for r in reply.get("results") or []]

    def bench(self, requests: list[HttpRequest], profile: Profile, min_ms: int = 20) -> list[float]:
        """Mean latency (µs) per request, each request repeated until min_ms elapsed (clock-resolution safe)."""
        reply = self._call({"op": "bench", "profile": profile.as_dict(), "min_ms": min_ms,
                            "requests": [r.model_dump() for r in requests]})
        if not reply.get("ok"):
            raise JudgeError(str(reply.get("error")))
        return [float(x) for x in reply.get("mean_us") or []]
