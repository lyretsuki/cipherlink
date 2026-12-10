"""Nonce + Timestamp anti-replay guard."""

from __future__ import annotations

import time
from typing import Dict, Tuple


class ReplayGuard:
    """Tracks seen nonces within a bounded time window to block packet replay attacks."""

    def __init__(self, max_skew_seconds: int = 300) -> None:
        self.max_skew_seconds = max_skew_seconds
        self._seen: Dict[str, int] = {}

    def _prune(self, now: int) -> None:
        cutoff = now - (self.max_skew_seconds * 2)
        expired = [nonce for nonce, ts in self._seen.items() if ts < cutoff]
        for nonce in expired:
            del self._seen[nonce]

    def check_and_record(self, nonce: str, timestamp: int, enabled: bool = True) -> Tuple[bool, str]:
        if not enabled:
            return True, "ReplayGuard disabled (vulnerable to replay)."

        now = int(time.time())
        self._prune(now)

        if abs(now - timestamp) > self.max_skew_seconds:
            return (
                False,
                f"Timestamp drift ({abs(now - timestamp)}s) exceeds {self.max_skew_seconds}s window.",
            )

        if nonce in self._seen:
            return False, f"Duplicate nonce '{nonce[:12]}...' detected — replay attack blocked."

        self._seen[nonce] = timestamp
        return True, "Fresh nonce & valid timestamp."

    def reset(self) -> None:
        self._seen.clear()
