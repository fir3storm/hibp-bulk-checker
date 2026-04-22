# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class TokenBucketRateLimiter:
    rate: float
    capacity: float | None = None
    _lock: threading.Lock = field(init=False, repr=False)
    _tokens: float = field(init=False, repr=False)
    _updated_at: float = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.rate <= 0:
            raise ValueError("rate must be greater than zero")

        if self.capacity is None:
            self.capacity = self.rate

        if self.capacity <= 0:
            raise ValueError("capacity must be greater than zero")

        self._lock = threading.Lock()
        self._tokens = float(self.capacity)
        self._updated_at = time.monotonic()

    def acquire(self, tokens: float = 1.0) -> None:
        if tokens <= 0:
            raise ValueError("tokens must be greater than zero")

        if tokens > self.capacity:
            raise ValueError("tokens cannot exceed bucket capacity")

        while True:
            with self._lock:
                now = time.monotonic()
                self._refill(now)

                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return

                delay = (tokens - self._tokens) / self.rate

            time.sleep(delay)

    def _refill(self, now: float) -> None:
        elapsed = now - self._updated_at
        if elapsed <= 0:
            return

        self._tokens = min(float(self.capacity), self._tokens + elapsed * self.rate)
        self._updated_at = now
