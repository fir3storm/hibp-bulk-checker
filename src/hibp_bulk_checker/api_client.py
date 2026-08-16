# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import time
import urllib.request
from dataclasses import dataclass
from urllib.error import HTTPError, URLError

from hibp_bulk_checker.rate_limiter import TokenBucketRateLimiter

BASE_URL = "https://api.pwnedpasswords.com/range"
DEFAULT_USER_AGENT = "hibp-bulk-checker/0.1.0"
MAX_RETRIES = 5
MAX_BACKOFF_SECONDS = 60


class ApiClientError(RuntimeError):
    """Raised when the HIBP API request cannot be completed."""


@dataclass
class HIBPApiClient:
    timeout: float = 10.0
    rate_limiter: TokenBucketRateLimiter | None = None
    user_agent: str = DEFAULT_USER_AGENT

    def get_breach_count(self, prefix: str, suffix: str) -> int:
        for retry_index in range(MAX_RETRIES + 1):
            self._acquire_rate_limit_token()

            request = urllib.request.Request(
                url=f"{BASE_URL}/{prefix}",
                headers={"User-Agent": self.user_agent},
            )

            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return self._extract_breach_count(response.read(), suffix)
            except HTTPError as error:
                if error.code == 429 or error.code >= 500 and retry_index < MAX_RETRIES:
                    time.sleep(self._retry_delay(error, retry_index))
                    continue
                raise ApiClientError(f"HIBP API request failed with status {error.code}") from error
            except URLError as error:
                if retry_index < MAX_RETRIES:
                    time.sleep(self._retry_delay(None, retry_index))
                    continue
                raise ApiClientError(f"HIBP API request failed: {error.reason}") from error

        raise ApiClientError("HIBP API request exhausted retries")

    def _acquire_rate_limit_token(self) -> None:
        if self.rate_limiter is not None:
            self.rate_limiter.acquire()

    def _retry_delay(self, error: HTTPError | None, retry_index: int) -> float:
        if error is not None:
            headers = error.headers or {}
            retry_after = headers.get("Retry-After")
            if retry_after is not None:
                try:
                    return float(retry_after)
                except ValueError:
                    pass

        return min(float(2 ** (retry_index + 1)), float(MAX_BACKOFF_SECONDS))

    @staticmethod
    def _extract_breach_count(payload: bytes, suffix: str) -> int:
        for line in payload.decode("utf-8").splitlines():
            candidate_suffix, _, count = line.partition(":")
            if candidate_suffix == suffix:
                return int(count)

        return 0
