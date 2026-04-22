from __future__ import annotations

import pytest

from hibp_bulk_checker import rate_limiter


class FakeClock:
    def __init__(self) -> None:
        self.current = 100.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.current

    def sleep(self, duration: float) -> None:
        self.sleeps.append(duration)
        self.current += duration


def test_token_bucket_rejects_non_positive_rates() -> None:
    with pytest.raises(ValueError):
        rate_limiter.TokenBucketRateLimiter(rate=0)


def test_token_bucket_allows_burst_up_to_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(rate_limiter.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(rate_limiter.time, "sleep", clock.sleep)

    limiter = rate_limiter.TokenBucketRateLimiter(rate=4)

    limiter.acquire()
    limiter.acquire()
    limiter.acquire()
    limiter.acquire()

    assert clock.sleeps == []


def test_token_bucket_waits_for_refill(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(rate_limiter.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(rate_limiter.time, "sleep", clock.sleep)

    limiter = rate_limiter.TokenBucketRateLimiter(rate=2, capacity=2)

    limiter.acquire()
    limiter.acquire()
    limiter.acquire()

    assert clock.sleeps == [0.5]
