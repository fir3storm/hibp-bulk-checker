from __future__ import annotations

from concurrent.futures import Future

import pytest

from hibp_bulk_checker import checker
from hibp_bulk_checker.api_client import ApiClientError


class FakeApiClient:
    def __init__(self, counts: dict[tuple[str, str], int]) -> None:
        self.counts = counts
        self.calls: list[tuple[str, str]] = []

    def get_breach_count(self, prefix: str, suffix: str) -> int:
        self.calls.append((prefix, suffix))
        return self.counts.get((prefix, suffix), 0)


class FakeExecutor:
    def __init__(self, max_workers: int) -> None:
        self.max_workers = max_workers

    def __enter__(self) -> FakeExecutor:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        return False

    def submit(self, fn: object, *args: object, **kwargs: object) -> Future[object]:
        future: Future[object] = Future()
        future.set_result(fn(*args, **kwargs))
        return future


def test_mask_input_obscures_plaintext_values() -> None:
    assert checker.mask_input("password") == "p******d"
    assert checker.mask_input("x") == "*"
    assert checker.mask_input("") == ""


def test_bulk_checker_hashes_passwords_and_preserves_order() -> None:
    password_digest = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    hunter2_digest = "F3BBBD66A63D4BF1747940578EC3D0103530E21D"
    api = FakeApiClient(
        {
            ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"): 3,
            ("F3BBB", "D66A63D4BF1747940578EC3D0103530E21D"): 0,
        }
    )
    bulk_checker = checker.BulkChecker(api_client=api, concurrency=2)

    results = bulk_checker.check_inputs(["password", "hunter2"])

    assert [result.masked_input for result in results] == ["p******d", "h*****2"]
    assert [result.breach_count for result in results] == [3, 0]
    assert [result.sha1_prefix + result.sha1_suffix for result in results] == [
        password_digest,
        hunter2_digest,
    ]


def test_bulk_checker_supports_hash_only_inputs() -> None:
    digest = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    api = FakeApiClient({("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"): 42})
    bulk_checker = checker.BulkChecker(api_client=api)

    results = bulk_checker.check_inputs([digest], hash_only=True)

    assert results[0].masked_input == "5**************************************8"
    assert results[0].breach_count == 42


def test_bulk_checker_uses_configured_thread_pool_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, int] = {}
    api = FakeApiClient({})

    def fake_executor(max_workers: int) -> FakeExecutor:
        captured["max_workers"] = max_workers
        return FakeExecutor(max_workers=max_workers)

    monkeypatch.setattr(checker, "ThreadPoolExecutor", fake_executor)

    bulk_checker = checker.BulkChecker(api_client=api, concurrency=3)

    bulk_checker.check_inputs(["password"])

    assert captured["max_workers"] == 3


def test_bulk_checker_continues_when_one_item_raises() -> None:
    class FailingApiClient:
        def get_breach_count(self, prefix: str, suffix: str) -> int:
            raise ApiClientError("transient failure")

    bulk_checker = checker.BulkChecker(api_client=FailingApiClient(), concurrency=1)

    results = bulk_checker.check_inputs(["a", "b", "c"])

    assert len(results) == 3
    assert all(result.error == "transient failure" for result in results)
    assert all(result.breach_count == 0 for result in results)
    assert all(result.masked_input == "*" for result in results)


def test_bulk_checker_mixed_success_and_failure() -> None:
    class MixedApiClient:
        def __init__(self) -> None:
            self.calls = 0

        def get_breach_count(self, prefix: str, suffix: str) -> int:
            self.calls += 1
            if self.calls == 2:
                raise ApiClientError("boom")
            return 0

    bulk_checker = checker.BulkChecker(api_client=MixedApiClient(), concurrency=1)

    results = bulk_checker.check_inputs(["x", "y", "z"])

    assert results[0].error is None
    assert results[0].breach_count == 0
    assert results[1].error == "boom"
    assert results[1].breach_count == 0
    assert results[2].error is None
    assert results[2].breach_count == 0


def test_bulk_checker_reports_invalid_hash_only_input() -> None:
    api = FakeApiClient({})
    bulk_checker = checker.BulkChecker(api_client=api, concurrency=1)

    results = bulk_checker.check_inputs(["not-a-valid-hash!"], hash_only=True)

    assert len(results) == 1
    assert results[0].error is not None
    assert "40-character" in results[0].error
    assert results[0].breach_count == 0
