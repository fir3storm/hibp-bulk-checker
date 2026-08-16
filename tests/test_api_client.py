from __future__ import annotations

from urllib.error import HTTPError, URLError

import pytest

from hibp_bulk_checker import api_client

SAMPLE_RESPONSE = (
    b"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n003D68EB55068C33ACE09247EE4C639306B:3\r\n"
)


class DummyLimiter:
    def __init__(self) -> None:
        self.calls = 0

    def acquire(self) -> None:
        self.calls += 1


class FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        return False

    def read(self) -> bytes:
        return self.payload


def test_get_breach_count_uses_range_api_and_user_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limiter = DummyLimiter()
    captured: dict[str, object] = {}

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse(SAMPLE_RESPONSE)

    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)

    client = api_client.HIBPApiClient(timeout=12, rate_limiter=limiter)

    breach_count = client.get_breach_count("ABCDE", "003D68EB55068C33ACE09247EE4C639306B")

    request = captured["request"]
    assert breach_count == 3
    assert limiter.calls == 1
    assert captured["timeout"] == 12
    assert request.full_url == "https://api.pwnedpasswords.com/range/ABCDE"
    assert request.get_header("User-agent") == "hibp-bulk-checker/0.1.0"


def test_get_breach_count_returns_zero_when_suffix_not_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        api_client.urllib.request,
        "urlopen",
        lambda request, timeout: FakeResponse(SAMPLE_RESPONSE),
    )

    client = api_client.HIBPApiClient()

    assert client.get_breach_count("ABCDE", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") == 0


def test_get_breach_count_retries_429_using_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    responses = iter(
        [
            HTTPError(
                url="https://api.pwnedpasswords.com/range/ABCDE",
                code=429,
                msg="Too Many Requests",
                hdrs={"Retry-After": "7"},
                fp=None,
            ),
            FakeResponse(SAMPLE_RESPONSE),
        ]
    )

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(api_client.time, "sleep", sleeps.append)

    client = api_client.HIBPApiClient()

    breach_count = client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")

    assert breach_count == 1
    assert sleeps == [7.0]


def test_get_breach_count_uses_exponential_backoff_when_retry_after_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    responses = iter(
        [
            HTTPError(
                url="https://api.pwnedpasswords.com/range/ABCDE",
                code=429,
                msg="Too Many Requests",
                hdrs={},
                fp=None,
            ),
            HTTPError(
                url="https://api.pwnedpasswords.com/range/ABCDE",
                code=429,
                msg="Too Many Requests",
                hdrs={},
                fp=None,
            ),
            FakeResponse(SAMPLE_RESPONSE),
        ]
    )

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(api_client.time, "sleep", sleeps.append)

    client = api_client.HIBPApiClient()

    breach_count = client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")

    assert breach_count == 1
    assert sleeps == [2.0, 4.0]


def test_get_breach_count_retries_503_with_exponential_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    responses = iter(
        [
            HTTPError(
                url="https://api.pwnedpasswords.com/range/ABCDE",
                code=503,
                msg="Service Unavailable",
                hdrs={},
                fp=None,
            ),
            FakeResponse(SAMPLE_RESPONSE),
        ]
    )

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(api_client.time, "sleep", sleeps.append)

    client = api_client.HIBPApiClient()

    breach_count = client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")

    assert breach_count == 1
    assert sleeps == [2.0]


def test_get_breach_count_retries_urlerror_with_exponential_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    responses = iter(
        [
            URLError(reason="connection refused"),
            FakeResponse(SAMPLE_RESPONSE),
        ]
    )

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(api_client.time, "sleep", sleeps.append)

    client = api_client.HIBPApiClient()

    breach_count = client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")

    assert breach_count == 1
    assert sleeps == [2.0]


def test_get_breach_count_raises_after_exhausting_urlerror_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        api_client.urllib.request,
        "urlopen",
        lambda request, timeout: (_ for _ in ()).throw(URLError(reason="connection refused")),
    )
    monkeypatch.setattr(api_client.time, "sleep", lambda _: None)

    client = api_client.HIBPApiClient()

    with pytest.raises(api_client.ApiClientError, match="HIBP API request failed"):
        client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")


def test_get_breach_count_raises_on_non_retryable_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        api_client.urllib.request,
        "urlopen",
        lambda request, timeout: (_ for _ in ()).throw(
            HTTPError(
                url="https://api.pwnedpasswords.com/range/ABCDE",
                code=404,
                msg="Not Found",
                hdrs={},
                fp=None,
            )
        ),
    )

    client = api_client.HIBPApiClient()

    with pytest.raises(api_client.ApiClientError, match="HIBP API request failed with status 404"):
        client.get_breach_count("ABCDE", "0018A45C4D1DEF81644B54AB7F969B88D65")
