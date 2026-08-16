from __future__ import annotations

import csv
import io
import json

from hibp_bulk_checker.checker import CheckResult
from hibp_bulk_checker.output import format_csv, format_json, format_text


def _make_results() -> list[CheckResult]:
    return [
        CheckResult(
            masked_input="p******d",
            sha1_prefix="5BAA6",
            sha1_suffix="1E4C9B93F3F0682250B6CF8331B7EE68FD8",
            breach_count=10283769,
        ),
        CheckResult(
            masked_input="C********************-j",
            sha1_prefix="B4B9B",
            sha1_suffix="02E6F09A558EE3C8AE8A5E1E2F1C9C8D123",
            breach_count=0,
        ),
    ]


def test_format_text_marks_breached_and_clean() -> None:
    text = format_text(_make_results())

    assert "BREACHED" in text
    assert "10,283,769 occurrences" in text
    assert "clean" in text


def test_format_text_never_includes_plaintext_password() -> None:
    results = [
        CheckResult(
            masked_input="p******d",
            sha1_prefix="5BAA6",
            sha1_suffix="1E4C9B93F3F0682250B6CF8331B7EE68FD8",
            breach_count=1,
        )
    ]

    text = format_text(results)

    assert "password" not in text
    assert "p******d" in text


def test_format_json_is_valid_json_array_with_expected_keys() -> None:
    text = format_json(_make_results())
    payload = json.loads(text)

    assert isinstance(payload, list)
    assert len(payload) == 2
    for entry in payload:
        assert set(entry.keys()) == {
            "masked_input",
            "sha1_prefix",
            "sha1_suffix",
            "breach_count",
        }
        assert isinstance(entry["breach_count"], int)


def test_format_json_never_includes_plaintext_password() -> None:
    text = format_json(_make_results())

    assert "password" not in text.lower()


def test_format_csv_has_header_and_rows() -> None:
    text = format_csv(_make_results())
    reader = csv.DictReader(io.StringIO(text))

    rows = list(reader)
    assert reader.fieldnames == [
        "masked_input",
        "sha1_prefix",
        "sha1_suffix",
        "breach_count",
    ]
    assert len(rows) == 2
    assert rows[0]["masked_input"] == "p******d"
    assert rows[0]["breach_count"] == "10283769"


def test_format_text_error_results() -> None:
    results = [
        CheckResult(
            masked_input="p******d",
            sha1_prefix="5BAA6",
            sha1_suffix="1E4C9B93F3F0682250B6CF8331B7EE68FD8",
            breach_count=0,
            error="HIBP API request failed: connection refused",
        ),
        CheckResult(
            masked_input="h*****2",
            sha1_prefix="F3BBB",
            sha1_suffix="D66A63D4BF1747940578EC3D0103530E21D",
            breach_count=5,
        ),
    ]

    text = format_text(results)

    assert "error: HIBP API request failed: connection refused" in text
    assert "p******d" in text
    assert "BREACHED" in text


def test_format_json_error_results() -> None:
    results = [
        CheckResult(
            masked_input="p******d",
            sha1_prefix="5BAA6",
            sha1_suffix="1E4C9B93F3F0682250B6CF8331B7EE68FD8",
            breach_count=0,
            error="boom",
        ),
    ]

    payload = json.loads(format_json(results))

    assert payload[0]["error"] == "boom"
    assert payload[0]["masked_input"] == "p******d"


def test_format_csv_error_results() -> None:
    results = [
        CheckResult(
            masked_input="p******d",
            sha1_prefix="5BAA6",
            sha1_suffix="1E4C9B93F3F0682250B6CF8331B7EE68FD8",
            breach_count=0,
            error="timeout",
        ),
    ]

    reader = csv.DictReader(io.StringIO(format_csv(results)))
    rows = list(reader)

    assert "error" in reader.fieldnames
    assert rows[0]["error"] == "timeout"
    assert rows[0]["breach_count"] == "0"


def test_format_csv_never_includes_plaintext_password() -> None:
    text = format_csv(_make_results())

    assert "password" not in text
