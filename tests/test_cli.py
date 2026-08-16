from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from hibp_bulk_checker import cli
from hibp_bulk_checker.api_client import ApiClientError


@pytest.fixture
def patched_api(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str], int]:
    store: dict[tuple[str, str], int] = {}

    class StubClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def get_breach_count(self, prefix: str, suffix: str) -> int:
            return store.get((prefix, suffix), 0)

    monkeypatch.setattr(cli, "HIBPApiClient", StubClient)
    return store


def test_cli_exits_zero_when_all_clean(
    patched_api: dict[tuple[str, str], int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("rare-unbreached-xyz-42\n"))

    exit_code = cli.main([])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "clean" in captured.out


def test_cli_exits_one_when_any_breach_found(
    patched_api: dict[tuple[str, str], int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    patched_api[("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")] = 12345
    monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))

    exit_code = cli.main([])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "BREACHED" in captured.out


def test_cli_never_echoes_plaintext_password_in_any_format(
    patched_api: dict[tuple[str, str], int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    patched_api[("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")] = 1

    for fmt in ("text", "json", "csv"):
        monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))
        cli.main(["--format", fmt])
        captured = capsys.readouterr()
        assert "password" not in captured.out, f"plaintext leaked in {fmt} output"
        assert "p******d" in captured.out


def test_cli_reads_from_input_file(
    patched_api: dict[tuple[str, str], int],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    input_file = tmp_path / "passwords.txt"
    input_file.write_text("password\nhunter2\n", encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    exit_code = cli.main(["--input", str(input_file), "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert len(payload) == 2
    assert payload[0]["masked_input"] == "p******d"
    assert payload[1]["masked_input"] == "h*****2"


def test_cli_hash_only_mode_accepts_uppercase_sha1(
    patched_api: dict[tuple[str, str], int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    patched_api[("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")] = 7
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"),
    )

    exit_code = cli.main(["--hash-only", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 1
    assert payload[0]["sha1_prefix"] == "5BAA6"
    assert payload[0]["breach_count"] == 7


def test_cli_errors_on_empty_input(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    exit_code = cli.main([])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "no input" in captured.err.lower()


def test_cli_version_flag_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    captured = capsys.readouterr()
    assert excinfo.value.code == 0
    assert "hibp-bulk-checker" in captured.out


def test_cli_exits_two_when_api_client_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    class RaisingClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def get_breach_count(self, prefix: str, suffix: str) -> int:
            raise ApiClientError("connection refused")

    monkeypatch.setattr(cli, "HIBPApiClient", RaisingClient)
    monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))

    exit_code = cli.main([])

    assert exit_code == 2


def test_cli_exits_two_when_any_result_has_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class ErrorClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def get_breach_count(self, prefix: str, suffix: str) -> int:
            raise ApiClientError("boom")

    monkeypatch.setattr(cli, "HIBPApiClient", ErrorClient)
    monkeypatch.setattr("sys.stdin", io.StringIO("a\nb\n"))

    exit_code = cli.main([])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "error" in captured.out.lower() or "boom" in captured.out
