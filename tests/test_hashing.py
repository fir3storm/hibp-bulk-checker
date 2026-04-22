from __future__ import annotations

import pytest

from hibp_bulk_checker.hashing import sha1_hex, split_sha1, validate_sha1_hex


def test_sha1_hex_returns_uppercase_digest() -> None:
    assert sha1_hex("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_split_sha1_returns_prefix_and_suffix() -> None:
    digest = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"

    assert split_sha1(digest) == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")


def test_validate_sha1_hex_accepts_uppercase_hash() -> None:
    digest = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"

    assert validate_sha1_hex(digest) == digest


@pytest.mark.parametrize(
    "digest",
    [
        "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
        "XYZ",
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD",
    ],
)
def test_validate_sha1_hex_rejects_invalid_hashes(digest: str) -> None:
    with pytest.raises(ValueError):
        validate_sha1_hex(digest)
