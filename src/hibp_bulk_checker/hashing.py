# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import string

SHA1_HEX_LENGTH = 40
SHA1_PREFIX_LENGTH = 5
SHA1_SUFFIX_LENGTH = SHA1_HEX_LENGTH - SHA1_PREFIX_LENGTH
UPPERCASE_HEX_DIGITS = set(string.digits + "ABCDEF")


def sha1_hex(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest().upper()


def split_sha1(digest: str) -> tuple[str, str]:
    validated_digest = validate_sha1_hex(digest)
    return (
        validated_digest[:SHA1_PREFIX_LENGTH],
        validated_digest[SHA1_PREFIX_LENGTH:],
    )


def validate_sha1_hex(digest: str) -> str:
    if len(digest) != SHA1_HEX_LENGTH:
        raise ValueError("hash-only input must be a 40-character uppercase SHA-1 hex digest")

    if any(character not in UPPERCASE_HEX_DIGITS for character in digest):
        raise ValueError("hash-only input must be a 40-character uppercase SHA-1 hex digest")

    return digest
