# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Protocol

from hibp_bulk_checker.api_client import ApiClientError
from hibp_bulk_checker.hashing import sha1_hex, split_sha1, validate_sha1_hex


def mask_input(text: str) -> str:
    if len(text) < 2:
        return "*" * len(text)
    return text[0] + "*" * (len(text) - 2) + text[-1]


@dataclass(frozen=True)
class CheckResult:
    masked_input: str
    sha1_prefix: str = ""
    sha1_suffix: str = ""
    breach_count: int = 0
    error: str | None = None


class ApiClient(Protocol):
    def get_breach_count(self, prefix: str, suffix: str) -> int: ...


@dataclass
class BulkChecker:
    api_client: ApiClient
    concurrency: int = 8

    def check_inputs(self, inputs: list[str], hash_only: bool = False) -> list[CheckResult]:
        def check_one(value: str) -> CheckResult:
            try:
                digest = validate_sha1_hex(value) if hash_only else sha1_hex(value)
                prefix, suffix = split_sha1(digest)
                breach_count = self.api_client.get_breach_count(prefix, suffix)
                return CheckResult(
                    masked_input=mask_input(value),
                    sha1_prefix=prefix,
                    sha1_suffix=suffix,
                    breach_count=breach_count,
                )
            except (ValueError, ApiClientError) as error:
                return CheckResult(
                    masked_input=mask_input(value),
                    error=str(error),
                )

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            futures = [executor.submit(check_one, value) for value in inputs]
            return [future.result() for future in futures]
