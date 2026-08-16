# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable

from hibp_bulk_checker.checker import CheckResult


def format_text(results: Iterable[CheckResult]) -> str:
    lines: list[str] = []
    for result in results:
        if result.error is not None:
            lines.append(f"{result.masked_input}  [error: {result.error}]")
        elif result.breach_count > 0:
            status = f"BREACHED ({result.breach_count:,} occurrences)"
            lines.append(f"{result.masked_input}  [{result.sha1_prefix}]  {status}")
        else:
            lines.append(f"{result.masked_input}  [{result.sha1_prefix}]  clean")
    return "\n".join(lines)


def format_json(results: Iterable[CheckResult]) -> str:
    return json.dumps([_as_dict(result) for result in results], indent=2)


def format_csv(results: Iterable[CheckResult]) -> str:
    buffer = io.StringIO()
    fieldnames = ["masked_input", "sha1_prefix", "sha1_suffix", "breach_count"]
    if any(result.error is not None for result in results):
        fieldnames.append("error")

    writer = csv.DictWriter(
        buffer,
        fieldnames=fieldnames,
        lineterminator="\n",
    )
    writer.writeheader()
    for result in results:
        writer.writerow(_as_dict(result))
    return buffer.getvalue().rstrip("\n")


def _as_dict(result: CheckResult) -> dict[str, object]:
    data = {
        "masked_input": result.masked_input,
        "sha1_prefix": result.sha1_prefix,
        "sha1_suffix": result.sha1_suffix,
        "breach_count": result.breach_count,
    }
    if result.error is not None:
        data["error"] = result.error
    return data
