# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import sys
from typing import TextIO

from hibp_bulk_checker import __version__
from hibp_bulk_checker.api_client import ApiClientError, HIBPApiClient
from hibp_bulk_checker.checker import BulkChecker
from hibp_bulk_checker.output import format_csv, format_json, format_text
from hibp_bulk_checker.rate_limiter import TokenBucketRateLimiter


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hibp-bulk-checker",
        description=(
            "Bulk-check passwords against Have I Been Pwned's Pwned Passwords API "
            "using k-anonymity. Only the first 5 hex characters of each SHA-1 hash "
            "are sent over the wire."
        ),
    )
    parser.add_argument(
        "--input",
        type=str,
        default=None,
        help="Path to a file with one password (or hash) per line. Reads stdin if omitted.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=8,
        help="Number of concurrent HIBP range requests (default: 8).",
    )
    parser.add_argument(
        "--rps",
        type=float,
        default=10.0,
        help="Client-side rate limit in requests per second (default: 10).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--hash-only",
        action="store_true",
        help="Treat each input line as an uppercase SHA-1 hex digest (40 characters).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"hibp-bulk-checker {__version__} — powered by Abhirup Guha",
    )
    return parser


def read_inputs(input_path: str | None, stdin: TextIO) -> list[str]:
    if input_path is None:
        return [line.strip() for line in stdin if line.strip()]
    with open(input_path, encoding="utf-8") as source:
        return [line.strip() for line in source if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        inputs = read_inputs(args.input, sys.stdin)
    except OSError as error:
        print(f"error: cannot read input: {error}", file=sys.stderr)
        return 2

    if not inputs:
        print("error: no input passwords provided", file=sys.stderr)
        return 2

    try:
        rate_limiter = TokenBucketRateLimiter(rate=args.rps)
        api_client = HIBPApiClient(timeout=args.timeout, rate_limiter=rate_limiter)
        bulk_checker = BulkChecker(api_client=api_client, concurrency=args.concurrency)
        results = bulk_checker.check_inputs(inputs, hash_only=args.hash_only)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except ApiClientError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.output_format == "json":
        print(format_json(results))
    elif args.output_format == "csv":
        print(format_csv(results))
    else:
        print(format_text(results))

    any_error = any(result.error is not None for result in results)
    if any_error:
        return 2

    any_breached = any(result.breach_count > 0 for result in results)
    return 1 if any_breached else 0


if __name__ == "__main__":
    sys.exit(main())
