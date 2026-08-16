# AGENTS.md — hibp-bulk-checker

## What this is
Python 3.11+ stdlib-only CLI that bulk-checks passwords against HIBP Pwned Passwords via k-anonymity. Only the first 5 hex chars of each SHA-1 leave the machine.

## Layout
- `src/hibp_bulk_checker/` — package source
- `tests/` — pytest suite
- `pyproject.toml` — build, lint, test config

## Dev setup
```bash
pip install -e ".[dev]"
```

## Commands
- **Lint/format:** `ruff check .` / `ruff format .` (line-length=100, select `E F W I UP B SIM`)
- **Test:** `pytest` (root `pyproject.toml` sets `testpaths=["tests"]`; `conftest.py` injects `src/` into `sys.path`)
- **Run CLI:** `hibp-bulk-checker` or `python -m hibp_bulk_checker`

## Testing quirk
Tests monkeypatch `cli.HIBPApiClient` with a `StubClient`. No real HTTP calls occur in tests. If you touch the API client, update or verify the stub in `tests/test_cli.py`.

## Output / privacy invariant
Plaintext passwords are never emitted in any output format. Masking is `first + '*' × (len-2) + last`. Enforced in `checker.mask_input` and verified in `test_cli.py`. Do not add logging or debug prints that include raw inputs.

## Architecture
- `cli.py` — argparse, stdin/file input, exit codes (0=clean, 1=breached, 2=fatal)
- `checker.py` — `BulkChecker` runs `ThreadPoolExecutor` against an `ApiClient` protocol
- `api_client.py` — stdlib `urllib` only; respects HIBP `Retry-After`, exponential backoff up to 60s, 5 retries max
- `rate_limiter.py` — thread-safe token bucket; acquired per-request
- `hashing.py` — SHA-1 hex uppercase; `--hash-only` mode validates 40-char uppercase hex

## Constraints
- No third-party runtime deps; stdlib-only
- `requires-python = ">=3.11"`; do not backport
- Exit codes are part of the CLI contract; preserve them
