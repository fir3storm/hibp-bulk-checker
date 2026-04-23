# hibp-bulk-checker

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/fir3storm/hibp-bulk-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/hibp-bulk-checker/actions/workflows/ci.yml)

Bulk-check passwords against Have I Been Pwned's [Pwned Passwords](https://haveibeenpwned.com/Passwords)
API using the k-anonymity model — only the first 5 hex characters of each SHA-1
hash leave your machine. Stdlib-only Python CLI.

## What it does

Given a file or stdin stream of passwords (or pre-computed SHA-1 hashes), it:

1. Computes the uppercase SHA-1 hex of each input (or validates it, in `--hash-only` mode).
2. Splits the digest into a 5-character prefix and a 35-character suffix.
3. Fetches the breach corpus for that prefix from `api.pwnedpasswords.com/range/{prefix}`.
4. Matches the suffix locally and reports how many times that password appears in
   known breaches.

Plaintext passwords are **never** printed to stdout/stderr in any output format —
only a masked form (first + `*` × middle + last) is shown.

## Install

From a clone of this repo:

```bash
pip install .
```

Or editable, for development:

```bash
pip install -e ".[dev]"
```

## Usage

Check a list of passwords from a file:

```bash
$ hibp-bulk-checker --input passwords.txt
p******d  [5BAA6]  BREACHED (10,283,769 occurrences)
h*****2  [F3BBB]  BREACHED (32,551 occurrences)
n********e  [7E8C4]  clean
```

Pipe from stdin and emit JSON for downstream processing:

```bash
$ printf "password\nhunter2\nCorrectHorseBatteryStaple!\n" | hibp-bulk-checker --format json
[
  {
    "masked_input": "p******d",
    "sha1_prefix": "5BAA6",
    "sha1_suffix": "1E4C9B93F3F0682250B6CF8331B7EE68FD8",
    "breach_count": 10283769
  },
  {
    "masked_input": "h*****2",
    "sha1_prefix": "F3BBB",
    "sha1_suffix": "D66A63D4BF1747940578EC3D0103530E21D",
    "breach_count": 32551
  },
  {
    "masked_input": "C************************!",
    "sha1_prefix": "72BF7",
    "sha1_suffix": "7147CC9DD7C73E15E8EB0B2A1E8E87C0C4B",
    "breach_count": 0
  }
]
```

Check pre-computed hashes (useful for comparing a local password dump without
feeding plaintext back through stdin):

```bash
$ printf "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n" | hibp-bulk-checker --hash-only --format csv
masked_input,sha1_prefix,sha1_suffix,breach_count
5**************************************8,5BAA6,1E4C9B93F3F0682250B6CF8331B7EE68FD8,10283769
```

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--input PATH` | stdin | File with one password (or hash) per line. |
| `--format {text,json,csv}` | `text` | Output format. |
| `--concurrency N` | `8` | Number of concurrent HIBP range requests. |
| `--rps N` | `10` | Client-side rate limit (requests per second). |
| `--timeout SECS` | `10` | HTTP request timeout. |
| `--hash-only` | off | Treat inputs as uppercase SHA-1 hex (40 chars). |
| `--version` | — | Print version and exit. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Ran successfully; no password was found in breaches. |
| `1` | Ran successfully; at least one password was found in breaches. |
| `2` | Fatal error (bad input, invalid hash, network, etc.). |

## Privacy

This tool uses the HIBP Pwned Passwords k-anonymity endpoint. For each password
it sends **only the first 5 hex characters** of the SHA-1 hash — roughly one in
a million candidate hashes share that prefix, so the server cannot identify
which password you checked. The full hash and the plaintext password never
leave your machine.

Output masks the input as `first + stars + last`. Plaintext passwords do not
appear in text/json/csv output. The only place a full hash is exposed in output
is the `sha1_prefix` + `sha1_suffix` fields — which is already derivable from
the input and is needed for auditability.

## Limitations

- **Passwords only.** This tool does not check email-address breach status; the
  HIBP email-breach API requires a paid subscription and is out of scope for
  this project.
- Respects `Retry-After` on HTTP 429; falls back to exponential backoff (2s,
  4s, 8s, 16s, 32s, capped at 60s) up to 5 retries per request.
- Large inputs: at `--rps 10` and default `--concurrency 8`, checking 10,000
  passwords takes at least ~17 minutes of wall time.

## Responsible use

Run this only against password lists you legitimately control — e.g., your own
credentials, your organization's leaked-credentials audits with written
authorization, or CTF exercises. Bulk-probing another party's passwords is
unethical regardless of technical legality.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
