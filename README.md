# SubnetPreflight

A static CI gate for Bittensor subnet repos: catch launch footguns
before a team burns a testnet registration or ships a validator that
can be gamed. Stdlib-only Python (AST), no network, no chain, no
wallet, no key material in the tool itself.

Built for the Bittensor Global Hackathon, Track 2 (Tools and
Infrastructure). Synthetic fixtures only in this repo.

## Quick start

```bash
python3 subnet_preflight.py path/to/subnet_repo
python3 subnet_preflight.py --format text fixtures/clean
bash demo.sh
python3 -m unittest discover -s tests -v
```

Or as a GitHub Action (see `examples/github-workflow.yml`):

```yaml
- uses: your-org/subnet-preflight@v1
  with:
    path: "."
```

## Rule pack v1

| Code | Rule | What it catches |
|---|---|---|
| SP001 | untyped_synapse_field | `Synapse` subclass fields assigned without a type annotation |
| SP002 | missing_blacklist_or_priority_hook | no `blacklist*` hook and/or no `priority*`/`prioritize*` hook defined |
| SP003 | unbounded_reward | `reward*`/`score*` function returns a value with no AST-visible bounds (clamp/clip call, nested `min`+`max` calls, or comparison guards on the returned value; keywords in strings/comments/docstrings do not count) |
| SP004 | weights_not_normalized | `set_weights` weights value has no AST-visible normalization (normalize/softmax call, or divide-by-sum applied to that value; keywords in strings/comments/docstrings do not count) |
| SP005 | dendrite_call_no_timeout | `dendrite.forward`/`query` call whose `timeout=` is missing or not a positive finite number (literal or resolvable constant; `None`, `0`, negative, bool, string and unresolvable names all flag) |
| SP006 | hardcoded_key_material | long hardcoded string (plain, annotated, augmented, concatenated, f-string, tuple/list/dict value, class attribute, call keyword or default) assigned to a hotkey/coldkey/mnemonic/seed-style name; labelled fake/placeholder strings and env-var lookups do not flag |

## Exit-code contract

| Exit | Meaning |
|---|---|
| 0 | pass: zero findings |
| 1 | fail: one or more coded findings |
| 2 | error: a scan target could not be scanned (see error codes) |

Error codes (in the report `errors` list, verdict `error`, exit 2;
never a traceback, never a vacuous pass):

| Error code | Meaning |
|---|---|
| `not_found` | scan target does not exist |
| `no_python_files` | scan target contains zero Python files (empty directory, directory with only non-Python files, or a non-Python file) |
| `non_utf8_input` | a `.py` file is not valid UTF-8 (binary/non-UTF8 input) |
| `unreadable_file` | a `.py` file cannot be read |
| `syntax_error` | a `.py` file does not parse |

## Report format

JSON, schema `subnet-preflight-report/v1`: `verdict`
(pass/fail/error), `summary` (files, findings, errors, codes),
per-file `sha256` + findings, flat sorted `findings`
(code, rule, file, line, detail), and `report_hash` — the SHA-256 of
the canonical JSON of the report without that field. Same input gives
byte-identical output, so a team can pin the report in CI and a judge
can re-run it byte-for-byte.

## Fixtures

`fixtures/clean/` passes with zero findings.
`fixtures/violations/sp00X-*/` each seed exactly one rule violation
and yield exactly that rule's code with exit 1.

## Limitations

Static heuristics, not a proof: normalization/bounds done through
helpers the scanner cannot see may false-positive; dynamic patterns
may false-negative. Treat findings as a preflight checklist gate, not
an audit. Rule pack v2 candidates: synapse schema diffing between
miner/validator, netuid placeholder checks, wallet-path hygiene.
