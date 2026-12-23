# Pipeline Guard

Pipeline Guard sits between an Airbyte-protocol source and destination and decides whether a sync may be trusted.
It stops the failures that a green "succeeded" status hides, and it never lets a run spend past its limit.

It is written from scratch, uses only the Python standard library, and contains no Airbyte code. It talks to connectors
through the open Airbyte protocol (JSON lines over standard input and output).

| Problem | What Pipeline Guard does |
| --- | --- |
| A sync succeeds but delivers far too little | Compares each stream with the median of its last 10 good runs and blocks it |
| A surprise bill | Stops before the record, size or monthly cost limit is passed, counting failed runs too |
| A field changes type, vanishes or changes letter case | Checks every record against a contract; quarantines or blocks |
| A failed sync moves the bookmark, so data is skipped for good | Holds checkpoints until the stream passes |
| Personal data lands in the warehouse | Hashes, redacts or drops fields before they leave the source side |
| An AI agent with too much access | Offers an MCP server that can investigate and propose; only a person can approve |
| "Who changed this, and when?" | Keeps an audit log in which each entry depends on the one before |

## Use

Needs Python 3.10 or newer on Linux or macOS.

```bash
pip install ./pipeline-guard
```

```bash
pipeline-guard --policy examples/policy.json run --staged \
  --source "source-faker read --config config.json --catalog catalog.json" \
  --destination "destination-duckdb write --config dest.json --catalog catalog.json" \
  --catalog catalog.json
```

Exit codes: `0` passed, `1` a check failed, `2` bad input, `3` the sync was blocked.

The first good run teaches the contract. To start from the catalog instead, use `contract init --catalog catalog.json`.
When a change is intended, use `contract propose`, `approvals` and `approve`; for one unusual volume, use `override`.

### Choose how to run

- **`--staged`** writes the checked sync to a temporary file and starts the destination only if every stream passes. It
  protects every destination and needs free disk space for one sync. The file is unencrypted and removed at the end.
- **Streaming** (the default) passes records on as they arrive and holds back checkpoints and "complete" signals.
  Records of a blocked run do reach the destination. Some destinations, including this repository's DuckDB one, empty
  the old table before they read any input, so for full-refresh overwrites use `--staged`.

### Keys

- `PIPELINE_GUARD_PRIVACY_KEY` is required to hash fields. Hashing turns a value into text, so use it on text fields.
- `PIPELINE_GUARD_AUDIT_KEY` signs the audit log. Without it, someone who can write the files could rebuild the log.

### AI agents

`pipeline-guard --policy policy.json mcp` serves six tools. None returns record contents. Field and stream names, which
come from the source, are returned. An agent that also has a shell under your account could run `approve` itself, so run
the server under a separate account if that matters.

## Limits

- One machine and one process per connection; state is kept in local files. There is no web interface or scheduler.
- Volume checks start after three good runs. Slow drift within the allowed ratio is not detected.
- Top-level fields are checked; the inside of nested objects is not.
- Cost is an estimate from the prices in your policy, not your vendor's bill.
- Connector log lines pass through unchanged, so a source that logs personal data still leaks it there.

## Develop

```bash
pip install -e './pipeline-guard[dev]' && pytest pipeline-guard
```

A licence has not been chosen for this directory yet.
