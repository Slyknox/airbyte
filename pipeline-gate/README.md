# pipeline-gate

A sync can report success and still leave you with an empty table, a column of nulls, or missing rows. `pipeline-gate` sits
between an Airbyte source and destination and holds each checkpoint until the records behind it have been checked.

**The guarantee:** a checkpoint is forwarded only after every record behind it has been forwarded or written to quarantine on
disk. A checkpoint that fails is withheld, so the source reads that data again next time and nothing is skipped.

It is original code with no dependencies. It speaks the Airbyte protocol over stdin and stdout and contains no Airbyte code.

## Use it

Put it in front of any destination. Every command except `write` is passed through untouched.

```bash
source-faker read --config source.json --catalog catalog.json \
  | pipeline-gate wrap --state-dir ./gate/faker --hold-run -- \
    destination-duckdb write --config destination.json --catalog catalog.json
```

`--hold-run` does not start the destination until the whole sync has passed. Use it for overwrite syncs: some destinations drop the
old table as soon as they start. Without it, data flows checkpoint by checkpoint. `pipeline-gate filter` does the same job as a
plain stdin-to-stdout filter.

Use one `--state-dir` per connection.

| Exit code | Meaning |
| --- | --- |
| 0 | Passed. Some records may be in quarantine. |
| 2 | Bad arguments, catalog or contract. Nothing was sent. |
| 3 | Blocked. At least one checkpoint was withheld. |
| 4 | The destination failed. |

## What it checks

| Check | Result | Needs history |
| --- | --- | --- |
| Record breaks the catalog schema or a contract rule, or has a null primary key | Quarantine | No |
| Too many invalid records behind one checkpoint (over 5%) | Block | No |
| Source says it sent a different number of records than arrived | Block | No |
| Message is damaged JSON | Block every stream | No |
| Field is not in the catalog, so destinations would drop it | Warn (configurable) | No |
| Field that is normally populated goes empty, with a guess at what it was renamed to | Block | 3 runs |
| Far fewer records than usual | Block for overwrite, warn otherwise | 5 runs |

Limits come from each stream's own history, and blocked runs are never learned from. One blocked stream does not stop the others,
unless they share a global checkpoint.

## Contract

Optional. Without one, the catalog and the defaults apply. A misspelt setting, stream or field stops the gate from starting.

```json
{
  "version": 1,
  "policy": {"max_invalid_rate": 0.02, "on_unknown_field": "warn"},
  "streams": {
    "public.orders": {
      "policy": {"on_volume_drop": "block"},
      "rules": {"amount": {"not_null": true, "min": 0}, "currency": {"enum": ["USD", "EUR"]}}
    }
  }
}
```

Settings: `max_invalid_rate`, `min_records`, `max_fill_drop`, `on_unknown_field` (`ignore`, `warn`, `quarantine`, `block`),
`on_volume_drop` (`auto`, `ignore`, `warn`, `block`) and `check_formats`. Rules: `not_null`, `min`, `max`, `enum`, `pattern`.

## Operate it

| Command | Purpose |
| --- | --- |
| `report` | Totals and the latest run, including whether the source, gate or destination was the bottleneck |
| `replay --commit` | Print quarantined records that pass the current contract, and remove them from quarantine |
| `reconcile --counts counts.json` | Compare delivered records with rows that landed, to catch loss inside the destination |
| `accept --stream S --field F --reason R` | Record that a flagged change is legitimate, and relearn |
| `verify` | Check that no receipt has been edited or removed from the middle of the log |

Receipts never contain record values. `quarantine.jsonl` contains whole records, so protect it like the source data.

## Evidence

`python -m pytest` runs the unit tests. `evidence/run_e2e.py` runs the real `source-faker` and `destination-duckdb` connectors with
and without the gate. After five good syncs of 2,000 users, each fault is injected into both:

| Fault | Without gate: exit code, rows | With gate: exit code, rows |
| --- | --- | --- |
| None | 0, 2,000 | 0, 2,000 |
| `email` renamed upstream | 0, 2,000 with every email missing | 3, previous 2,000 intact |
| Source returns no users | 0, table emptied | 3, previous 2,000 intact |
| 300 records lost in transit | 0, 1,700 | 3, previous 2,000 intact |
| 1% of records mistyped | 0, 2,000 including the bad ones | 0, 1,980 and 20 in quarantine |

"Without gate" means the two connectors piped together, not the full Airbyte platform, which has checks of its own.
`evidence/bench.py` measures about 76,000 records per second (34 MB/s) on one core with 20-field records.

## Limits

- Not tested inside the Airbyte platform, in a container image, or with any connectors besides the two above.
- `reconcile` needs row counts that you query yourself.
- The receipt log detects edits, not removal of the newest entries or a full rewrite by someone with write access.
- Quarantine is not deduplicated. If a run fails after quarantining records, the next run can quarantine them again.
- Duplicate keys and hard deletes in the source are not detected.
- Linux and macOS only (it uses `flock`).
