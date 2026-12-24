# pipeline-gate

A sync can report success and still leave you with an empty table, a column of nulls, or missing rows. `pipeline-gate` sits
between an Airbyte source and destination and holds each checkpoint until the records behind it have been checked.

**The guarantee:** a checkpoint is forwarded only after every record behind it has been forwarded or written to quarantine on
disk. A checkpoint that fails is withheld, so the source reads that data again next time and nothing is skipped.

It is original code with two dependencies: PyNaCl for encryption and PyYAML for importing contracts. It speaks the Airbyte protocol over stdin and stdout and contains no Airbyte code.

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

### Try it without risk: observe mode

With `--observe`, or `PIPELINE_GATE_MODE=observe` inside Airbyte, everything is delivered as it came and nothing is held back. The gate
only learns, and reports what it would have blocked, in the log, alerts and console. `pipeline-gate report` then shows how often each
check would have stopped a sync, and how often a person said that the data was right after all. Use it to see your own false alarm rate
before you let the gate stop anything. A contract with `"mode": "enforce"` or `"mode": "observe"` decides for one connection.

| Exit code | Meaning |
| --- | --- |
| 0 | Passed. Some records may be in quarantine. |
| 2 | Bad arguments, catalog or contract. Nothing was sent. |
| 3 | Blocked. At least one checkpoint was withheld. |
| 4 | The destination failed. |

## Use it inside Airbyte

Build a gated version of the destination image you already use. Keep its name and change only the tag.

```bash
docker build --build-arg DESTINATION_IMAGE=airbyte/destination-postgres:3.0.24 -t airbyte/destination-postgres:3.0.24-gated .
```

1. Make the image available to your cluster under that name, for example through the private registry that Airbyte pulls from.
2. Give connectors a disk that outlives a sync. In the Airbyte Helm values set `global.jobs.kube.localVolume.enabled: true`, and create
   a claim named `airbyte-local-pvc` in Airbyte's namespace.
3. In Airbyte's settings, change the version of the built-in destination to the new tag. This gates every connection to that kind of
   destination.
4. Pin that version, so that Airbyte cannot swap the plain image back in. Repeat this for each workspace.

```bash
AIRBYTE=http://localhost:8001/api/v1
WORKSPACE=your-workspace-id
DESTINATION=25c5221d-dce2-4163-ade9-739ef790f503  # Postgres; the definition ID of your kind of destination
TAG=3.0.24-gated
VERSION=$(curl -s "$AIRBYTE/actor_definition_versions/resolve" -H 'Content-Type: application/json' \
  -d "{\"actorDefinitionId\": \"$DESTINATION\", \"actorType\": \"destination\", \"dockerImageTag\": \"$TAG\"}" | jq -r .versionId)
curl -s "$AIRBYTE/scoped_configuration/create" -H 'Content-Type: application/json' -d "{
  \"config_key\": \"connector_version\", \"value\": \"$VERSION\", \"description\": \"Pipeline Gate\",
  \"resource_type\": \"actor_definition\", \"resource_id\": \"$DESTINATION\",
  \"scope_type\": \"workspace\", \"scope_id\": \"$WORKSPACE\",
  \"origin_type\": \"user\", \"origin\": \"00000000-0000-0000-0000-000000000000\"}"
```

If login is on, add an `Authorization: Bearer` header to both calls. A pinned destination gets no connector updates: to update, build a
gated image from the newer version, then repeat steps 1 to 4 after deleting the old pin.

To remove the gate, delete the pin, then change the version in Airbyte's settings back to the plain tag. The next sync runs without it.
History and quarantine stay on the volume, so the gate continues where it left off if you put it back.

```bash
for ID in $(curl -s "$AIRBYTE/scoped_configuration/list" -H 'Content-Type: application/json' -d '{"config_key": "connector_version"}' \
  | jq -r --arg d "$DESTINATION" --arg w "$WORKSPACE" \
    '.scopedConfigurations[] | select(.resource_id == $d and .scope_id == $w and .description == "Pipeline Gate") | .id'); do
  curl -s "$AIRBYTE/scoped_configuration/delete" -H 'Content-Type: application/json' -d "{\"scopedConfigurationId\": \"$ID\"}"
done
```

Without the pin, Airbyte's updater removes the gate without a warning if it runs before the first destination of that kind exists.

**Do not add the image as a custom destination.** Airbyte sends custom destinations neither generation IDs nor the message that a
stream is complete. Current destinations such as Postgres do not start without the first, and without the second they never replace
the table on an overwrite sync. This is true of the plain image as well.

When a sync is blocked, Airbyte shows it as failed with the reason. It retries only when a second attempt can help, which is when
records were lost or damaged on the way. Overwrite syncs are held until everything has passed, so the old table stays as it was.

Without step 2 the gate still runs, but remembers nothing: the checks that need history are off, and one invalid record blocks its
stream because there is nowhere safe to put it.

These environment variables are all optional. Set them with `ENV` in an image built on the gated one:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PIPELINE_GATE_MODE` | `enforce` | `observe` delivers everything and only reports. A connection's contract wins over it. |
| `PIPELINE_GATE_HOLD_RUN` | `auto` | `auto` holds overwrite syncs. `always` and `never` also work. |
| `PIPELINE_GATE_STATE_ROOT` | `/local/pipeline-gate` | Where history, quarantine and receipts are kept, one directory per connection |
| `PIPELINE_GATE_CONTRACT` | `contract.json` in the connection's directory | Contract to apply |
| `PIPELINE_GATE_CONNECTION` | Derived | Name of the connection's directory |
| `PIPELINE_GATE_ALERTS` | `/local/pipeline-gate/alerts.json` | Where to send alerts |

Airbyte does not tell most destinations which connection they serve. The gate therefore recognises a connection by the destination's
settings, leaving out credentials, and its set of streams. Adding or removing a stream starts a new history.

## Get alerts in Slack, by email and through a webhook

Airbyte can tell you that a sync failed. It cannot tell you that a sync passed with records in quarantine, and self-managed Airbyte
sends no email. To hear about both, write an `alerts.json`. Use any of `slack`, `email` and `webhook`:

```json
{
  "slack": {"webhook_url": "https://hooks.slack.com/services/..."},
  "email": {
    "host": "smtp.example.com", "username": "gate", "password": "...",
    "from": "gate@example.com", "to": ["data-team@example.com"]
  },
  "webhook": {"url": "https://automation.example.com/gate", "secret": "at least 16 characters"},
  "names": {"faker": "Orders to warehouse"}
}
```

Send yourself a test message, then use the file:

```bash
pipeline-gate test-alerts --alerts alerts.json
```

On the command line, add `--alerts alerts.json` to `pipeline-gate wrap`. Inside Airbyte, put the file at
`/local/pipeline-gate/alerts.json` on the volume from step 2. It then covers every gated connection. It must be readable by user 1000,
and every connector that uses the volume can read it, so give it a mail account that is used for nothing else.

| Setting | Default | Purpose |
| --- | --- | --- |
| `on` | All | Which alerts to send: `blocked`, `observed`, `quarantined`, `warning`, `recovered` |
| `repeat_hours` | 24 | How long to stay silent while the same problem continues |
| `names` | Directory name | A readable name for each connection, by the name of its state directory |
| `email.security` | `starttls` | `starttls` (port 587), `tls` (port 465) or `none` (port 25, only without a password) |
| `email.port` | See above | Another port |

- You get one message when a problem starts and one when a blocked sync passes again.
- If records were lost on the way, Airbyte tries again by itself. You hear about it only if the next attempt is blocked too.
- An alert never changes the result of a sync. If one cannot be sent, the log says so and the next sync tries again.
- Messages name streams, fields and counts, never the values in your records.
- The webhook gets JSON with the event, the findings of each stream and the hash of the receipt, to start whatever you automate. Its
  `Pipeline-Gate-Signature: t=TIME,v1=SIGNATURE` header holds the hex HMAC-SHA256 of `TIME.BODY` with your secret. Check it, and refuse
  old times.
- There is no alert when the source or destination itself fails. Airbyte's own notifications cover that.

## Keep bad data out of what runs next

`pipeline-gate status` exits with 0 only if the last sync passed, the source reported no error, and the destination finished. Otherwise it
exits with 3 and says why. Put it in front of dbt, or in an Airflow `BashOperator`:

```bash
pipeline-gate status --state-dir ./gate/faker --max-age-hours 26 && dbt build
```

It also fails for a sync that was loaded in observe mode but would have been blocked, and after a failed `reconcile`.

## Repair a renamed field

When a source renames a field, the gate blocks the sync and names the likely new name. If a person agrees, the values are loaded under the
old name from the next sync on, so tables, models and dashboards stay as they are:

```bash
pipeline-gate accept --state-dir ./gate/faker --stream users --field email --rename-from email_address --reason "renamed in the CRM"
```

The console has a button for it. All other values in the record stay exactly as they were, a value that already has the old name is never
replaced, and receipts count the renamed records. `pipeline-gate renames` lists renames and undoes them. A rename ends by itself once the
catalog has the new field, or no longer has the old one.

## Let an AI agent investigate

`pipeline-gate mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdin and stdout. An agent can list connections,
see why a sync was blocked and what was decided before, and propose a decision with its evidence. **A proposal changes nothing until a person
approves it** in the console or on the command line.

```json
{"mcpServers": {"pipeline-gate": {"command": "pipeline-gate", "args": ["mcp", "--state-root", "/path/to/gate"]}}}
```

Inside Airbyte, use `kubectl` as the command, with the arguments `-n airbyte exec -i deploy/pipeline-gate-console --
/opt/pipeline-gate/pipeline-gate mcp --state-root /local/pipeline-gate`.

- The agent sees names of streams and fields, counts and reasons. It never sees a record, a key or who made a decision.
- It can propose only what fits an open finding, one proposal at a time, and not again after a rejection until the next sync.
- This holds for the MCP server. An agent that can also run commands on the same machine can do what the command line can.

## See and resolve blocks in the console

The console is a web page that shows every connection, why a sync was blocked, and what is in quarantine. If a flagged change is
intended, you can accept it there with a reason, and the next sync passes.

```bash
pipeline-gate console --state-root ./gate
```

The first time, it prints a link that creates the first admin account. `--state-root` is the directory that holds the state directories
of your connections.

Inside Airbyte, every gated image already contains it. Set your image in `deploy/console.yaml`, then:

```bash
kubectl -n airbyte apply -f deploy/console.yaml
```

```bash
kubectl -n airbyte logs deploy/pipeline-gate-console
```

```bash
kubectl -n airbyte port-forward deploy/pipeline-gate-console 8700:8700
```

The second command prints the link, which works while the third one is running.

### Give the team access

An admin adds people on the People page and sends each of them a link. With it they choose their own password. A link works once, within
7 days. A forgotten password is replaced with a new link.

| Role | May do |
| --- | --- |
| Viewer | See connections, and why syncs were blocked |
| Operator | Also accept changes and open quarantined records |
| Admin | Also manage people, and see who did what |

By default the console listens only on its own machine, or inside its pod. To give the team a web address, put an HTTPS proxy in front of it
and start it with `--url https://gate.example.com`. It then answers on all network interfaces, but only under that name. In Kubernetes,
uncomment `--url` in `deploy/console.yaml` and also apply `deploy/console-https.yaml`. The part between the proxy and the console is not
encrypted, so keep it on a network you trust.

If no admin can sign in, whoever has access to the state directory can make a new link:

```bash
kubectl -n airbyte exec deploy/pipeline-gate-console -- /opt/pipeline-gate/pipeline-gate console-link \
  --state-root /local/pipeline-gate --name Ana --role admin
```

Add `--url` here too if the console has a web address.

- Removing a person or changing their role takes effect at once. A sign-in lasts 12 hours, or until the console restarts.
- After 10 wrong passwords, a name is locked for 15 minutes. Passwords have at least 12 characters and are stored as scrypt hashes.
- Accounts are kept in `.console` in the state root. Anyone who can write to that volume can change them, and the gate's own state too.
- There is no single sign-on, no two-factor sign-in, and no way to limit a person to some of the connections.
- An emptied field, a low number of records, a change in size and sensitive data can be accepted. The other blocks mean that data was lost
  or damaged, or that a spending limit was reached.
- Accepting a field makes the gate relearn that field. Accepting a low number of records makes it relearn the whole stream.
- The log keeps the reason for each decision and who made it. The activity log keeps sign-ins, changes to accounts, and who opened quarantined
  records.
- Give connections readable names with `names` in `alerts.json`.

## Encrypt quarantined records

Quarantined records are whole records from your source. Until you create a key, they are stored unencrypted, and the sync log and the console
say so. With a key:

```bash
pipeline-gate create-key --state-root ./gate --private-key ./quarantine.key
```

This makes a key pair. The public key goes into the state root, where every sync finds it. Records that are already in quarantine are
encrypted too; a connection that is syncing at that moment follows at its next sync. Give the private key to the commands that open records:
`console --private-key` and `replay --private-key`.

Inside Airbyte, with the console running, create the key, give it to the console as a secret, and restart the console:

```bash
kubectl -n airbyte exec deploy/pipeline-gate-console -- /opt/pipeline-gate/pipeline-gate create-key \
  --state-root /local/pipeline-gate --private-key - > quarantine.key
```

```bash
kubectl -n airbyte create secret generic pipeline-gate-key --from-file=quarantine.key
```

```bash
kubectl -n airbyte rollout restart deploy/pipeline-gate-console
```

Then move `quarantine.key` to where you keep other secrets. **Without it, nobody can read the encrypted records, and it cannot be recovered.**

- Syncs hold only the public key. Neither a sync nor a copy of the state volume can open the records.
- Stream, time, reason and number of quarantined records stay readable. They never contain a record's values.
- If the public key is damaged, or missing after records were encrypted, the sync stops before the destination starts.
- For a new key, use `--replace`. Old records still need the old private key, so keep both lines in the key file. With `--private-key FILE`,
  the new line is added for you. With `-`, append the output to the file and replace the secret.
- Whoever can write to the state volume can put their own public key there, or add records. Encryption does not protect against that.
- Deleting the unencrypted file does not wipe the disk or old backups of the volume.
- During a sync, records wait in unnamed temporary files on the connector's own disk if they do not fit in 32 MB of memory. Those are not
  encrypted, and disappear with the sync.
- The encryption is a libsodium sealed box (X25519, XSalsa20-Poly1305).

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
| Typical size of a number field is 10 or more times larger or smaller than usual, such as cents for dollars | Block for overwrite, warn otherwise | 5 runs |
| Payment card numbers, US social security numbers, or access keys in a field that has not held them before | Warn (configurable) | No |
| Same primary key more than once in a full copy | Warn (configurable) | No |
| Sync or month passes a limit on records, size or cost that you set | Block every stream | No |

Limits come from each stream's own history, and blocked runs are never learned from. One blocked stream does not stop the others,
unless they share a global checkpoint.

- Card numbers must pass the checksum, and at least three records must hold one. Access keys are AWS, GitHub, Slack and live Stripe keys, and
  private keys. A warning comes once: after that the field is known to hold such data. With `block`, it stays blocked until a person allows it.
- Size is the median of an even sample of non-zero values. Primary keys and cursors are left out. A field that has always swung widely has to
  move further.
- Keys are compared for the first 500,000 records of a sync.

## Contract

Optional. Without one, the catalog and the defaults apply. A misspelt setting, stream or field stops the gate from starting.

```json
{
  "version": 1,
  "mode": "enforce",
  "policy": {"max_invalid_rate": 0.02, "on_unknown_field": "warn"},
  "budget": {"max_records_per_run": 5000000, "max_cost_per_month": 500, "price_per_million_records": 15},
  "streams": {
    "public.orders": {
      "policy": {"on_volume_drop": "block"},
      "rules": {"amount": {"not_null": true, "min": 0}, "currency": {"enum": ["USD", "EUR"]}}
    }
  }
}
```

Settings: `max_invalid_rate`, `min_records`, `max_fill_drop`, `on_unknown_field` (`ignore`, `warn`, `quarantine`, `block`),
`max_value_shift`, `on_volume_drop`, `on_value_shift` and `on_duplicate_key` (`auto`, `ignore`, `warn`, `block`), `on_sensitive_data`
(`ignore`, `warn`, `block`) and `check_formats`. Rules: `not_null`, `min`, `max`, `above`, `below`, `min_length`, `max_length`, `enum`, `pattern`.

Limits for `budget`: `max_records_per_run`, `max_gb_per_run`, `max_records_per_month` and `max_cost_per_month`. Cost is worked out from
`price_per_million_records` and `price_per_gb`, which you set to what you pay; the numbers above are only an example. Months are in UTC, and size
is that of the messages as JSON. The gate stops the delivery at the limit. The source is still read to the end.

If you already keep contracts in the [Open Data Contract Standard](https://bitol.io), version 3, turn one into a contract for the gate:

```bash
pipeline-gate import-contract orders.odcs.yaml --catalog catalog.json > contract.json
```

It takes over required fields, primary keys, limits, lengths, patterns, allowed values, and the `nullValues` and `invalidValues` checks that must
be 0. It lists everything else as not enforced, such as SQL checks and row counts.

## Operate it

| Command | Purpose |
| --- | --- |
| `status` | Exit with 0 only if the last sync can be used |
| `report` | Totals, the track record of each check, and the latest run, including whether the source, gate or destination was the bottleneck |
| `replay --commit` | Print quarantined records that pass the current contract, and remove them from quarantine |
| `reconcile --counts counts.json` | Compare delivered records with rows that landed, to catch loss inside the destination |
| `accept --stream S --field F --reason R` | Record that a flagged change is legitimate, and relearn |
| `accept ... --rename-from NEW` | Load a renamed field under its old name |
| `accept ... --allow-sensitive` | Allow sensitive data in a field |
| `renames`, `proposals` | List or undo renames; list or reject what agents propose |
| `import-contract`, `mcp` | Import an open data contract; serve an AI agent |
| `create-key --state-root D --private-key FILE` | Encrypt quarantined records |
| `console --state-root D` | Show all connections in a web page |
| `console-link --state-root D --name N` | Print a link with which a person sets a password for the console |
| `verify --expect HASH` | Check that no receipt has been edited or removed. The log of every sync ends with a hash to compare with. |

Receipts never contain record values. `baseline.json` holds the median size of each number field. `quarantine.jsonl` contains whole records, so [encrypt it](#encrypt-quarantined-records).

## Evidence

`python -m pytest` runs the unit tests. `evidence/run_e2e.py` runs the real `source-faker` and `destination-duckdb` connectors with
and without the gate. After five good syncs of 2,000 users, each fault is injected into both:

| Fault | Without gate: exit code, rows | With gate: exit code, rows |
| --- | --- | --- |
| None | 0, 2,000 | 0, 2,000 |
| `email` renamed upstream | 0, 2,000 with every email missing | 3, previous 2,000 intact |
| Source returns no users | 0, table emptied | 3, previous 2,000 intact |
| 300 records lost in transit | 0, 1,700 | 3, previous 2,000 intact |
| `age` sent 100 times larger | 0, 2,000 with wrong ages | 3, previous 2,000 intact |
| 1% of records mistyped | 0, 2,000 including the bad ones | 0, 1,980 and 20 in quarantine |

After the rename is approved, the same renamed data loads with all 2,000 emails in place. `status` gives 0 after a good sync and 3 after a
blocked one. Ten clean syncs of all three `source-faker` streams, each with another seed, raised no finding. That is generated data: how often the
gate is wrong about real data is not known yet, and observe mode is there to measure it.

"Without gate" means the two connectors piped together, not the full Airbyte platform, which has checks of its own.

`evidence/run_image.py` repeats this with the plain and gated images of eleven destinations, each writing to a real server or to files,
and sends each one the messages Airbyte would send it. All eleven gated images give the same results as the table above. A blocked sync
returns no checkpoint. GitHub runs all eleven on every change. The plain images differ in two rows:

| Destination | 300 records lost, plain image | 1% mistyped, plain image |
| --- | --- | --- |
| ClickHouse 2.1.31, Postgres 3.0.24 | Reports an error, but only after replacing the table with 1,700 rows | Bad records loaded |
| MySQL 1.1.2 | Exit 0, 1,700 rows | **Whole sync fails**, old table stays |
| CSV 1.0.2, Elasticsearch 0.2.0, Local JSON 0.2.13, MongoDB 0.2.0, Redis 0.1.4, S3 1.9.11 (on MinIO), SQL Server 2.2.23, SQLite 0.2.9 | Exit 0, 1,700 rows | Bad records loaded |

`evidence/run_alerts.py` checks that each of the eleven images can send to a Slack stand-in over HTTPS and to a mail server with STARTTLS
and TLS, and that it refuses a certificate it cannot trust. The real Slack service and a real mail provider have not been tested.

`evidence/run_platform.py` repeats it inside Airbyte 2.6.1 on Kubernetes, with the same two Postgres images:

| Fault | Plain | Gated |
| --- | --- | --- |
| None | Succeeds, 2,000 rows replaced | Succeeds, 2,000 rows replaced |
| `email` renamed upstream | Succeeds, every email missing | Fails with the reason, previous 2,000 intact |
| Source returns no users | Succeeds, table emptied | Fails with the reason, previous 2,000 intact |
| 300 records lost in transit | Retried by Airbyte, 2,000 rows | Retried by Airbyte, 2,000 rows |
| 1% of records mistyped | Succeeds, bad records loaded | Succeeds, 1,980 rows and 20 in quarantine |

The gated side sends one alert, in Slack and by email, for each of the three faults that need somebody: the renamed field, the empty source
and the mistyped records. A good sync sends none. The loss that Airbyte's retry repairs is not reported either: the only message then is
that the earlier block is over.

For lost records the gate adds nothing here except a clearer message: Airbyte and this destination already recover by themselves.
The cluster had no internet access, so a stand-in for Airbyte's connector registry answered "not found" for the gated tag.

An upgrade from Airbyte 2.5.0 to 2.6.1 was tested by hand, with a registry stand-in that offered a newer Postgres version, 3.0.25:

| Situation | Result |
| --- | --- |
| Updater runs before any Postgres destination exists | **Gate removed, no warning** |
| Upgrade, or updater run, with a Postgres destination in place | Gate kept |
| First syncs after the upgrade: `email` renamed, then no users | Both blocked, using what was learned before the upgrade |
| Version pinned, then the default changed to the plain 3.0.25 | Gated image still used, renamed `email` still blocked |
| Version pinned, then the upgrade step run again | Gated image still in effect |

After that upgrade no sync started, with or without the gate: Airbyte had moved its worker to a new group named `AUTO` and left the
workspace in the old one. Setting the workspace's `dataplaneGroupId` to the `AUTO` group fixed it.

`evidence/run_console.py` checks the console in each of the eleven images: nothing is shown without signing in, the first admin creates an
account, a sync with an emptied `email` is blocked, the admin accepts the change, and the next sync passes. It also checks that creating a
key encrypts earlier and new quarantined records, and that the console can open them.

These were done with a browser inside Airbyte 2.6.1 with Postgres:

| Situation | Result |
| --- | --- |
| Emptied `email` blocked, then accepted through the port-forward (before accounts were added) | Next sync landed all 2,000 records |
| Admin invites an operator over HTTPS, through Traefik 3.3 with `deploy/console-https.yaml` | Operator signs in with the link |
| Source returns no users, blocked, then accepted by the operator | Log names the operator, next sync passes |
| Key created with the commands above while 40 unencrypted records were in quarantine | All 40 encrypted |
| 1% of records mistyped | 1,980 rows land, 20 encrypted; an operator opens them in the console |
| Gate removed with the commands above, then put back | Next sync runs the plain image; once back, a renamed `email` is blocked from earlier history |
| Public key removed | Next sync fails with a message that names the missing file, earlier rows intact; passes once it is restored |

Nobody outside the project has used the console yet, and no outside security review has been done.

`evidence/bench.py` measures about 66,000 records per second (29 MB/s) on one core with 20-field records. The checks for sensitive data and
changed size cost about 30% of the speed. Encrypting a
quarantined record takes about 0.06 milliseconds.

## Limits

- Tested with one source, `source-faker`, and twelve destinations, on 2,000-record overwrite syncs. Inside Airbyte, only version 2.6.1 and
  only Postgres. Incremental syncs have not been tested inside Airbyte.
- No data has been written to Snowflake, BigQuery, Redshift or Databricks yet, because that needs an account. Their gated images build,
  start and send alerts. `evidence/run_bigquery.py` is ready to run the fault test against BigQuery.
- Without the pin in step 4, the gate can be removed without a warning, by Airbyte's updater or by anyone who updates the connector.
  Only one upgrade has been tested, from 2.5.0 to 2.6.1.
- Refuses connections that move records over sockets (`DATA_CHANNEL_MEDIUM=SOCKET`), because it cannot see those records.
- Two connections with the same destination settings and the same streams share one history and cannot run at the same time.
- A held sync is buffered in memory and then on the container's temporary disk, so it needs room for the whole sync.
- `reconcile` needs row counts that you query yourself.
- By itself the receipt log detects edits, not removal of the newest entries or a full rewrite by someone with write access. `verify --expect` detects
  both, if the sync logs are kept where that person cannot write.
- Observe mode, renames, budgets, the webhook and the agent server have not been tested inside a running Airbyte, only with its connectors. If a
  connection syncs only selected columns, Airbyte may remove a new field before the gate can see it, and then it cannot be renamed.
- The checks for sensitive data know the formats listed above and nothing else. Names, addresses and other personal data are not recognised.
- Quarantine is not deduplicated. If a run that is not held fails after quarantining records, the next run can quarantine them again.
- Hard deletes in the source are not detected.
- Linux and macOS only (it uses `flock`).
