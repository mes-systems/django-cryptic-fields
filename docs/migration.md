# Migrate encrypted fields between logical routes

The opt-in maintenance API migrates authenticated DCF field values between
provisioned logical routes (suite, key ID and version), including local-to-Vault
and Vault-to-local transitions when policy permits both. It decrypts and
re-encrypts the inner authenticated context to the configured active route.
It does not interpret legacy application ciphertext or perform native Transit
rewrap within the same logical route. Blind-index prefixes remain unchanged;
[blind-index rotation](blind-indexes.md#change-an-index-or-rotate-its-key) is separate.
No database engine switch, Vault or task backend is mandatory. Installing DCF
does not start any job or change keys. For queued work, use the
[background migration guide](background-migration.md).

## Prerequisites

1. Restore a database ciphertext backup and separate recovery material in
   isolation. Verify source and target key paths.
2. Provision the target and stage it as a reader everywhere. Activate it for new
   writes in `DCF_FIELD_ENVELOPE_RESOLVER`, retain the old reader, and fence older
   writers/in-flight policies before evaluating migration completeness. Never
   rebind a published route or change field codec, policy, purpose, normalization,
   schema or search path during the job. Do not relax PQC policy or add write
   fallback to force migration; both source and target must be permitted.
3. Choose one canonical PostgreSQL alias for the physical database. The native
   connection must be idle in autocommit, with no Django atomic block or explicit
   SQL `BEGIN`. Use ordinary unqualified table/column names and standard local
   scalar integer, UUID or text primary keys (not composite keys or proxy models).
   The runner refuses text PKs above 1024 characters before processing that row.
4. Disable Django debug/forced debug cursors and query parameter logging. Protect
   maintenance job metadata (including keyset cursors) like application data;
   never log plaintext, ciphertext, index tokens, key material or provider
   diagnostics. Configure finite provider and database statement/transport
   timeouts separately from the maintenance lock-wait limit.

## How a row is migrated

The writer reads raw bytes, authenticates the envelope and codec, and prepares
the replacement before taking a row lock. In a short transaction it selects
and locks the exact row (`SELECT ... FOR UPDATE`), compares its current raw
bytes with the original snapshot, and writes/verifies the prepared ciphertext
under the same lock only if unchanged. A conflict or deletion is reported,
not overwritten; a current row is not encrypted again. Lock waits are bounded to
five seconds (or a stricter existing server limit). Provider work, reservation
pacing and configuration resolution occur outside the target row lock.

Rewriting SQL triggers cannot count a different value as the committed
replacement. The writer refuses user-deferrable triggers on the target
relation/descendants. Arbitrary cross-table or ledger triggers that mutate the
target value/PK at commit, concurrent DDL and search-path retargeting are
unsupported. Use trusted stable storage names and configuration; the library
cannot fence differently configured application processes or prove independently
provisioned keys have not been rebound. It exposes no generic raw-storage writer.

The single-row API works without installing the maintenance Django app. In this
fragment, `Contact` is your model and `authorized_contact_pk` its caller-authorized
primary key; both route identities must already be configured as above:

```python
from django_cryptic_fields import EnvelopeSuite, RouteIdentity
from django_cryptic_fields.maintenance.row import RowMigration, inspect_row, migrate_row

spec = RowMigration(
    model=Contact,
    field_name="email",
    using="default",
    source=RouteIdentity(EnvelopeSuite.AES_256_GCM, "contact-old", 1),
    target=RouteIdentity(EnvelopeSuite.AES_256_GCM, "contact-new", 2),
)
status = inspect_row(spec, authorized_contact_pk)
```

Inspection authenticates a row without replacement or ledger writes. Review its
result first. Only after approving the replacement of this exact row, call the
following from an authorized maintenance task outside a transaction:

```python
result = migrate_row(spec, authorized_contact_pk)
```

Both operations distinguish SQL NULL, a missing row, authenticated non-source/target
values, conflicts and errors. Neither treats a failure as an empty value.

## Install the durable runner

Add `django_cryptic_fields.maintenance.apps.MaintenanceConfig` to
`INSTALLED_APPS` only for deployments that need it. Set `USE_TZ=True` and create
its tables on the same PostgreSQL database as the field. Run commands in the
consuming project's directory, with its configured Django environment. Examples
use alias `default`, model `contacts.Contact`, field `email` and illustrative
logical route tokens; substitute your authorized scope.

```shell
python manage.py migrate dcf_maintenance --database default
```

The immutable job identity, UUID, keyset cursor, counters, state and sanitized
error category are durable. The replacement and checkpoint commit atomically
with the target row in one transaction, without model-save signals. A valid
fenced lease (120 seconds) admits one runner per database; stale claim holders
cannot write or advance a checkpoint. Do not point multiple aliases at these
same tables. Pause/cancel fence future work without releasing the unexpired lease
until its holder drains or the lease expires. A request already in flight can
still finish. If feasible, configure finite provider deadlines shorter than the
lease. Job state is not a live health probe.

If application code leaves the connection in an open transaction, the runner
refuses even final bookkeeping in that transaction. Restore a clean connection;
recover the previous committed lease after expiry. This refusal is not a
committed pause.

## Inspect and run a job

Use `suite:key-id:version` logical tokens (lowercase `EnvelopeSuite` members).
First inspect one bounded read-only sample:

```shell
python manage.py crypto_rewrap --database default --model contacts.Contact --field email \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --batch-size 100 --rate-limit 20 --max-duration 30s --dry-run
```

Dry-run may call decrypt; it changes no stored values and creates no durable
job. It neither claims the runner lease nor constitutes an inventory. Coordinate
it with live work. Review the counts and scope before authorizing a live job.

For a live run, generate a fresh UUID (`JOB_ID`) once, record it for recovery,
and retain it even if the process dies before printing the ID:

```shell
JOB_ID=$(python -c 'from uuid import uuid4; print(uuid4())')
printf '%s\n' "$JOB_ID"
```

After recording the ID and approving the migration, invoke:

```shell
python manage.py crypto_rewrap --database default --model contacts.Contact --field email \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --job-id "$JOB_ID" --batch-size 100 --rate-limit 20 --max-duration 30m
```

| Option | Default | Range |
| --- | ---: | --- |
| `--batch-size` (primary keys per page) | 100 | 1–1000 |
| `--rate-limit` (paced row reservations per second) | 20 | 1–100 |
| `--max-duration` (cooperative slice) | 30m | Positive seconds or `s`, `m`, `h`; maximum 1h |

Reservations are paced on this database across jobs, not a hard calls-per-second
or provider-start limit. Scheduling/commit delays can bunch actual dispatch.
This is not a cross-database or provider-wide budget. The deadline stops new
reservations and provider phases, not completion of in-flight requests or
bounded commit of already-prepared values.

## Inspect, resume, pause or cancel

The command returns JSON with counts and status, not PKs, values or keys. Choose
one action below using the same database and recorded UUID. `--status` inspects;
a plain invocation continues a ready job. `--pause` fences work; after resolving
its cause, `--resume` resumes a paused job. `--cancel` stops the job permanently;
it does not undo committed rows.

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --status
```

To continue a ready job:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --max-duration 30m
```

To pause:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --pause
```

To resume after resolving the pause (and after an old lease drains/expires):

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --resume --max-duration 30m
```

To cancel instead of continuing:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --cancel
```

A conflict retries boundedly and pauses without advancing past an unresolved
row. Invalid ciphertext, policy refusal, backend or storage errors pause with a
sanitized category. Diagnose via `--status`; do not retry an uncertain provider
response automatically. A `scan_finished` state means keyset traversal exhausted
its current scope. It cannot certify old-key absence: inserts before the cursor,
other scopes, old writers, unreadable data and backups may remain. Follow the
[authenticated census and retirement runbook](inventory.md) before any key
withdrawal or destruction.

## Native batch windows and recovery

The runner may batch up to 16 consecutive rows, subject to envelope/provider
and 8 MiB library bounds. One actual native synchronous reader binding and a
native active writer are required. Each logical phase must fit one independent
native data request (including strict Vault pinned-version wire bounds). The
outer route is only a grouping hint; every row authenticates. Ineligible values
or short slices (two seconds or less) use paced scalar work or a shorter prefix;
no multi-value operation means the admitted rows can use the normal scalar retry
path with their existing permits. Every committed row retains its own reservation,
lock/compare/write verification and checkpoint. A contiguous next-PK permit that
did not fit a byte-limited window can be consumed once by the next snapshot under
the same live claim; no bytes/permit carry across conflict, stop or restart.

Each invocation pins model, database alias, field, PK identity, storage names
and resolver/PQC configuration before its first resolver call. Known change
stops with `policy_changed`. Pause/cancel, expiry and policy changes fence new
provider phases and writes. A failed native response supplies no partial rows and
never triggers scalar replay; pause at the durable checkpoint and diagnose. A
known no-write compare-and-swap conflict may retry a fresh row, not commit the
old prepared suffix. No raw value, plaintext or replacement enters the ledger
or broker.

If the deadline expires before the next phase of an admitted window, the job is
`ready` with non-terminal `window_deadline`; the next fresh claim runs scalar
work from its checkpoint. The hint persists through limited slices until scan
completion or explicit pause/resume. A lost background claim with no progress
also selects scalar work on its fresh claim; a lost synchronous runner resumes
conservatively. Before downgrading across the `0004_window_deadline` status
choice migration, drain workers and finish or explicitly pause/resume affected
jobs so older code never sees the unrecognized status.
