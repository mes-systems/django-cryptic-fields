# Opt-in PostgreSQL ORM batches

For a PostgreSQL alias, keep your Django driver and connection settings but
set `ENGINE` to `"django_cryptic_fields.db.backends.postgresql"`. No manager,
query changes, migrations, or Rust bindings are required. The standard Django
PostgreSQL engine and SQLite keep the original scalar field behavior. A project
can opt in on one alias first; switching engines does not change stored bytes.

In the consuming Django project, configure the selected alias in `settings.py`:

```python
DATABASES["default"]["ENGINE"] = "django_cryptic_fields.db.backends.postgresql"
```

With the `Note` model from [encrypted fields](fields.md), run ordinary ORM
operations in application code (implement `process` for your use case):

```python
notes = list(Note.objects.only("id", "body").order_by("id"))
for body in Note.objects.order_by("id").values_list("body", flat=True).iterator(chunk_size=64):
    process(body)

Note.objects.bulk_create([Note(subject="a", body=""), Note(subject="b", body=None)])
```

## Reads and inserts

- Ordinary reads batch direct columns with DCF's built-in converters. Routine
  unconverted PostgreSQL columns and plain Django JSON with its default decoder
  can appear in the same projection. An unknown converter or expression
  conversion anywhere in the projection leaves that read on Django's scalar
  path, including app-defined converters and custom DCF field subclasses.
  RawQuerySet conversion also remains scalar. Normal caching, deferred loads,
  prefetching, async ORM, NULL and empty-value semantics remain Django's.
  Async ORM still uses synchronous crypto in Django's worker thread; it does
  not switch Vault to native async I/O.
- Within one Django bulk INSERT, DCF prepares each logical value when Django
  calls its field hook, then encrypts before supplying PostgreSQL parameters.
  PostgreSQL still owns SQL batching, RETURNING, conflict handling and
  transactions. A failed statement writes no partial rows, but completed
  crypto calls are not rolled back. Django still holds the full statement's
  values; pass `batch_size` to `bulk_create` when you need to limit that
  buffering. Multi-row bulk inserts can group compatible encrypted columns.
  A single-row INSERT (including `save()` or one-item `bulk_create`) keeps
  Django's per-field preparation boundary and scalar crypto. This does not add
  support for non-null `update`, `bulk_update`, expressions, or raw fixture writes.

## Grouping and limits

- DCF automatically uses the configured routes' native synchronous batch
  capability. A scalar-only active writer or envelope with no native batch
  reader stays scalar; the standard local backends need not pay the batch
  preparation cost. Vault Transit can reduce provider requests. Installing
  this engine alone does not promise faster local encryption.
- Direct columns in a single fetched row can share a batch, as can fields
  across rows within one fetch or a bounded pending window of one bulk INSERT. For cross-field
  batching, resolve the same trusted native backend instance for the **same
  configured route identity**, with equal effective batch budgets. Stable
  backend reuse is explicit: equal aliases, keys or endpoint configuration in
  separately constructed backend objects do not merge. The planner joins
  whole per-field groups rather than splitting them at another field's NULL
  or resolver boundaries; a combined Vault group must also fit one native
  wire request. In a read chunk, each sharing field must have one actual
  route and individually batchable values. Mixed historical routes or a
  scalar-valid oversized value leave that field's prior grouping intact;
  other fields may still share. Scalar-valid oversized writes stay
  independent. Distinct envelope policies and purposes still encode
  and authenticate their own context for every cell; blind-index verification
  is independent as well. Keep backend and resolver configuration stable within
  an operation; no request or authorization state is shared across unrelated
  query evaluations.
- ORM groups take at most 128 items and 8 MiB of input and bounded output,
  or less when the envelope or provider is stricter. Reads also cap buffered
  rows by the actual Django fetch boundary and requested iterator chunk size,
  and measure the stored byte lengths; a large scalar-valid value can be
  processed on its own. Vault groups use conservative output bounds and may
  be smaller. A failed DCF conversion publishes no results from its DCF read
  chunk, although earlier iterator chunks may already have been returned.
  Ordinary stock conversions remain lazy and run row by row.
  Invalid authenticated data still
  raises `InvalidCiphertextError` when the failure is identified as such.
  Known backend or retryable transport failures retain their field error
  classes; unknown native outcomes may raise `BatchOperationError`. No
  automatic scalar replay is attempted after dispatch.
- The envelope resolver must return a stable binding for a field throughout
  each bounded preparation group. A read chunk or up to 128 successive
  non-null insert preparations for one field may reuse the same envelope
  snapshot; scalar-only insert writers retain their per-row resolution.
  Do not rely on per-row resolver calls to choose a tenant or rotate
  a key. Configure trusted read routes and rotate between operations. The
  envelope still authenticates each value and applies its current policy;
  opting in does not relax PQC, key routing, or blind-index verification.

## Explicit encrypted bulk updates

On the opt-in PostgreSQL engine, use `bulk_update_encrypted` when a set of
existing `Note` instances (see [encrypted fields](fields.md)) already has explicit
logical values for `body` and `subject`. In this fragment, `notes` is that list
and `authorized_note_ids` is the primary-key scope the caller has authorized:

```python
from django_cryptic_fields import bulk_update_encrypted

changed = bulk_update_encrypted(
    Note.objects.filter(pk__in=authorized_note_ids),
    notes,
    ["body", "subject"],
    batch_size=100,
)
```

The caller's row filter and the object PKs both restrict affected rows. An
explicit `.using(alias)` wins; otherwise the helper pins Django's write
router once. The result is the sum of affected rows over the SQL batches.
Duplicate PKs in the same SQL batch use their first values; a later SQL
batch can update that PK again. Like Django's `bulk_update`, this does not
call model `save()`, field `pre_save()`, or save signals. It does not fetch
missing values, mutate objects, or update model state. The async helper
`abulk_update_encrypted` uses the same synchronous ORM in a Django worker
thread, not native async Vault HTTP.

### Accepted scope and values

Use a stock, ordinary model `QuerySet` over a single concrete table. Pass an
already-authorized row filter using stock lookups and literal operands. The
helper snapshots those operands before calling the router or provider, but
is not a SQL firewall for application model code. Slices,
projections, annotations, distinct/grouped queries, `.extra()`, `RawSQL` and
subquery predicates, `FilteredRelation`, locks, combined queries, custom or
composite PKs, and multi-table inheritance are refused.
Only local non-key, non-generated, non-relation fields are admitted. At
least one must be a built-in DCF field; ordinary fields accept scalar
literals or bounded plain Django JSON without a custom encoder. Aware datetime
and time literals require standard immutable timezone or ZoneInfo objects. Assign an
explicit value first if the field was deferred. Encrypted binary receives
every byte input as **plaintext**, even if it looks like a token. Nullable
`None` is SQL NULL. `F`, `CASE`, `Value`, and other supplied expressions
cannot cross this boundary. Stock `QuerySet.update` and `bulk_update` still
reject non-null encrypted assignments: their public SQL expression shapes
do not prove where an input came from.

### Limits, transactions and failure

The helper validates and snapshots typed DCF values before sending them to
compatible native batches or scalar providers. It does not replay a failed
provider batch. Provider groups are bounded independently of Django's SQL
`batch_size` and are not separate transactions. A call stages up to 65,536
field cells and up to 64 MiB each of input data and encrypted output; this
is not an RSS bound, and `batch_size` limits SQL batches, not total staging.
Use smaller calls for larger sets. With PostgreSQL server-side parameter
binding (or an explicit custom cursor factory), the helper also checks a
conservative SQL limit of 65,535 bind parameters including its row scope.
Use a smaller `batch_size` if it is exceeded; it will not silently change
SQL batch boundaries. Custom ordinary-field placeholders are refused in this
mode. Generated SQL binds only ciphertext or
NULL for encrypted fields. Disable Django SQL debug logging for this helper,
which refuses to run with a debug cursor. Configure the resolver and PQC
settings before starting. The helper checks those settings before each
provider group and SQL batch; keep the resolver's returned bindings stable
through the call as well.

All SQL batches run in one transaction. If a batch fails, earlier SQL rolls
back, but completed crypto calls cannot be undone. Database errors preserve
standard Django types without details that may contain row values. Crypto runs before the
helper opens its transaction; a caller-owned outer transaction can already
hold locks. This operation is not compare-and-swap and does not check the
old ciphertext before replacing a value. Use the [migration engine](migration.md), not this helper, for race-safe key
migration.
