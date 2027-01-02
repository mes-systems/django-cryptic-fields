---
name: django-cryptic-fields
description: Guide safe adoption of django-cryptic-fields in a consuming Django project. Use when selecting a backend, adding or changing an encrypted field, evaluating lookups, or planning a data migration, key rotation, or recovery. Verify what the project's package version actually supports before changing code or data.
---

# Integrate django-cryptic-fields safely

## Establish what is available

1. Find the version resolved by the consumer's lockfile and environment, or the
   exact commit for a source install. Use the public documentation, package
   metadata, and tests for that version. Check Python, Django, the actual
   database backend, and any needed extras. A smoke run on one database does
   not establish support for another.
2. Locate the models, settings and secret references, migration history, and
   code paths that read or write the field. Check admin, serializers, background
   tasks, and direct or bulk ORM writes when they are relevant. Do not read real
   field values or secret material just to inventory the integration.
3. If an API, field, backend, lookup, command, or database operation is not
   documented for this version, say what is missing and stop that part of the
   change. Do not infer public names from another package or from unreleased code.

README sections named below refer to DCF, not the consuming project's README.
To read the README shipped with the installed wheel, run this in the consumer's
Python environment:

```sh
python -c "from importlib.metadata import metadata; print(metadata('django-cryptic-fields')['Description'])"
```

Alternatively, read the root README in the [DCF source repository](https://github.com/mes-systems/django-cryptic-fields)
at the exact commit or release tag matching the installation; do not assume
the default branch matches it.

## Choose a storage policy

- Where supported, choose a local symmetric backend when a trusted service can
  both write and read, a local asymmetric backend when writers should not have
  decryption capability, or Vault Transit when key operations belong in Vault.
  The local backend families do not need Vault. Do not assume encrypt-only
  callers can read, refresh, serialize, or validate an existing encrypted value.
- Use only the package's documented backend and key configuration. Keep secrets
  in the project's managed secret store. For Vault, use the package's shared
  client/provider, preserve certificate verification, and do not construct a
  client for every field or request.
- Before choosing local AES-256-GCM, identify who enforces the deployment-wide
  key usage budget and how readers select the original key after rotation.
  See README § **Local AES-256-GCM**.
- For XChaCha20-Poly1305, verify that the consuming environment includes the
  `xchacha` extra, has a dedicated key and can safely resume writes after a
  restore. Do not substitute IETF ChaCha20-Poly1305 or supply a nonce.
  See README § **Local XChaCha20-Poly1305**.
- For local public-key encryption, verify the installed version's exact
  ML-KEM-1024 HPKE or classical RSA profile, provider capability, dedicated
  key roles and recovery. The HPKE PQ extension is still an IETF draft;
  never reinterpret stored suite bytes after a provider change. Local RSA
  is refused under strict PQC. Public-only encryptors are direct writers,
  not registry/envelope readers, and encryption does not authenticate the
  sender or bind data to a particular row. See README § **Local asymmetric encryption**.
- If `DCF_FORCE_NIST_PQC_GUIDANCE` is enabled, use only permitted backend
  types and keep every configured read and write route compliant. Verify the
  actual TLS capability, approved Transit key versions and recoverability
  before enabling strict Vault. Never turn off the flag or automatically add
  an exception on refusal; use only explicitly approved, narrowly scoped
  `DCF_ACCEPTED_INSECURE_FALLBACKS` members. See README § **Enforcing NIST-aligned post-quantum guidance**.
- If using DCF v1 envelopes, select the adapter explicitly; do not treat an
  outer header as authoritative or probe other formats on failure. Before
  activation, establish reader-first rollout across all consumers and a
  separate key for each route; verify policy/purpose, admission limits and
  the retained read mapping. See README § **DCF v1 envelopes**.
- Separate how existing values are read from how new values are written. Check
  the default and any field override. Do not add a write fallback to mask an
  outage, generate substitute production keys, silently relax guarantees, or
  treat invalid, unavailable, missing, and empty values as interchangeable.

## Use the bytes API in an async application

- When the installed version supports it, use `await registry.aencrypt(data)`
  and `await registry.adecrypt(data)` from async views and jobs. Inject a
  registry from trusted application configuration. The optional `backend=`
  argument has the same meaning as in the sync API. Verify that bytes produced
  by one mode are readable by the other with the same backend and key.
- Prefer the native async path for Vault; do not wrap sync Vault calls yourself.
  Keep one registry in worker application state via a lifespan-capable ASGI
  wrapper or deployment-owned async startup/shutdown hooks. Stock Django's
  ASGI handler does not run lifespan. After draining work, await
  `aclose_vault_clients(profile)` on each loop that used it, before that loop
  stops. Handle cleanup timeout within the shutdown hook while the owning
  loop is still running. Await cleanup again within the deployment's shutdown
  deadline, not the Transit operation. This is not a credential reset.
  For a lifecycle example see README § **Vault Transit (optional)**.
- A sync-only custom backend still works through the registry if it tolerates
  worker threads. Keep a single registry for a non-thread-safe backend. Do not
  use an offload adapter for a connection that requires a particular thread.
  Cancellation does not undo a thread or network operation that already started;
  do not automatically repeat an operation with an uncertain outcome.
- These are explicit byte operations, not asynchronous field hooks. Do not imply
  that changing a Django view to async will make field access safe for hidden
  network I/O.

## Batch byte operations explicitly

- When the installed version supports it, use `encrypt_many` and `decrypt_many`,
  or await `aencrypt_many` and `adecrypt_many`. Pass a bounded sequence of
  `bytes` via the configured registry. Preserve input order and repeated values;
  never assume randomized ciphertext for equal inputs is identical.
- For Vault, size each chunk with `max_batch_items` and `max_batch_bytes`.
  Account for the actual JSON body, including Base64 expansion and framing.
  An empty batch does not contact Vault. Local format and size preflight
  checks run before the first request.
- Handle `BatchOperationError` using its `reason` and zero-based `indices`.
  An empty tuple is not proof of no side effects; absent positions are not
  successful results. Log only the reason and indices, never values, raw
  provider bodies or captured local variables. Do not write a partial result or
  automatically replay an uncertain batch. Keep storage transactions and
  resumption policy separate.
- Use this API in explicit application jobs. Do not assume ORM batching on
  the default database engine or substitute decryption plus encryption for
  native rewrap. See README § **Explicit batches** for a worked example.

## Change a field or query

- For the released typed fields, use stable, distinct non-secret `policy`
  and `purpose` identities and an application-owned `DCF_FIELD_ENVELOPE_RESOLVER`
  returning matching `EnvelopeBackend` adapters. Never serialize key material
  or resolver instances in migrations; keep names unchanged across renames.
  See README § **Django text and character fields**.
- Keep an explicit boundary: only supported per-value model saves and
  `bulk_create` and the explicit bulk helper below accept non-null logical values;
  nullable clear accepts `None`, and `isnull`
  is the supported lookup. Do not use non-null `update`, `bulk_update`, raw
  fixtures, expressions, defaults, or ciphertext equality/order/indexes.
  Do not cast an existing plaintext column to an encrypted field via AlterField;
  add a new nullable encrypted column, backfill, and verify. A Django field
  cannot prevent arbitrary SQL. Treat authenticated empty values
  and SQL NULL separately. Django async ORM uses synchronous field hooks; do not
  promise native async provider I/O. Verify real PostgreSQL and provider evidence
  before deployment; `dumpdata` is not a ciphertext backup, and fixture restore
  can clear omitted nullable encrypted fields.
- When the installed version documents it, opt in per PostgreSQL alias with
  `ENGINE="django_cryptic_fields.db.backends.postgresql"` for ordinary ORM
  batches. Keep managers and migrations unchanged. Unknown conversion
  pipelines remain scalar, as do reads on the stock backend; native sync
  batch capability determines the benefit. Direct read columns can batch
  across fields in one row/fetch; multi-row `bulk_create` can batch across
  fields in one INSERT window. Reuse the same trusted native backend instance
  and exact route with equal effective batch limits to coalesce; whole groups
  are joined only when their bounds and a native Vault wire request permit.
  Mixed-route reads or an over-budget scalar-valid cell preserve that field's
  existing groups. Policy, purpose, field codec and blind-index checks remain
  per value. Single-row writes stay scalar. Keep the resolver
  stable per field for a bounded group; batching does not enable expressions,
  stock bulk updates of non-null encrypted fields, or raw writes. Configure `bulk_create(batch_size=...)`
  separately to bound Django's statement buffering. Do not retry failed native
  batches as scalars. See README § **Opt-in PostgreSQL ORM batches**.
- For explicit literal updates to existing objects on the DCF PostgreSQL
  engine use `bulk_update_encrypted(queryset, objects, fields, batch_size=...)`
  or `abulk_update_encrypted`, not stock `QuerySet.bulk_update()`. Pass a
  row-authorized, ordinary queryset and loaded or explicitly assigned values.
  The helper writes bounded field snapshots in one SQL transaction, without
  model save hooks. Arbitrary expressions and deferred loads are refused;
  use smaller calls when the staging budget is exceeded. With server-side
  PostgreSQL binding, use a smaller explicit `batch_size` when the SQL bind
  limit is refused; DCF must not silently change duplicate-PK behavior.
  This is not a
  compare-and-swap or rewrap API. See README § **Explicit encrypted bulk updates**.
- For opted-in blind text indexes, use a separately provisioned 32-byte HMAC
  keyring and an explicit normalization policy. Keep equality authorization in
  an ordinary row-filtered queryset (no ranking, grouping or distinct-on) and
  use `find_blind_matches` to decrypt and verify candidates. Its immutable
  primary-key/value snapshots do not authorize a later model lookup. Never treat
  raw `BlindIndexPrefix` equality as a match or a uniqueness check.
  Equality/frequency leaks within a field/version, including across tenants.
  Stage read keys before write activation and verify coverage before retirement.
  PostgreSQL rebuild locks and rewrites one trusted row. Add a new nullable
  indexed column for populated fields; never reinterpret old ciphertext as
  indexed. See README § **Opt-in blind equality for text fields**.
- For numeric fields, pass exact logical types: bounded signed ints (not bool),
  finite float or exact finite Decimal with the declared precision and scale.
  Never use float to migrate Decimal or silently quantize a value. Binary takes
  bytes; email/URL retain valid exact strings. For JSON, reject duplicate keys,
  coerced keys, nonfinite values, non-JSON objects and over-limit containers;
  only nested `None` represents JSON null. Top-level `None` means SQL NULL
  on a nullable field. Check the versioned codec before any type/limit change;
  an SQL type cast is not an authenticated codec migration.
- Choose a field that preserves the model's Python type and its null, blank,
  validation, and precision semantics. Verify schema and migration behavior
  against existing data; do not assume an encrypted column can use the
  plaintext length limit or be replaced in place.
- Use only documented save, update, and bulk operations. Do not bypass the field
  codec with raw SQL, unverified ORM expressions, or plaintext writes. Do not use
  equality lookups on randomized ciphertext. If the release offers blind indexes,
  use documented normalization and match verification, and account for the
  equality information the index reveals.
- With synthetic data on the intended database, verify a read after a new write,
  reads of representative existing formats, the affected validation and query
  paths, and an unavailable backend. Confirm errors do not become empty data or
  successful writes. Generate test inputs in isolation; do not record actual
  plaintext, ciphertext, keys, or credentials in prompts, logs, commits,
  fixtures, broker messages, or task results.

## Plan migration, rotation, or recovery

- First prove the old data is readable and that the database backup and
  separately stored recovery material can be restored together in isolation.
  Keep old read keys until inventories and retained backups no longer need them.
- Use only documented tools in the matched version. If available, distinguish a
  backend-native rewrap from decrypting and encrypting a value again. Prefer an
  inventory or dry run before touching data. Check bounded batches, conflict
  handling, resumability after interruption, and that concurrent user writes are
  not overwritten. If a capability is absent, do not emulate it in a one-off
  production script.
- For E.0, use the explicitly installed PostgreSQL maintenance app and
  `crypto_rewrap` for bounded logical-route migration. Activate the target
  writer first, keep the old reader, and specify exact model, field, database,
  source and target routes. The row primitive authenticates the original raw
  ciphertext, prepares outside the row lock, locks/re-reads and compares raw
  bytes before a guarded replacement; never reproduce this with `decrypt` plus
  an unguarded save or `update`. Do not invoke it inside a transaction, switch
  routes mid-job, or use a debug query cursor. Preserve independently keyed
  blind prefixes; same-route native Vault rewrap of DCF envelopes and
  RST-specific legacy conversion are not part of this writer. Use
  the documented dry-run, status/resume, pause/cancel and bounded runner limits.
  A finished keyset scan is not evidence that a key can be retired.
- Use E.1 for authorized background work only with the explicit `[celery]`
  extra on Python 3.10–3.14, one canonical PostgreSQL alias, a dedicated
  prefork worker/queue and an operator-installed reconciliation schedule.
  Schedule one durable job with `crypto_rewrap_enqueue` and retain its UUID.
  Use `crypto_rewrap --status/--pause/--cancel` even during a broker outage.
  Use `crypto_rewrap_enqueue --resume` after correcting the cause of a pause.
  Do not manually publish batch tasks or substitute broker retries/result
  status for the durable ledger. The in-flight and pacing limits are
  PostgreSQL-local, not an external provider-wide quota or inventory.
  See README § **Optional background runner with Celery (E.1)**.
- E.3 uses Django 6.0/6.1 Tasks with the qualified django-ox worker when
  explicitly configured. Follow README § **Optional Django Tasks background
  runner (E.3)**, including the dedicated backend/physical queue, finite
  timeout and supervisor settings, and stable PostgreSQL write alias.
  Schedule/resume/reconcile with `--executor django-tasks`; existing Celery
  jobs keep their executor. Do not reassign jobs or rely on Ox retry or result
  state. Both transports share the same ledger and admission/pacing limits.
  Drain pre-E.3 dispatchers/workers before enabling E.3.
- For E.2 inventory, run the documented `crypto_inventory` against explicitly
  scoped fields and a canonical PostgreSQL alias. Treat only authenticated
  counts as evidence, and check incomplete scans, unreadable values and
  outstanding maintenance jobs/claims. A database snapshot is not a fleet fence
  or a backup inventory. Hold the deployment-level fence and enumerate every
  relevant scope independently, keep old read keys until live data and restore
  obligations are cleared, and require explicit operator approval before
  withdrawal or destruction. Never infer eligibility from a zero count alone.
- Use `VaultTransitBackend.rewrap` or `rewrap_many` only for raw Transit
  ciphertext from the same trusted named AES-256-GCM key and exact older/newer
  native versions. Native rewrap does not return plaintext; it cannot establish
  a DCF v1 envelope's authenticated inner route, policy, purpose or blind prefix.
  Do not strip the envelope, reconstruct it around unchecked bytes or bypass
  the migration writer. In strict PQC, missing historical version metadata
  must refuse the operation; never relax the security flag to rewrap.
  See README § **Inventory and operator-owned key lifecycle (E.2)** and
  § **Native Transit rotation rewrap (explicit raw bytes)**.
- Do not start a live backfill, change a live key policy, retire a key, or queue
  background operations without separate authorization and an accepted rollback
  plan. Report the exact version, supported path, test coverage, and any
  unresolved operation; do not claim readiness from a configuration check alone.
