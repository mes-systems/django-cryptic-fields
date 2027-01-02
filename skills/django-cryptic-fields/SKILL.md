---
name: django-cryptic-fields
description: Integrate django-cryptic-fields in a consuming Django project. Use when selecting a backend, changing encrypted fields or queries, using batch APIs, or planning key migration, rotation or recovery. Verify the installed version before changing code or data.
---

# Integrate django-cryptic-fields safely

## Establish the supported contract

1. Identify the resolved package version, Python, Django, database backend and
   extras. For a source install, identify the exact commit. Read the matching
   source and tests; never infer released capabilities from the default branch.
2. Locate models, resolver configuration, secret references, migration history
   and relevant writers/readers (including admin, forms, tasks and bulk ORM
   paths). Do not inspect real secret material or field values for inventory.
3. If any required API or configuration is not supported by that version, stop
   the affected part of the task and report the gap. A passing SQLite smoke test
   does not establish PostgreSQL/provider readiness or vice versa.

The repository's README is the entry point. From the consumer's Python
installation, view its wheel metadata with:

```shell
python -c "from importlib.metadata import metadata; print(metadata('django-cryptic-fields')['Description'])"
```

The full `docs/` corpus and this skill are available in the source distribution
of versions that include them, not in wheel runtime data. Open the
[DCF source repository](https://github.com/mes-systems/django-cryptic-fields)
at the exact matching release tag or commit. Paths below refer to that DCF
source, not the consumer's repository. For an older version with only a
README, use its corresponding sections. Never substitute unreleased APIs.

When installing a published distribution, follow the consumer verification in
`docs/releasing.md` for that version: compare the exact file's approved
production SHA-256, verify its PEP 740 proofs with the expected repository,
and check the release workflow, source revision and both SLSA/Publish
predicates. For a GitHub Release download, also verify the native immutable
release and each exact downloaded asset using the documented GitHub CLI checks;
PyPI Publish proof is not GitHub release proof. TestPyPI evidence is not
production evidence. Missing or mismatched
evidence is an unresolved provenance check; successful verification establishes
origin and integrity, not application safety or suitability.

## Apply the right boundary

| Task | Read in the matching DCF source | Non-negotiable check |
| --- | --- | --- |
| Select a backend or enforce PQC | `docs/security.md`, `docs/bytes-api.md` | Approve exact algorithms, key ownership and recovery; enforce AES-GCM usage budget or XChaCha restore safety. Strict refusal is not permission to lower policy, add an unapproved exception, or retry with another backend. |
| Raw, async or batch bytes | `docs/bytes-api.md`, `docs/envelopes.md` | Use configured routes, never sniff prefixes or try alternate keys. Preserve order and distinguish invalid, unavailable, empty and missing values. Batches do not return partial results; never replay an uncertain operation. |
| Configure Vault | `docs/vault.md` | Reuse stable profiles, verify TLS and actual Transit key capabilities, bound I/O, and await cleanup on every owning async event loop after draining. Do not use a client per field/request or invent automatic renewal. |
| Add or change model fields | `docs/fields.md` | Keep stable distinct policy/purpose identities; use logical Python values and resolvers backed by secret configuration. No key material in migrations; never convert populated plaintext or other codec columns in place. |
| Improve ORM throughput | `docs/postgresql-batching.md` | Opt in per supported PostgreSQL alias; keep resolver/bindings stable within a batch. Non-null stock `update`/`bulk_update` remain unsupported. Use the explicit literal update helper only with an authorized queryset and assigned values; not as a race-safe rewrap. |
| Search encrypted text | `docs/blind-indexes.md` | Separate HMAC keyring, explicit normalization, authorized row scope, verified plaintext candidates. Prefix equality is not a trusted match or uniqueness/authorization guarantee. Evaluate cross-tenant equality leakage. |
| Rewrap or rotate | `docs/migration.md`, `docs/background-migration.md`, `docs/inventory.md` | Stage readers everywhere, fence old writes, prepare outside locks and compare raw bytes under lock before replacing. A scan checkpoint or queue result is not inventory or retirement proof. |
| Native Transit rewrap | `docs/vault.md` | Raw ciphertext for the same trusted named AES-256-GCM key and exact versions only; never strip/reconstruct a DCF envelope or relax strict metadata requirements. |

Public-only asymmetric encryptors cannot act as envelope or registry readers;
public-key encryption does not prove sender identity. Django async ORM still
executes synchronous field hooks. `dumpdata` is not a ciphertext backup and
fixture restore can clear omitted nullable fields. Use verified database
ciphertext backups and separately protected recovery material.

## Verify before changing data

- Exercise supported write/read operations, old formats, relevant validation and
  queries, NULL versus authenticated empty values, and provider unavailability
  with synthetic data on the intended database/provider configuration. Confirm
  failure cannot masquerade as an empty value or successful write.
- For migration, verify restore in isolation, scoped dry-run, bounded work,
  compare-under-lock conflict handling and same-job recovery. For background
  processing, use the documented executor, physical queue, scheduler and durable
  ledger; do not directly publish internal tasks or substitute broker retries.
- Treat unknown requests, incomplete inventories and unsettled claims as
  unresolved. Only retire runtime read access after a complete authenticated
  inventory under a deployment-level fence and a separate backup/recovery
  audit; destruction is independently authorized.
- Never place actual plaintext, ciphertext, keys, credentials or provider
  exception bodies in prompts, logs, commits, fixtures, broker messages or
  task results. Use the package's sanitized errors and counts (batch reason and
  indices), not captured local variables.

Do not start a live backfill, rotate policy, retire keys or enqueue background
work without separate authorization and an accepted rollback plan. Report the
exact version, supported path, test coverage and unresolved operations.
