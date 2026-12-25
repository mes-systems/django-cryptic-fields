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
- Separate how existing values are read from how new values are written. Check
  the default and any field override. Do not add a write fallback to mask an
  outage, generate substitute production keys, silently relax guarantees, or
  treat invalid, unavailable, missing, and empty values as interchangeable.

## Change a field or query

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
- Do not start a live backfill, change a live key policy, retire a key, or queue
  background operations without separate authorization and an accepted rollback
  plan. Report the exact version, supported path, test coverage, and any
  unresolved operation; do not claim readiness from a configuration check alone.
