# Encrypted Django fields

Built-in encrypted fields store authenticated [DCF envelopes](envelopes.md) in
binary columns (PostgreSQL `bytea`, SQLite `BLOB`) and expose logical Python
values. Each field uses a stable, non-secret `policy` and `purpose`. No legacy
ciphertext or plaintext detection is built into these fields. See
[database compatibility](../README.md#compatibility).

## Create an encrypted model

This standalone example uses a new disposable Django project and its default
SQLite database, only to demonstrate the scalar field contract. For production,
use the supported PostgreSQL configuration and verify recovery on that database.
Do not run the following key generation or database setup against existing data.

1. In an empty directory with DCF installed, create the project and app:

   ```shell
   python -m django startproject demo .
   python manage.py startapp notes
   ```

2. In the same shell, with command tracing disabled, generate two independent
   demonstration keys. Keep them unchanged for all later commands. The database
   and these temporary keys are disposable; losing the keys makes the data
   unreadable. For durable deployments, provision the keys once in a managed
   secret store and never generate replacements on startup.

   ```shell
   export DCF_DEMO_SUBJECT_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
   export DCF_DEMO_BODY_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
   ```

3. Append this configuration to `demo/settings.py`. The resolver creates an
   envelope lazily after Django settings have loaded and reuses it per field.
   The two field identities and keys are separate. Do not construct backends
   during settings import.

   ```python
   import os
   from functools import lru_cache

   from django_cryptic_fields import (
       AESGCMBackend,
       EnvelopeBackend,
       EnvelopeSuite,
       KeyringSnapshot,
       RouteIdentity,
   )

   DEBUG = False
   INSTALLED_APPS += ["notes"]


   @lru_cache(maxsize=2)
   def resolve_field_envelope(policy: str, purpose: str) -> EnvelopeBackend:
       env_name = {
           ("notes", "note.subject"): "DCF_DEMO_SUBJECT_KEY",
           ("notes", "note.body"): "DCF_DEMO_BODY_KEY",
       }[(policy, purpose)]
       key = bytes.fromhex(os.environ[env_name])
       route = RouteIdentity(EnvelopeSuite.AES_256_GCM, purpose, 1)
       return EnvelopeBackend(
           keyring=KeyringSnapshot(active=route, routes={route: "write"}),
           backends={"write": AESGCMBackend(key)},
           policy_id=policy,
           purpose=purpose,
       )


   DCF_FIELD_ENVELOPE_RESOLVER = resolve_field_envelope
   ```

4. Set `notes/models.py` to:

   ```python
   from django.db import models

   from django_cryptic_fields import EncryptedCharField, EncryptedTextField


   class Note(models.Model):
       subject = EncryptedCharField(policy="notes", purpose="note.subject", max_length=80)
       body = EncryptedTextField(policy="notes", purpose="note.body", null=True, blank=True)
   ```

5. Create the schema and open Django's shell:

   ```shell
   python manage.py makemigrations notes
   python manage.py migrate
   python manage.py shell
   ```

6. In the Django shell, confirm ordinary writes and fresh reads preserve empty
   strings and SQL NULL as different values:

   ```python
   from notes.models import Note

   empty = Note.objects.create(subject="Example", body="")
   missing = Note.objects.create(subject="No body", body=None)
   empty.refresh_from_db()
   missing.refresh_from_db()
   assert empty.subject == "Example"
   assert empty.body == ""
   assert missing.body is None
   assert Note.objects.filter(pk=missing.pk, body__isnull=True).exists()
   assert not Note.objects.filter(pk=empty.pk, body__isnull=True).exists()
   ```

   The assertions pass without exposing field ciphertext. When finished, discard
   only the disposable project/database and unset the demonstration environment
   variables. In a real app, retain recoverable keys and follow the
   [AES-GCM usage budget](bytes-api.md#local-aes-256-gcm) across writers. Use
   [authenticated envelopes](envelopes.md) for staging new read/write routes.

## Field identities and forms

Give distinct logical fields distinct `(policy, purpose)` identities; keep
these unchanged during field/model renames. System checks conservatively
reject distinct field definitions sharing that identity, including models
whose table/column names coincide (they could be routed to separate databases). A matching envelope does not
prevent replay or swapping two records of the same field/context. Enforce
application authorization and use dedicated key material, storage protection and
backups. `EncryptedCharField` requires a positive `max_length`; text fields accept an
optional one. It bounds logical Unicode code points on writes and reads, not
encrypted bytes. Inventory existing values before lowering it. UTF-8 and
envelope size limits independently constrain the stored value. Every non-null
string, including empty or ciphertext-looking strings, is encrypted.
`None` is SQL NULL only when the field is nullable; it is not an alias for an
empty string, tampered ciphertext, or a backend failure. Standard nullable
Django form fields may normalize blank form input to `None`; direct ORM writes
retain the distinction. The default field forms preserve whitespace and redact
rejected input from the standard validators' error metadata (including numeric
range `show_value`; safe length/limit counts remain). Custom
form classes, validators, messages, templates and application diagnostics are
responsible for protecting plaintext; never log bound secret form data.

## Field types and validation

All fields use the same explicit `policy`, `purpose`, resolver, binary
storage, authenticated envelope, and fail-closed ORM boundaries. A field's
logical data type is independent of its database column's binary type. Use
native Python values when assigning model attributes, not their serialized
strings or ciphertext. Exact types and configured limits are checked before
writing and again after authenticated decoding.

| Field | Logical type and limits |
| --- | --- |
| `EncryptedTextField` | `str`, optional positive `max_length` (Unicode code points). |
| `EncryptedCharField` | `str`, required positive `max_length` (Unicode code points). |
| `EncryptedBinaryField` | `bytes`, optional positive `max_length` in bytes. Empty bytes are encrypted; no implicit base64/text/bytearray conversion. Non-editable by default; an application must provide an appropriate form for editable binary data. |
| `EncryptedEmailField` | `str`, positive `max_length` (default 254); Django email syntax validation for nonempty values, no identity normalization or network lookups. |
| `EncryptedURLField` | `str`, positive `max_length` (default 200); Django URL syntax validation for nonempty values, no implicit scheme or URL rewriting. |
| `EncryptedJSONField` | Exact Python JSON-compatible types (dict with string keys, list, str, int, finite float, bool; nested `None`). No custom encoders/decoders or type coercion. |
| `EncryptedSmallIntegerField` | Exact `int`, signed 16-bit. |
| `EncryptedIntegerField` | Exact `int`, signed 32-bit. |
| `EncryptedBigIntegerField` | Exact `int`, signed 64-bit. |
| `EncryptedFloatField` | Exact finite `float` (IEEE-754 binary64, including signed zero). |
| `EncryptedDecimalField` | Exact finite `decimal.Decimal`; required positive `max_digits` and nonnegative `decimal_places` not exceeding it. Reject excess precision/scale rather than rounding, preserve sign, coefficient and exponent. |

Validate logical values separately from the independently bounded envelope
byte size. Integer fields do not accept `bool`. Floats and decimals do not
accept other numeric types or non-finite values. Decimal precision is checked
against the exact value's digits and exponent, not the current decimal context;
values such as `Decimal("1.2300")` preserve trailing zeros, and signed zero
preserves its sign. Do not silently quantize on migration or update.
Email and URL fields encrypt empty strings rather than converting them to
NULL; set `blank`/`null` according to Django's intended form/model behavior.
Standard numeric forms parse their input to the declared Python type and
compare Decimal tuples and float bit patterns when detecting changed values;
direct ORM assignment remains strict. A default numeric or JSON form cannot
represent blank input in a non-nullable column. Custom forms and validators remain responsible
for their own behavior and secret-safe diagnostics.

JSON's first profile deliberately reserves top-level `None` for SQL NULL on a
nullable field; a top-level JSON `null` document is unsupported. Nested JSON
nulls round-trip normally. Duplicate object members in an authenticated payload,
non-string keys, custom objects, cyclic containers, non-finite numbers and
lone Unicode surrogates are refused. Container nesting is limited to 64 levels
and integer components to 512 decimal digits. Nonempty literal `null` in the
standard JSON form is refused, rather than silently clearing a SQL column.
An optional blank form input can represent SQL NULL when the field is nullable
(and blank). A nonempty number that underflows to zero is refused rather than
silently changed; normal finite binary64 rounding and signed zero are retained.
Escaped JSON NULs are valid string content; raw unescaped control characters
are not. Do not assume a stored
JSON object can be queried by key or transformed in SQL inside ciphertext.

## Typed payload reference

All these markers live *inside* the existing authenticated envelope payload.
The v1 text marker is unchanged; Email and URL reuse it with additional
logical syntax validation. No new outer suite or backend identifiers are
introduced. Different typed formats are not interchangeable, even if a
caller uses the same policy/purpose. The codec version must be readable by
all consumers before new writes; do not reinterpret existing bytes.

| Marker (bytes) | Payload after marker |
| --- | --- |
| `DCF-field:text\x01` | Strict UTF-8 bytes. |
| `DCF-field:binary\x01` | Original bytes. |
| `DCF-field:json\x01` | Compact strict UTF-8 JSON document with the [JSON profile limits](#field-types-and-validation) (object insertion order retained). |
| `DCF-field:int16\x01`, `DCF-field:int32\x01`, `DCF-field:int64\x01` | Exactly 2, 4 or 8 bytes of signed big-endian two's-complement integer. |
| `DCF-field:float64\x01` | Exactly 8 bytes of finite big-endian binary64. |
| `DCF-field:decimal\x01` | Sign byte 0 or 1, signed 8-byte big-endian exponent, then nonempty ASCII coefficient digits (no leading zero unless coefficient is exactly `0`; trailing zeros retained). |

The authenticated codec ID is not a substitute for context separation:
continue using unique stable policy/purpose pairs and dedicated routes/keys.
Before changing a field's type or reducing a logical limit, inventory and
validate existing values, migrate into an explicitly configured typed field,
and keep the existing ciphertext recoverable. Do not cast an encrypted binary
column in-place and expect a codec transformation. All size limits include
the authenticated codec marker; the envelope's independent provider limits
still apply.

## Supported ORM operations

- Use ordinary model `save()`/`create()`, `save(update_fields=...)`, and
  `bulk_create` for non-null writes. The model remains plaintext in memory;
  equal writes are separately encrypted. `update_fields` that excludes a field
  must not encrypt that value. A failed SQL transaction may still have done
  earlier cryptographic work.
- `QuerySet.update` and `bulk_update` cannot write non-null encrypted values or
  expressions. Explicit nullable clear (`update(body=None)`) is permitted.
  Ordinary reads, `values`/`values_list`, refreshing and deferred field loads
  decode logical Python values. Django async ORM executes synchronous field hooks in worker
  threads; do not directly load a deferred value from the event loop or assume
  native async Vault requests inside field hooks.
- Only `isnull` is supported as a lookup. Do not query encrypted ciphertext by
  equality, transformations, ordering, distinct, aggregation, arbitrary SQL
  expressions or raw SQL. A Django field cannot globally prevent unsupported
  SQL operations on an encrypted column. Do not create indexes or uniqueness
  constraints over randomized ciphertext. Use [blind equality indexes](blind-indexes.md) when appropriate.

## Change a populated model

No plaintext defaults, database defaults or secret choices in model schemas or
migration serialization. To add an encrypted field to a populated table, add it
nullable, backfill explicitly with the supported per-row API and verify
recoverability. The normal Django `AlterField(null=False)` path prepares an
implicit NULL even without a default, which this field deliberately rejects.
On PostgreSQL, a reviewed migration can use `SeparateDatabaseAndState` with
an explicit `ALTER TABLE ... ALTER COLUMN ... SET NOT NULL` after verifying
no NULL rows remain, plus a matching Django state operation. This is a schema
change only; do not write raw plaintext. Ordinary non-null table creation is
supported. Do not convert an existing populated plaintext TextField/CharField
in place with `AlterField`: the schema editor can cast or copy the raw
column without field write hooks. Use a separate nullable encrypted column
and an explicit, reviewed per-row migration. Never add keys, resolver
instances or raw secret data to migrations.

A model save that falls back from
UPDATE to INSERT may encrypt twice; `update_or_create` can encrypt while a
database lock is held, even when updating another column. Do not use it as a
bulk rewrap/migration mechanism.

## Backups and verification

Encrypted fields are excluded from standard Django fixture serialization,
but `dumpdata` may still materialize and decrypt them. It is not a raw backup
or a promise of zero provider calls. Do not restore these models with
`loaddata` or a serialize/deserialize round-trip: an omitted nullable field
may overwrite an existing encrypted value with SQL NULL; omitted required
fields may fail. Non-null raw fixture writes are rejected. Use verified
database ciphertext backups and separate recovery material instead.

Installed-wheel tests exercise both PostgreSQL engines with real ORM I/O and
local AES envelopes. A disposable PostgreSQL/Vault test also exercises the
opt-in batch engine with strict TLS and an approved AES-256 Transit key. The
SQLite Vault job verifies that an unapproved AES-128 key is refused without
encryption or a database write. These fixtures do not establish historical
Vault version availability or prove every provider profile; verify the intended
configuration before use. Field hooks do not migrate or retire old data. Use the [migration runbook](migration.md).
For read and write throughput on PostgreSQL, see [opt-in batching](postgresql-batching.md).
