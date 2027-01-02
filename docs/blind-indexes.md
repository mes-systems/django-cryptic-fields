# Blind equality indexes

`EncryptedTextField`, `EncryptedCharField`, `EncryptedEmailField` and
`EncryptedURLField` accept `blind_index="exact"` or `blind_index="ascii-ci"`.
Without this option, existing values, storage, and migrations are unchanged.
Binary, JSON and numeric fields are not supported. `exact` compares the original
UTF-8 bytes; `ascii-ci` maps only ASCII A–Z to a–z. Neither trims, composes
Unicode, canonicalizes email addresses/URLs, or changes the stored plaintext.
An empty string is searchable. SQL NULL has no index; use `__isnull` for NULL.

## Configure a field and verify matches

Configure the [field envelope resolver](fields.md#create-an-encrypted-model)
with a separate persistent encryption key for `("contact", "contact.email")`.
The following fragments also use an independently provisioned HMAC index key
(`provisioned_index_key`), a caller-authorized workspace ID and an email supplied
to search. In `models.py`, define the field and expression index:

```python
from django.db import models
from django_cryptic_fields import EncryptedEmailField
from django_cryptic_fields.blind_indexes import BlindIndexPrefix


class Contact(models.Model):
    workspace_id = models.IntegerField()
    email = EncryptedEmailField(
        policy="contact", purpose="contact.email", blind_index="exact", null=True,
    )

    class Meta:
        indexes = [models.Index(BlindIndexPrefix("email"), name="contact_email_blind")]
```

In settings/configuration, obtain the provisioned HMAC key bytes from trusted
secret configuration rather than the database, and set the index resolver:

```python
from django_cryptic_fields import BlindIndexKeyring

email_index_keys = BlindIndexKeyring(active_version=1, keys={1: provisioned_index_key})


def resolve_blind_indexes(policy, purpose):
    if (policy, purpose) != ("contact", "contact.email"):
        raise ValueError("Unknown index scope")
    return email_index_keys


DCF_FIELD_BLIND_INDEX_RESOLVER = resolve_blind_indexes
```

After applying the model migration, search from your application code with
`Contact` imported from the app's models. Derive `authorized_workspace_id` from
the caller's authorized scope, not an unchecked request parameter.

```python
from django_cryptic_fields.blind_indexes import find_blind_matches

matches = find_blind_matches(
    Contact.objects.filter(workspace_id=authorized_workspace_id), "email", provided_email,
)
```

Provision independent random 32-byte HMAC keys. Never use Django `SECRET_KEY`,
its fallback keys, an envelope key, a password, or a key stored alongside the
index. A keyring is a snapshot with an active write version and up to eight
configured read versions. It rejects missing versions, repeated keys and malformed
configuration. The package cannot attest that separately configured secret bytes
were generated independently. Ordinary encrypted reads need only the envelope
provider. Indexed non-null writes and verified searches require the index resolver.

## Query scope and bounds

`BlindIndexPrefix` is a fixed `SUBSTR(column, 1, 44)` expression for a **non-unique**
B-tree index on PostgreSQL or SQLite; it is not a trusted lookup. The search helper
uses the same expression against the supplied, already authorization-filtered,
ordinary unsliced model queryset and all configured key versions. Plain row
filters (`Q`, `Exists` and relation joins) are supported. Querysets with slices,
annotations/aliases, window or aggregate predicates, grouping, DISTINCT (including
DISTINCT ON), combinations, `extra`, raw/projection queries, or explicit row
locks are refused before selecting candidates or resolving keys. Adding a blind
WHERE predicate to such an operation could widen the authorized row set. Use an
ordinary outer row-filtered queryset containing an explicit authorization
predicate if an application needs more complex selection semantics.

The helper pins the queryset's database once, decrypts candidates and compares
normalized original field values, including in the event of a token collision.
Tampered selected ciphertext raises. It returns `list[BlindIndexMatch]`, immutable
snapshots of `pk` and `value` (neither appears in their representation), not a
queryset or model instance. These reflect one verified read, bypass model hooks,
and are not a guarantee of later authorization or current equality; any later
model lookup must reapply authorization and recheck the value when needed.

The default candidate limit is 100 (maximum 1024); the total verified UTF-8
budget is 16 MiB. Overflow raises `BlindIndexCandidateLimitError`, never an
incomplete result. These are row/verification bounds, not a bound on database
execution cost or driver ciphertext buffering. In ASGI,
`await sync_to_async(find_blind_matches, thread_sensitive=True)(...)` keeps the
synchronous Django boundary off the loop.

## Leakage and storage format

Identical normalized values in a field/key version have identical
prefixes, even across tenants sharing the same field. Queryset tenant filters are
access controls, not cryptographic index domain separation. The database can see
frequency, version, candidate access patterns and ciphertext length. Do not opt in
for low-entropy or especially sensitive domains where that is unacceptable; never
publish a lookup oracle or log prefixes, query parameters, values, or keys. An
untrusted database can omit data, and DCF does not authenticate result completeness
or bind records to primary keys. Do not infer uniqueness, authorization, join,
ordering, substring, or range-query semantics from a blind index.

The v1 prefix is `b"DCF-bi\x01" || mode:u8 || key_version:u32be || HMAC-SHA256`.
The HMAC covers `b"DCF-blind-hmac\x01"`, the policy and purpose (each prefixed by
its one-byte ASCII length), mode (0 exact, 1 ASCII), the 4-byte version, then the
normalized UTF-8 bytes. The entire prefix also appears inside the authenticated
DCF envelope, before the existing text codec payload. The SQL representation is
`prefix || randomized_envelope`. It is one atomic field value; only the
pre-existing ORM write paths are supported. Size limits include the additional
prefix. An ordinary (unindexed) DCF ciphertext does not become an indexed value.

## Change an index or rotate its key

Do not change the mode or enable indexing on a populated column with `AlterField`.
Add a new nullable indexed field with a distinct stable purpose and expression
index, backfill it through explicit application writes, verify coverage, and
then switch the search. No keys are stored in migrations.

For key rotation, first stage the new read version on **all** search processes,
then activate it for writers while retaining the old read keys. Do not reuse a
version for a different key. On PostgreSQL, `rebuild_blind_index(Contact, "email", pk)`
locks and reads one row, verifies existing ciphertext, and re-encrypts the same
logical value with the current prefix and envelope writer in one transaction.
It returns `False` for a current index or SQL NULL and raises on a missing row or
error. It does not change model fields through signals, scan the table, modify
other columns, or implement authorization. Only call it in a trusted job using
an authorized primary key. Provider calls can hold the row lock; run bounded
batches outside request paths. SQLite supports search/ordinary writes but refuses
row-locked rebuilds. Stop old-version writers and verify database and recovery
coverage before removing an old read key. The row helper does not scan or migrate plaintext, retire keys, or automatically
rewrap. See [retirement checks](inventory.md).
