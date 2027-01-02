# Inventory encrypted values and retire keys

Treat logical DCF route versions, native Vault key versions and blind-index
HMAC versions as three different namespaces. Rotating a Transit key does not
change the DCF route identifier encrypted inside a DCF v1 envelope. Likewise,
moving a field to a new route does not rotate its blind-index key.

## Inspect scoped storage

An inventory authenticates and decodes each enumerated stored value, including
the inner policy and purpose and any authenticated blind-index prefix. Use
explicit Django model/field scopes; no ciphertext, field value, primary key or
key material is emitted. Inventory is read-only and can require decrypt
permission, including access to the retained readers. An unavailable reader,
malformed value, wrong domain or incomplete scan must not count as zero old
ciphertexts.

With the opt-in PostgreSQL maintenance app installed, run the census from the
beginning of each scope, for example in the consuming project directory (replace model/field scopes and
actual database alias with the approved scope):

```shell
python manage.py crypto_inventory --database default \
  --scope contacts.Contact.email --scope notes.Note.body \
  --batch-size 100 --max-rows 5000 --rate-limit 20 --max-duration 5m
```

All declared scopes share one read-only REPEATABLE READ database snapshot.
Only permanent ordinary tables with their declared single-column primary key
are supported; this census refuses partitioned/inherited layouts, debug SQL
logging, ambient transactions and RLS-filtered reads. It pins the selected
relations with ACCESS SHARE locks before establishing the snapshot, preventing
concurrent TRUNCATE/rewrite while allowing ordinary DML. It takes no row locks. It holds a
bounded read transaction while decrypting the values; consider the impact
on vacuum and give the provider finite timeouts. Do not use this as a routine
unbounded production table scan. Defaults are 100 primary keys per batch
(1–1000), a 5000-row total budget (1–1,000,000), 20 row starts per second
(1–100) and a cooperative five-minute duration (positive seconds or s/m/h,
up to one hour). At a limit, the report marks the applicable scope incomplete.
Do not resume at a cursor for the final evidence; enlarge a controlled budget
or enumerate distinct scopes under the same external fence. A single field
that exceeds the maximum row/time/rate budget cannot be fully certified by
this command: repeating it reads the same prefix. Large single-field
segmented verification requires a separately designed, externally fenced
procedure; do not infer completeness from repeated partial scans. There is
also an aggregate cardinality limit of 4096 route/native/blind-version groups.
The read-only API is
`django_cryptic_fields.maintenance.inventory.scan_inventory(using, scopes, limits=...)`
with `InventoryScope` and `InventoryLimits`.

## Interpret the report

The command emits only aggregate JSON: `complete` describes traversal of the
listed scopes, not successful authentication or eligibility; inspect
`unreadable_rows`, each scope's counts and `stop_reason`, and the ledger
observation. Nonzero exit indicates a refused or incomplete/unreadable
inventory. A zero exit is never a retirement decision. The ledger contains
booleans for unsettled jobs, unresolved errors, live/expired leases, reserved
batches and scheduled plans across the database; null means that its state
could not be established. These are snapshot observations, not current
proof of workers being drained. Blind-index versions are authenticated as
part of the prefix, not recomputed: the report does not prove availability of
each HMAC key or the correctness of its equality tokens.

Do not mistake inventory for authorization or for a write fence. Even a
complete PostgreSQL snapshot covers only the declared fields and one database
at its snapshot time, and cannot prove that other databases, old writers,
external stores, backups or in-flight tasks are safe.

## Retire a key only after verification

Retirement is a separate operator-controlled procedure:

1. Provision the new active writer and all necessary read-only recovery
   bindings. Deploy readers everywhere before switching writes; turn off old
   write/fallback paths, including old application processes, workers, scripts
   and other services. Drain their transactions and in-flight operations;
   fence old versions at the actual deployment and credential boundaries.
   Never revoke the old reader only because migration has started.
2. Run the existing durable logical-route jobs. Pause/cancel and resolve
   outstanding failures and reconcile outstanding batch descriptors and the
   physical maintenance lease. A job that has exhausted its scan may still
   have missed inserts before its cursor. Keep a documented migration/alert
   deadline for stalled jobs, not an automatic expiry of access to data.
3. Establish and hold a deployment-level write/configuration fence for the
   final inventory. Enumerate *all* relevant databases, tables, encrypted
   fields, other storage and formats, including any external legacy
   containers. Repeat from the beginning of each scope, not from a migration
   cursor. Check report completeness, authenticated route/version counts,
   unreadable/invalid entries, unresolved jobs and claims. Every live scope
   must have zero values requiring the retiring key. Confirm the new route
   actually decrypts the migrated values; also exercise a synthetic
   encrypt/decrypt canary for each active writer on the deployed runtime.
4. Separately verify backup retention and recovery obligations. Restore a
   representative backup in isolation and prove decryptability with the
   necessary old and new recovery keys. Recheck all deployment and inventory
   evidence under the fence before changing the read mapping. For an
   application-owned keyring, build a new configuration without that old
   reader only after explicit operator approval. Keep isolation and retention
   of recovery material distinct from availability in the live application.
5. Removal from runtime is not key destruction. Keep recovery access for as
   long as any retained backup or restore process requires it; any destructive
   key deletion, trim or minimum-decryption-version change is a separately
   authorized Vault/operator operation. DCF never automatically mutates the
   keyring, disables a Vault key version, lowers policy or destroys keys.

For native Vault versions, [raw Transit rewrap](vault.md#native-transit-rotation-rewrap)
is distinct from this [logical-route migration](migration.md). A native rewrap
or cleartext prefix alone cannot establish the authenticated inner DCF identity.
Do not strip/reconstruct envelopes or bypass field safeguards. Application-specific
legacy formats must be classified and migrated within the adopting application.
