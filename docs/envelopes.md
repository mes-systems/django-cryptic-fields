# Authenticated DCF envelopes

`EnvelopeBackend` exposes the [byte APIs](bytes-api.md) over an immutable
`KeyringSnapshot`. Use it directly or in a registry. One configured route writes;
all configured routes can read. A route is a suite, logical key ID and version.
Version is an integer from 1 through 2³²−1, independent of provider-native key
versions (such as Vault's `vault:vN:`). Key ID, policy and purpose are non-secret
ASCII identifiers of 1–63 characters, starting with a letter and containing only
letters, digits, dots, underscores or hyphens.

## Storage format and trust boundary

The cleartext header is `DCF\x01`, a one-byte suite, uint32 big-endian logical
version, one-byte key ID length and ASCII key ID, followed by native ciphertext.
The header is unverified until the selected backend decrypts/authenticates the
body and the adapter checks the inner frame against the expected policy, purpose
and complete header. Select readers only through the trusted route map;
never construct a backend from a received header. No trial decryption, format
detection or fallback to raw ciphertext is supported.

| Suite ID | `EnvelopeSuite` member | Exact backend class |
| --- | --- | --- |
| 1 | `FERNET` | `FernetBackend` |
| 2 | `AES_256_GCM` | `AESGCMBackend` |
| 3 | Reserved for IETF ChaCha20-Poly1305; not supported | None |
| 4 | `VAULT_TRANSIT` | `VaultTransitBackend` |
| 5 | `XCHACHA20_POLY1305` | `XChaCha20Poly1305Backend` |
| 6 | `RSA_OAEP_256_AES_256_GCM` | `RSAOAEP256AESGCMBackend` (fixed compact JWE) |
| 7 | `MLKEM1024_HPKE_AES_256_GCM` | `MLKEM1024HPKEBackend` (fixed draft HPKE profile) |

Use the corresponding `EnvelopeSuite` member. Custom backends, short-message
RSA and public-only encryptors cannot bind an envelope route. Install the
appropriate extra for Vault or XChaCha. Every route needs independently provisioned
key material, separate from raw use and unrelated policies; a distinct alias or
backend object does not establish key independence. Keep policy and purpose
stable. An envelope is neither sender authorization nor per-row binding,
freshness or replay protection.

## Add a reader before activating writers

For example, suppose an existing envelope deployment uses route v1 and
your secret manager supplies two distinct persistent AES keys. Stage the
new reader first, then activate writes only once every consumer can read
both routes:

```python
from django_cryptic_fields import (
    AESGCMBackend,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    KeyringSnapshot,
    RouteIdentity,
)

v1 = RouteIdentity(EnvelopeSuite.AES_256_GCM, "invoices", 1)
v2 = RouteIdentity(EnvelopeSuite.AES_256_GCM, "invoices", 2)
current = KeyringSnapshot(active=v1, routes={v1: "old"})
staged = current.stage(v2, "new")
backends = {
    "old": AESGCMBackend(app_secrets.invoice_v1_key_bytes),
    "new": AESGCMBackend(app_secrets.invoice_v2_key_bytes),
}

# Reader-first release: still writes v1.
reader = EnvelopeBackend(
    keyring=staged, backends=backends, policy_id="billing", purpose="invoices",
    limits=EnvelopeLimits(),
)
old_value = reader.encrypt(b"example")

# Later release, after all readers (including workers) support v2.
writer = EnvelopeBackend(
    keyring=staged.activate(v2), backends=backends,
    policy_id="billing", purpose="invoices",
)
assert writer.decrypt(old_value) == b"example"
new_value = writer.encrypt(b"example")
assert reader.decrypt(new_value) == b"example"
```

The example is a configuration transition, not automatic fleet rollout or data
migration. Snapshots contain at most 64 routes. Use a distinct alias and backend
object per route. Staging and activation return new snapshots; they do not mutate
a running adapter. Before enabling the new writer, deploy its reader and any
required extras to **every** consumer, including background workers. Older
readers that lack the suite reject new values, so rollback to those readers is
unsafe after activation. Retain the old reader/key for data and backups, and
apply the [AES-GCM usage budget](bytes-api.md#local-aes-256-gcm) to all writes.
Raw backend tokens and application-specific legacy ciphertext are outside this
format; the consumer owns their classification and migration.

## Admission limits

`EnvelopeLimits` accepts positive integers. Native backend limits also apply.

| Setting | Default | Maximum |
| --- | ---: | ---: |
| `max_plaintext_bytes` (application value) | 1 MiB | 16 MiB |
| `max_token_bytes` (complete envelope) | 2 MiB | 32 MiB |
| `max_batch_items` | 256 | 1024 |
| `max_batch_bytes` (each total input and output) | 8 MiB | 64 MiB |

Batch processing validates locally knowable route, native-format, input and
provider request limits over all items/groups before dispatch. Authentication
and some result sizes are verified after backend work. These are admission
limits, not a process memory or provider-buffer quota. Prefer direct adapter
batch calls for bounded admission of a custom sequence; wrapping it in a
registry may materialize the input first.

## Failure semantics

The adapter returns complete results in input order or no result.
Malformed/unknown envelopes and failed context checks raise
`InvalidCiphertextError` on single-value reads; non-byte inputs raise
`TypeError`, and plaintext exceeding the limits raises `ValueError`.
Backend authentication and transport failures retain their native error
contract, notably Vault permission and availability errors. For batches, follow the [batch error contract](bytes-api.md#explicit-batches).
