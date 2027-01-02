# Byte encryption APIs

Use `BackendRegistry` for explicitly selected native ciphertext formats. Use an
[`EnvelopeBackend`](envelopes.md) instead when your storage policy needs an
authenticated key route. Neither API discovers formats or tries alternate keys.

## Single values

See the [disposable AES quickstart](../README.md#get-started) for a runnable
example. For durable data, provision persistent keys and retain the trusted
association between a raw format and its original key.

Select a configured backend with the keyword argument `backend="local"` or use
its registry default. Values must be actual `bytes` (genuine subclasses are
accepted). Empty bytes are encrypted; they do not represent NULL. Wrong-key or
invalid ciphertext raises `InvalidCiphertextError`; configuration mistakes raise
`ConfigurationError`. A custom backend returning a non-bytes scalar result raises
`BackendUnavailableError`. Provider failures retain their documented error types.
Never log keys, plaintext, ciphertext or remote error bodies.

Local backends require neither Vault nor Django settings at import time. For a
durable deployment, read [backend selection and policy](security.md) first.

## Async byte operations

Call `await registry.aencrypt(data, backend="local")` and
`await registry.adecrypt(data, backend="local")` in an asyncio application.
The format, key and error contract are identical to the synchronous API, but
randomized encryptions do not produce identical tokens. For Vault, use the
[native async transport and its lifecycle hooks](vault.md#async-lifecycle).
These methods do not make Django field hooks asynchronous.

Local crypto runs in workers. A custom backend must implement `CryptoBackend`;
if it supplies both async methods (`AsyncCryptoBackend`), the registry uses
them. Otherwise, it offloads sync operations and serializes access to that
backend instance across aliases in the same registry. Reuse one registry for a
non-thread-safe backend. This adapter does not support thread-affine APIs, and
heavy sync traffic can delay async work. An async-only object is not a backend.
Cancellation before a fallback call starts drops it; cancellation after it
starts does not undo its work. There is no cross-mode fairness or automatic
retry guarantee.

## Explicit batches

The synchronous `encrypt_many` and `decrypt_many` and asynchronous
`aencrypt_many` and `adecrypt_many` accept a sequence of bytes and return a
`list[bytes]` in the same order, including repeated values. An empty sequence
returns `[]` without I/O but still validates the backend name. A non-sequence
or non-byte item raises `TypeError` before dispatch; an unknown name raises
`ConfigurationError`.

```python
import asyncio

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django_cryptic_fields import AESGCMBackend, BackendRegistry

# Standalone demo with a disposable key.
registry = BackendRegistry({"local": AESGCMBackend(AESGCM.generate_key(bit_length=256))},
                           default="local")
values = [b"first", b"", b"first"]
written = registry.encrypt_many(values)


async def exchange() -> list[bytes]:
    assert await registry.adecrypt_many(written) == values
    return await registry.aencrypt_many(values)


assert registry.decrypt_many(asyncio.run(exchange())) == values
```

In an async view or job, await `exchange()` directly instead of starting another
loop. Custom backends can implement `BatchCryptoBackend` and
`AsyncBatchCryptoBackend` independently. The async registry offloads a sync-only
backend using its sync batch pair if available. Otherwise, without a batch pair
for the requested mode, it invokes the same backend one item at a time.

Backend failures and Vault format/size preflight failures raise
`BatchOperationError` without returning results:

| Attribute | Meaning |
| --- | --- |
| `reason` | A `BatchFailureReason`, for example `INVALID_CIPHERTEXT`, `INVALID_RESULT` or `RETRYABLE_TRANSPORT`, not a remote diagnostic. |
| `indices` | Zero-based original input positions that failed or could not be verified. An empty tuple means no position could be attributed, not proof that nothing ran. |

Omitted positions do not imply success or dispatch. Log only the reason and
indices. A batch is not a transaction: an earlier operation may have run before
failure or cancellation. Never automatically replay uncertain work with another
backend or smaller scalar calls. Keep input and output bounded, and treat storage
transactions and reconciliation separately. Explicit batch calls do not group
ORM operations by themselves; see [PostgreSQL batching](postgresql-batching.md).

## Local Fernet

Use `FernetBackend` with a persistent [Fernet key](https://cryptography.io/en/latest/fernet/)
for existing-format compatibility. It returns standard Fernet tokens. The
creation timestamp is visible, and the token is not an equality lookup key.

## Local AES-256-GCM

Use `AESGCMBackend` with a dedicated random key of exactly 32 raw bytes (not a
password, Base64 text or Fernet key). Each call obtains a random 12-byte nonce
from the OS. The stable raw format is `nonce || ciphertext || 16-byte tag` with
fixed associated data `b"django-cryptic-fields:raw:v1:aes-256-gcm"`. The caller
supplies neither the nonce nor associated data. Raw ciphertext is not bound to a
row or field.

Enforce a deployment-wide encryption budget across every process, host and
restart using the same key. Count each batch item. Random nonces do not guarantee
uniqueness and DCF does not track the budget. Rotate to an independent write key
before your budget, which must not exceed 2³² encryptions per key
([NIST SP 800-38D, §8.3](https://doi.org/10.6028/NIST.SP.800-38D)). Retain the old
read mapping and key while any data or backup needs it.

## Local XChaCha20-Poly1305

Install `.[xchacha]` from your checkout for PyNaCl, the Python binding to
libsodium. The base install and Vault do not require it. Give
`XChaCha20Poly1305Backend` a separate persistent 32-byte random key.

The raw format is `24-byte nonce || ciphertext || 16-byte tag` (40 bytes of
overhead). Its fixed associated data is
`b"django-cryptic-fields:raw:v1:xchacha20-poly1305"`. A random OS nonce needs no
shared persistent counter, but uniqueness is probabilistic. This is not the
12-byte-nonce IETF ChaCha20-Poly1305 format. If a VM/process snapshot restore
could repeat randomness, fence old writers and resume encryption with fresh
randomness and a separate new key. Retain the original read key. See
[libsodium's randomness notes](https://doc.libsodium.org/generating_random_data#notes).

## Local asymmetric encryption

Use a public-only `*Encryptor` for direct `encrypt`/`aencrypt` when writers should
not decrypt. A full `*Backend` takes a private key and derives its public key.
Public-only encryptors are neither registry nor envelope backends. Provision
separate persistent keys per profile and test recovery; a missing provider
capability is a failure, not permission to change algorithms. Anyone holding the
public key can encrypt a replacement: encryption proves neither sender identity
nor authorization. Enforce those at the application write boundary.

### Local ML-KEM-1024 HPKE

`MLKEM1024HPKEBackend` and `MLKEM1024HPKEEncryptor` use the provider's fixed
single-shot Base-mode HPKE profile: ML-KEM-1024, HKDF-SHA512, AES-256-GCM
(KEM/KDF/AEAD IDs `0x0042/0x0003/0x0002`). Native bytes are
`enc || ciphertext || tag` (1568 encapsulation bytes and a 16-byte tag). The
immutable context is
`b"django-cryptic-fields:raw:v1:mlkem1024-hpke-hkdf-sha512-aes-256-gcm"`.
There is no caller-supplied nonce or alternate suite.

```python
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from django_cryptic_fields import MLKEM1024HPKEBackend, MLKEM1024HPKEEncryptor

# Disposable demonstration only. Durable keys must be provisioned and backed up.
private = MLKEM1024PrivateKey.generate()
writer = MLKEM1024HPKEEncryptor(private.public_key())
reader = MLKEM1024HPKEBackend(private)
assert reader.decrypt(writer.encrypt(b"example")) == b"example"
```

Use [cryptography's ML-KEM key APIs](https://cryptography.io/en/51.0.0/hazmat/primitives/asymmetric/mlkem/)
to load native keys (1568-byte raw public key and 64-byte private seed).
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) standardizes ML-KEM, but the
HPKE integration is the work-in-progress
[IETF draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/),
based on [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html). DCF freezes this
profile and tests it against an independent Go wire fixture. A future
incompatible profile requires a new explicit suite/version and reader-first
migration, not reinterpretation of existing bytes. Prove provider capability and
recovery before durable use.

### Local classical RSA

RSA is not quantum resistant. Both profiles accept native 3072–8192-bit RSA
keys with exponent 65537, use separate keys, and refuse strict PQC policy even
if enabled after construction.

- `RSAOAEPBackend` and `RSAOAEPEncryptor`: short-message RSAES-OAEP using SHA-256,
  MGF1-SHA256 and label `b"django-cryptic-fields:raw:v1:rsa-oaep-sha256"`.
  The body is a single RSA ciphertext; plaintext is limited to the modulus byte
  width minus 66 (318 bytes for a 3072-bit key). Oversize input is refused. This
  profile is not an envelope suite for arbitrary field payloads.
- `RSAOAEP256AESGCMBackend` and `RSAOAEP256AESGCMEncryptor`: a fixed compact JWE
  profile ([RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html),
  [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html)). Protected JSON is
  exactly `{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"DCF-RSA-JWE-v1"}`.
  Each value uses a fresh 32-byte content key and 12-byte IV; RSA-OAEP-SHA256/
  MGF1-SHA256 with the JWE empty label wraps the key, and AES-256-GCM authenticates
  the encoded header. Five canonical unpadded base64url segments are separated
  by dots, including an empty ciphertext segment for empty plaintext. The reader
  accepts only the fixed header and configured recipient size, not arbitrary
  JOSE. Raw plaintext is limited to 17 MiB; envelope limits also apply.

```python
from cryptography.hazmat.primitives.asymmetric import rsa
from django_cryptic_fields import RSAOAEP256AESGCMBackend, RSAOAEP256AESGCMEncryptor

# Disposable demonstration only; use separately provisioned persistent keys.
private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
writer = RSAOAEP256AESGCMEncryptor(private.public_key())
reader = RSAOAEP256AESGCMBackend(private)
assert reader.decrypt(writer.encrypt(b"example")) == b"example"
```

Both asymmetric families use worker threads for async crypto and require no
additional runtime extra.
