# django-cryptic-fields

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
![GitHub License](https://img.shields.io/github/license/mes-systems/django-cryptic-fields)
![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fmes-systems%2Fdjango-cryptic-fields%2Frefs%2Fheads%2Fmain%2Fpyproject.toml)
[![Django 5.2, 6.0, 6.1](https://img.shields.io/badge/Django-5.2%20%7C%206.0%20%7C%206.1-092E20)](#local-development)

An unpublished, early encryption-backend foundation for Django applications.
Choose a named backend for synchronous or asynchronous byte operations:
local Fernet or AES-256-GCM, local XChaCha20-Poly1305 (the `xchacha` extra),
local classical RSA or ML-KEM-1024 HPKE, or Vault Transit (the `vault` extra).
An explicit envelope adapter adds an authenticated storage format and logical
key routing. The Django field API provides encrypted text, email/URL, binary,
JSON and numeric columns, with an explicit opt-in blind equality API for text.
An opt-in PostgreSQL maintenance app supports explicit logical-route migrations
with a bounded synchronous runner or separately configured Celery or Django Tasks dispatch.
Explicit authenticated inventory and native Vault rewrap of raw Transit
ciphertexts support operator-managed retirement; keys are never retired or
destroyed automatically.

## Choosing an encryption backend (post-quantum guidance)

For new data requiring long-term confidentiality, prefer AES-256-GCM when
following NIST guidance. NIST's [PQC FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
says existing applications can continue using AES-128, AES-192 and AES-256,
and recommends AES-256-GCM with a random IV as an option for PQC
submissions. DCF recommends a 256-bit encryption key for additional margin;
this is not a NIST requirement to retire AES-128.

| Backend | Recommended use |
| --- | --- |
| [`AESGCMBackend`](#local-aes-256-gcm) | Preferred local backend for NIST-aligned algorithm selection. Use a dedicated random 32-byte key and enforce the per-key nonce usage budget below. |
| [`VaultTransitBackend`](#vault-transit-optional) | Preferred when keys must stay in Vault. Ask the administrator to provision and verify the [`aes256-gcm96` Transit key type](https://developer.hashicorp.com/vault/docs/secrets/transit); the backend name alone does not determine the cipher. |
| [`XChaCha20Poly1305Backend`](#local-xchacha20-poly1305) | Alternative for distributed local writers when NIST-approved algorithms are not required. Its 256-bit key is expected to resist quantum key search, and its 192-bit nonce makes random nonce generation practical. It is not a NIST-approved algorithm. |
| `FernetBackend` | Use when compatibility with the [Fernet format](https://github.com/fernet/spec/blob/master/Spec.md) is needed. Its 32-byte secret is split into AES-128 and HMAC keys; prefer the 256-bit encryption options for new long-lived records. |
| [`MLKEM1024HPKEBackend`](#local-ml-kem-1024-hpke) | Public-key encryption with ML-KEM-1024, HKDF-SHA512 and AES-256-GCM. The PQ HPKE profile is still an IETF Internet-Draft; use only after validating provider support and recovery. |
| [`RSAOAEP256AESGCMBackend`](#local-classical-rsa) | Classical public-key compatibility with a fixed compact JWE profile. RSA is not quantum-resistant; strict mode refuses it. |

Grover's algorithm gives an idealized quadratic speedup for exhaustive key
search (roughly 2¹²⁸ quantum queries for a 256-bit key, versus 2⁶⁴ for a
128-bit key). These are not estimates of practical attack cost or a guarantee
of the authentication strength of a complete construction. NIST's FAQ
explains why practical quantum search is much more constrained. See also
[libsodium's AEAD guidance](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305)
for the ChaCha constructions.

AES is specified by [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) and
GCM by [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final). Selecting
these algorithms does not establish FIPS 140 validation or compliance for
DCF or the application's cryptographic module. Protect random keys, their
backups, key-establishment and transport mechanisms as well as ciphertext.
RSA is not quantum-resistant, even when used to wrap a symmetric key; NIST
standardizes [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) for
post-quantum key establishment. DCF delegates hybrid TLS key establishment
to the TLS provider; see the opt-in policy below. The policy does not provide
post-quantum certificate authentication.

## Enforcing NIST-aligned post-quantum guidance

This opt-in DCF policy is disabled by default. In Django's settings, set:

```python
DCF_FORCE_NIST_PQC_GUIDANCE = True
DCF_ACCEPTED_INSECURE_FALLBACKS = ()
```

Load Django settings before constructing backends and keep the policy fixed
for the process lifetime. Only a boolean flag and (when enabled) an exact
list, tuple, set or frozenset of `InsecureFallbacks` members are accepted.
Enabling the flag or changing exceptions requires rebuilding affected Vault
profiles and pools; no existing relaxed profile may survive a policy change.
Enabling this policy changes which operations are allowed; it does not
migrate ciphertext. Before enabling it, inventory existing values and keys,
preserve recovery material, and migrate any incompatible values through an
explicitly planned migration.

Without explicitly accepted exceptions, the strict policy permits only the
shipped `AESGCMBackend`, the fixed `MLKEM1024HPKEBackend` profile, and a
compliant `VaultTransitBackend`; an `EnvelopeBackend` must have only permitted
read and write routes. The separate ML-KEM public-key encryptor is also
permitted for direct encryption, not as a registry reader. Local RSA is
refused even if a TLS certificate exception is configured. Fernet,
XChaCha20-Poly1305, opaque custom registry backends and unapproved algorithms
are refused for both encryption and decryption. This is
DCF's conservative allowlist, not a claim that NIST prohibits every other
symmetric construction. The local AES-GCM per-key usage budget still applies.

**Vault transport.** HTTPS and certificate/hostname verification are mandatory
by default, with or without the flag. Strict HTTPS additionally requires
TLS 1.3,
`TLS_AES_256_GCM_SHA384`, and a negotiated hybrid ML-KEM key exchange from
`X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` (no
classical-only fallback). The TLS runtime must
support configuration and verification of the negotiated parameters before
credentials or application data are sent. In particular, the public Python
TLS controls needed by this policy are available on Python 3.15 with a
sufficiently capable OpenSSL build; older/unsupported runtimes cannot use
strict-mode Vault over HTTPS. Local AES-256-GCM remains available on
supported Python versions. See [Python TLS controls](https://docs.python.org/3.15/library/ssl.html)
and [OpenSSL supported groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/).
A trusted server certificate chain with strong authentication keys and
signatures is still required. Strong classical RSA (at least 3072 bits) and
ECDSA (P-384 or P-521) are a transitional authentication policy. Certificate
signatures must use SHA-2 (SHA-256 or larger); RSA-PSS signatures must use
MGF1 with the same digest and a salt of that digest length. This is not
post-quantum authentication; consult the
[NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines).

### Explicit policy exceptions

Use the smallest necessary set of exceptions. The setting is ignored when the
strict flag is disabled; it is not a switch to an unrestricted transport or a
list of retry strategies. It widens only the individual allowlists selected.
For example, the [Go TLS stack](https://pkg.go.dev/crypto/tls) and
[Caddy](https://caddyserver.com/docs/caddyfile/directives/tls)
do not expose a server configuration for individual TLS 1.3 cipher suites.
To permit AES-128-GCM negotiation while still requiring hybrid key exchange:

```python
from django_cryptic_fields import InsecureFallbacks

DCF_FORCE_NIST_PQC_GUIDANCE = True
DCF_ACCEPTED_INSECURE_FALLBACKS = (
    InsecureFallbacks.AES_128_GCM,
)
```

| Member | Permits only |
| --- | --- |
| `AES_128_GCM` | `TLS_AES_128_GCM_SHA256` in addition to the default TLS 1.3 suite; not AES-128 Transit keys. |
| `CHACHA20_POLY1305` | `TLS_CHACHA20_POLY1305_SHA256` in addition to the default TLS 1.3 suite; not a local or Transit backend. |
| `ECDSA_P256_CERTIFICATES` | P-256 certificate keys and the corresponding TLS server signature scheme. |
| `RSA_2048_CERTIFICATES` | RSA certificate keys of at least 2048 bits. |
| `NO_TLS_VAULT` | An explicitly configured HTTP origin at literal `127.0.0.1` or `[::1]`, optionally with a port. |
| `XCHACHA20_POLY1305` | The shipped local XChaCha20-Poly1305 backend, including envelope routes. |
| `FERNET` | The shipped local Fernet backend, including envelope routes. |

The name refers to exceptions to DCF's chosen conservative policy, not a
claim that every listed algorithm is insecure. The AES-128 exception, for
example, does not waive the hybrid ML-KEM, certificate or Transit key checks.
Go may negotiate an accepted suite even when AES-256 is available. The
certificate exceptions still require a trusted chain, hostname, validity
and approved signature hashes/parameters. There is no exception for
classical-only HTTPS key exchange, disabled peer verification, or arbitrary
TLS versions. Unknown/custom backends and unapproved Transit algorithms
remain disallowed.

`NO_TLS_VAULT` is substantially riskier: the application sends credentials and
data unencrypted, without cryptographic peer authentication. Only use it
when both services share a trusted loopback network namespace and the
administrator controls the listener and local traffic. Do not configure a CA
bundle for the HTTP origin. Hostnames (including `localhost`), private/LAN
addresses, redirects and proxy routing are not
accepted as a plaintext alternative. It does not relax the checks for HTTPS
origins, and does not cause an HTTPS failure to retry over HTTP. Removing a
previously accepted exception requires a new profile before further requests.

**Vault keys.** Strict mode requires Transit metadata under the same Vault
authentication principal and transport as the actual operation, proving a
non-derived, non-convergent `aes256-gcm96` key for the specific version.
Provision the key before use; grant the application only the existing narrowly scoped encrypt/decrypt rights and
additional `read` on that named key's metadata, including specific version
metadata if required. Do not grant create, rotate, delete or key export
capabilities. A refused, missing or ambiguous metadata reply prevents
cryptographic dispatch; no listed exception weakens the Transit key checks.
Encryption pins the verified latest key version in each request. Reads check
metadata for the version indicated by the ciphertext. If Vault cannot provide trusted
metadata for an older version, strict reads of that version fail rather than
guess its algorithm (notably older-version reads on Vault Community Edition).
A strict batch can make metadata GETs before rejecting an over-budget pinned
request, but must never send an over-budget encryption or decryption POST. See
[Transit key metadata](https://developer.hashicorp.com/vault/api-docs/secret/transit#read-key).
As with any remote KMS, the operator must trust the configured Vault authority
and prevent a key from being deleted/recreated or restored across the check
and operation. Verify recoverability before applying this policy to existing
data.

These controls are a defense-in-depth application policy. They do not make DCF
or its dependencies a FIPS 140 validated cryptographic module and do not
provide a universal post-quantum PKI guarantee.

## Local development

From a checkout, activate a virtual environment with pip 25.1+ and run:

    python -m pip install --group quality -e '.[vault,xchacha]'
    ruff check src tests
    ruff format --check src tests
    ty check --error-on-warning src tests
    python -I -m unittest discover -s tests -v

Use the latest Django patch and a Python version still maintained upstream
for new deployments. The metadata and CI bound the *target* combinations:
Django 5.2 (Python 3.10–3.14, requiring 5.2.8+ on 3.14), Django 6.0
(3.12–3.14), and Django 6.1 (3.12–3.15, requiring 6.1.3+ on 3.15).
Python 3.10 is a legacy compatibility check, not an upstream security
maintenance promise. These checks cover installation, the bytes API and
typed-field ORM behavior.
A separate installed-wheel PostgreSQL integration gate exercises real database
connections. They do not establish support for all databases, Vault versions,
or production configuration. See
[Django's Python compatibility](https://docs.djangoproject.com/en/dev/faq/install/#what-python-version-can-i-use-with-django).

## Bytes API

The raw backend APIs keep their native ciphertext formats. Use the
[envelope adapter](#dcf-v1-envelopes) only when your storage policy explicitly
selects the DCF format.

The following Fernet compatibility example creates a **disposable** key for
one process only. See [backend selection](#choosing-an-encryption-backend-post-quantum-guidance)
for recommendations for new data:

    from cryptography.fernet import Fernet
    from django_cryptic_fields import BackendRegistry, FernetBackend

    key = Fernet.generate_key()  # Example only; never regenerate durable keys.
    cipher = BackendRegistry({"local": FernetBackend(key)}, default="local")
    encrypted = cipher.encrypt(b"example")
    assert cipher.decrypt(encrypted) == b"example"

For durable data, use a persistent Fernet key from the application's secret
configuration and keep recoverable backups of the key separately from the
encrypted data. A lost key means lost access to the data. Use
[cryptography's Fernet API](https://cryptography.io/en/latest/fernet/) for
the algorithm and key format. A Fernet token exposes its creation time; do
not treat that timestamp as confidential, or use these random tokens as
lookup keys.

Callers choose a configured backend via trusted policy, optionally with
the keyword argument `backend`. Fernet still returns standard Fernet tokens.
No raw local format identifies the key: keep the backend and key association
separately in trusted configuration or metadata. There is no prefix
sniffing, trial decryption, or backend fallback. Empty
plaintext is encrypted as bytes, not used as a null sentinel. Invalid or
wrong-key ciphertext raises "InvalidCiphertextError" without a plaintext
fallback. Configuration mistakes raise "ConfigurationError". Do not log
keys or either form of application data.

Local backends never connect to Vault and do not require Django settings at
import time. Before pointing one at existing encrypted columns, verify the
format, key inventory, backups and migration plan.

### Local AES-256-GCM

Use `AESGCMBackend` with a dedicated, randomly generated key of exactly 32
**raw bytes**. Provision it once in your secret store, not at application
startup; a password, Base64 text or Fernet key is not a substitute. For
example, with `app_secrets` supplied by your deployment:

    from django_cryptic_fields import AESGCMBackend, BackendRegistry

    registry = BackendRegistry({"invoices": AESGCMBackend(app_secrets.invoice_key_bytes)},
                               default="invoices")

Each encryption draws a fresh random 12-byte nonce from the OS. The stored
bytes are `nonce || ciphertext || 16-byte tag`; the fixed associated data is
`b"django-cryptic-fields:raw:v1:aes-256-gcm"`. Callers supply neither the
nonce nor associated data. The format does not bind a value to a row or field.

Random nonces do not guarantee uniqueness. Enforce an encryption budget
across **all** processes, hosts and restarts using the same key; count each
batch item separately. The backend does not track usage. Use a fresh,
independent write key before reaching your budget, which must not exceed
2³² encryptions per key ([NIST SP 800-38D, §8.3](https://doi.org/10.6028/NIST.SP.800-38D)).
Keep the old key and its trusted read mapping for data and backups that still need it.

### Local XChaCha20-Poly1305

From a checkout, run `python -m pip install '.[xchacha]'`. This extra
provides [PyNaCl](https://pynacl.readthedocs.io/en/latest/secret/#example-with-aead),
the Python binding to libsodium. The base install and the Vault backend don't
require PyNaCl. Provision a dedicated, persistent **32-byte random key** in
your secret store. Do not reuse a password, another algorithm's key, or a key
from an unrelated storage policy.

    from django_cryptic_fields import XChaCha20Poly1305Backend

    cipher = XChaCha20Poly1305Backend(app_secrets.invoice_xchacha_key_bytes)
    token = cipher.encrypt(b"example")
    assert cipher.decrypt(token) == b"example"

The raw token is a 24-byte nonce, the ciphertext, then the full 16-byte
authentication tag (40 bytes of overhead). The fixed associated data is
`b"django-cryptic-fields:raw:v1:xchacha20-poly1305"`. Neither nonce nor
associated data is a caller argument. Sync and async calls use the same
format and key; `aencrypt` and `adecrypt` run the work off the event loop.

Each encryption draws a fresh nonce from the OS. With a functioning system
random generator, [XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)
does not need a persistent counter shared by writers; uniqueness is
probabilistic. This is **not** the 12-byte-nonce IETF ChaCha20-Poly1305
format. DCF cannot protect against key compromise or VM/process [snapshot
rollback](https://doc.libsodium.org/generating_random_data#notes) that
repeats randomness or resumes a writer with an already used nonce. If this
can happen after a restore, fence the old writers and resume encryption only
with fresh randomness and a separately provisioned new key. Keep the old
read key for existing values.

### Local asymmetric encryption

Use local asymmetric encryption only when writers should have the recipient's
public key and readers have a separate private key. The public-only
`*Encryptor` classes expose `encrypt` and `aencrypt`, not decryption. They
are not registry or envelope backends; a full `*Backend` is constructed
with a private key and derives its public key. Provision and protect keys
outside DCF; never generate replacement keys during application boot or
after recovery failures. Use dedicated key material for each profile and
retain old read keys for stored values and backups.

**Authentication boundary.** Public-key encryption does not prove which
sender created a valid record: anyone possessing the public key can
encrypt a replacement. A successfully authenticated envelope checks the
expected domain and route, but is not sender authorization, a signature,
per-row identity, replay protection or freshness. Enforce an authorized
write path separately.

### Local ML-KEM-1024 HPKE

`MLKEM1024HPKEBackend` and `MLKEM1024HPKEEncryptor` use the provider's
single-shot Base-mode HPKE suite, not a DCF implementation of a KEM or AEAD.
The fixed profile is ML-KEM-1024, HKDF-SHA512 and AES-256-GCM
(KEM/KDF/AEAD IDs `0x0042/0x0003/0x0002`); the native bytes are
`enc || ciphertext || tag`, with 1568 encapsulation bytes and a 16-byte
tag in addition to the plaintext length. The immutable context is
`b"django-cryptic-fields:raw:v1:mlkem1024-hpke-hkdf-sha512-aes-256-gcm"`.
There is no caller-supplied nonce, algorithm selection or alternate suite.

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
to load provisioned native keys; ML-KEM-1024 public keys have a 1568-byte
raw encoding and private seed encoding is 64 bytes. A missing provider
capability is a failure, never a reason to use another cipher.
ML-KEM is standardized by [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
The HPKE integration of ML-KEM is specified in the work-in-progress
[IETF draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/),
building on [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).
DCF freezes this provider profile and includes an independent Go wire
fixture. The draft can change before publication; an incompatible profile
must use a fresh, explicit DCF version/suite and reader-first migration,
not silently reinterpret ciphertext. This early package is not FIPS
validated or a claim that the draft is a final standard. Establish recovery
with the actual provider and version before using durable data.

### Local classical RSA

For classical compatibility only, use native RSA keys with modulus lengths
of 3072–8192 bits and public exponent 65537. All four RSA classes refuse
the strict PQC policy, including when it is enabled after construction.
RSA is not quantum resistant. Use separate keys for the two RSA profiles.

- `RSAOAEPBackend` and `RSAOAEPEncryptor`: short-message RSAES-OAEP with
  SHA-256, MGF1-SHA256 and the constant label
  `b"django-cryptic-fields:raw:v1:rsa-oaep-sha256"`. The body is a single
  RSA ciphertext, and the message limit is the modulus byte width minus
  66 (318 bytes for a 3072-bit key). It is not a DCF envelope suite for
  arbitrary fields; oversized input is refused rather than split or
  automatically encrypted with another algorithm.
- `RSAOAEP256AESGCMBackend` and `RSAOAEP256AESGCMEncryptor`: one compact
  JWE profile ([RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html),
  [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html)), with
  protected JSON exactly
  `{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"DCF-RSA-JWE-v1"}`.
  Each value uses a fresh random 32-byte content key and 12-byte IV,
  RSA-OAEP-SHA256/MGF1-SHA256 with the JWE empty label wraps that key,
  and AES-256-GCM authenticates the encoded protected header. The body
  has five canonical, unpadded base64url segments separated by dots,
  including an empty ciphertext segment for empty plaintext. This reader
  accepts only the fixed protected header and configured recipient size;
  it is not a general JOSE parser. Raw plaintext is limited to 17 MiB
  (room for an envelope's maximum 16 MiB value and authenticated framing).
  Envelope admission limits may be lower.

```python
from cryptography.hazmat.primitives.asymmetric import rsa
from django_cryptic_fields import (
    RSAOAEP256AESGCMBackend,
    RSAOAEP256AESGCMEncryptor,
)

# Disposable demonstration only; use separately provisioned persistent keys.
private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
writer = RSAOAEP256AESGCMEncryptor(private.public_key())
reader = RSAOAEP256AESGCMBackend(private)
assert reader.decrypt(writer.encrypt(b"example")) == b"example"
```

Both local asymmetric families have async writer/reader operations that
run the cryptographic work in a worker thread. Neither uses Vault or
requires a new runtime extra.

## Async bytes API (ASGI)

In an async Django view or other asyncio application, use
`await registry.aencrypt(data, backend=...)` and
`await registry.adecrypt(data, backend=...)`. They use the same trusted backend
selection, byte format and error contract as `encrypt` and `decrypt`. The
optional `backend=` override works the same way. Existing ciphertext can be
read in either mode with the same backend and key. This is format compatibility,
not a promise that separate encryptions yield equal tokens.

For example, a sync producer and an async consumer can share encrypted values
using the same disposable local registry:

```python
import asyncio

from cryptography.fernet import Fernet
from django_cryptic_fields import BackendRegistry, FernetBackend

# Disposable demo only. In an application reuse the configured registry and key.
cipher = BackendRegistry({"local": FernetBackend(Fernet.generate_key())}, default="local")
written_sync = cipher.encrypt(b"example")


async def exchange(written_sync: bytes) -> bytes:
    assert await cipher.adecrypt(written_sync, backend="local") == b"example"
    return await cipher.aencrypt(b"example", backend="local")


# Standalone demo. In an async view, await the coroutine instead.
written_async = asyncio.run(exchange(written_sync))
assert cipher.decrypt(written_async) == b"example"
```

Async local backend calls run in worker threads and need no Vault extra. A custom backend
can keep its `CryptoBackend` implementation. If it provides both async methods
as well, it satisfies the optional `AsyncCryptoBackend` protocol and the registry
uses those methods directly. An async-only object is not a registry backend.
For a sync-only backend, the registry runs async calls in a worker and serializes
access to that backend instance, including through aliases of the same registry.
Reuse one registry and do not call a non-thread-safe backend separately or share
it across independent registries. The fallback is not for APIs that require a
specific thread. Heavy sync traffic can delay async work on the same legacy
backend; there is no cross-mode fairness guarantee.

Cancelling a queued fallback call before dispatch drops it. Once the thread has
started the operation, cancelling the coroutine does not stop that thread or undo
its work. This fallback calls the **same backend**, not a substitute after failure.

The methods above operate on one value at a time. Inputs must be actual
bytes (genuine subclasses are accepted); a custom backend returning a non-bytes
scalar result raises `BackendUnavailableError` rather than returning that value.
For several values, use the explicit batch API below.

## Explicit batches

`BackendRegistry.encrypt_many` and `decrypt_many` take a sequence of `bytes`
and return a `list[bytes]` in input order, including repeated values. Use
`await registry.aencrypt_many(...)` and `await registry.adecrypt_many(...)` in
async code. The optional `backend=` override and ciphertext format are the same
as for single-value calls. An empty sequence returns `[]` without backend I/O;
the registry still validates the backend name. A non-sequence or non-`bytes`
item raises `TypeError` before dispatch, and an unknown backend name raises
`ConfigurationError`.

A custom backend can offer the `BatchCryptoBackend` (sync) or
`AsyncBatchCryptoBackend` (async) method pair independently. The async registry
offloads sync-only backends, using their batch pair if available. Otherwise,
without a batch pair for the requested mode, the registry calls the same backend
one item at a time.

```python
import asyncio

from cryptography.fernet import Fernet
from django_cryptic_fields import BackendRegistry, FernetBackend

# Use a disposable key for this example, not for durable data.
registry = BackendRegistry({"local": FernetBackend(Fernet.generate_key())}, default="local")
values = [b"first", b"", b"first"]
written_sync = registry.encrypt_many(values, backend="local")


async def exchange() -> list[bytes]:
    assert await registry.adecrypt_many(written_sync, backend="local") == values
    return await registry.aencrypt_many(values, backend="local")


# Standalone demo. In an async view or job, await exchange() directly.
written_async = asyncio.run(exchange())
assert registry.decrypt_many(written_async, backend="local") == values
```

Backend failures and Vault format/size preflight failures raise
`BatchOperationError` without returning any result. Its `indices` are zero-based positions in the
original sequence. They identify
confirmed failed items or positions whose results could not be verified, for
example in an ambiguous Vault chunk. An empty tuple means no position could be
attributed, which can happen when preparation times out before dispatch. It does
not prove nothing ran. `reason` is a `BatchFailureReason` enum, such as
`INVALID_CIPHERTEXT`, `INVALID_RESULT`, or `RETRYABLE_TRANSPORT`, not a message
from the backend. Omitted positions imply neither success nor dispatch. In
diagnostics, record the reason and indices, not values, request/response bodies,
credentials, or captured local variables.

A batch is not a transaction. Earlier operations may have run before a failure
or cancellation. The registry does not replay a failed batch or fall back to
another backend. Decide how to reconcile and resume work at the application
level; even a retryable transport error does not prove a request was not processed.
Keep application batches small enough to hold their inputs and outputs in memory.

Use these calls explicitly in jobs that already have a group of byte values.
They do not group ORM operations automatically or provide a migration command.
The model fields below use per-value synchronous ORM hooks.

## DCF v1 envelopes

`EnvelopeBackend` implements the same single-value and batch byte APIs
(sync and async) over a fixed `KeyringSnapshot`. Use it directly or as a
backend in a registry. Each adapter has one active write route; all configured
routes can read. Only the exact shipped classes can bind their corresponding
suites: `FernetBackend`, `AESGCMBackend`, `VaultTransitBackend`,
`XChaCha20Poly1305Backend`, `RSAOAEP256AESGCMBackend` and
`MLKEM1024HPKEBackend`. Install the matching extra for Vault or XChaCha.
The short-message RSA backend and public-only encryptors do not bind an
envelope route.
Custom backends remain available in the raw registry API, not inside this v1
adapter.

The cleartext header (`DCF\x01`, one-byte suite, uint32 big-endian logical
version, one-byte key ID length, ASCII key ID) precedes opaque native
ciphertext. The stable suite values are 1 (Fernet), 2 (AES-256-GCM),
4 (Vault Transit), 5 (`EnvelopeSuite.XCHACHA20_POLY1305`),
6 (`EnvelopeSuite.RSA_OAEP_256_AES_256_GCM`, fixed compact JWE) and
7 (`EnvelopeSuite.MLKEM1024_HPKE_AES_256_GCM`, fixed profile above). Value 3
remains reserved and unsupported; it is not an alias for 5. The header is
**unverified** until the selected backend authenticates and decrypts the
body and the adapter checks the inner frame against the expected policy,
purpose and complete header. Select readers only through the explicit
trusted route map, never by constructing a backend from header values.
There is no trial decryption, format detection, or fallback to raw ciphertext.

Before activating a new-suite writer, install any required extra and stage
its read route on **every** consumer, including background workers. Older
DCF v1 readers reject suite identifiers they do not recognize (including 5,
6 or 7 on readers predating those additions), so rollback to such readers
cannot read the new writes. Keep the previous read routes for old data and
backups.

A route is identified by its suite, logical key ID and positive version.
Use non-secret ASCII names for key IDs, policy IDs and purposes; these
identifiers have 1–63 characters, starting with a letter and containing
only letters, digits, dots, underscores or hyphens. Versions range from 1
through 2³²−1; a logical version is independent of a provider's native
version (such as Vault's `vault:vN:…`). Provision dedicated, independently
generated key material for each route, separate from raw use and unrelated
policies. A new alias, version or Python backend object is not proof of a
different key. Keep policy and purpose stable across deployments; the
adapter checks these labels but provides neither per-row binding nor
replay protection.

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

Snapshots are immutable and may contain at most 64 routes. Use a distinct
configured backend alias and object per route. Staging and activation return
new snapshots and do not mutate a running adapter. The example is not an
automatic fleet rollout, key retirement or data migration. Retain the old
read routes and keys for stored values and backups; apply the AES-GCM
[per-key usage budget](#local-aes-256-gcm) to all writes under that key.
Existing raw backend tokens and application-specific legacy ciphertexts
remain outside the envelope format; migration and legacy reading are the
consumer's responsibility.

**Limits.** `EnvelopeLimits` defaults to 1 MiB per application plaintext
(`max_plaintext_bytes`), 2 MiB per complete envelope (`max_token_bytes`),
256 items (`max_batch_items`), and 8 MiB each for total batch input and
returned output (`max_batch_bytes`). The respective configurable ceilings
are 16 MiB, 32 MiB, 1024 and 64 MiB. All four settings must be positive
integers. Native backend limits also apply. Batch processing validates the
locally checkable sizes, routes, native formats and provider request limits
for every item and group before dispatch. Authentication and the sizes of
some results can be checked only after backend work; these admission limits
are not a provider-buffer or process-memory quota. Use the adapter's direct
batch methods for bounded admission of a custom sequence. An enclosing
`BackendRegistry` may materialize that sequence first; pass only already
bounded, validated inputs when wrapping the adapter in another registry.

The adapter returns complete results in input order or no result.
Malformed/unknown envelopes and failed context checks raise
`InvalidCiphertextError` on single-value reads; non-byte inputs raise
`TypeError`, and plaintext exceeding the limits raises `ValueError`.
Backend authentication and transport failures retain their native error
contract, notably Vault permission and availability errors. For batches,
use the existing `BatchOperationError` reason and original item indices.
A failed or cancelled batch may have performed backend work and must not
be automatically replayed.

## Django text and character fields

`EncryptedTextField` and `EncryptedCharField` store authenticated DCF envelopes
in a binary column (PostgreSQL `bytea`, SQLite `BLOB`) and expose strings in
Python. Use PostgreSQL for the first supported production database path; the
SQLite tests exercise the local ORM contract, not production-scale recovery or
other database engines. Each field has an explicit, stable, non-secret policy
and purpose. The typed payload is the fixed `b"DCF-field:text\x01"` codec/version
marker followed by strict UTF-8, inside the authenticated envelope. The outer
envelope's suite and key ID/version retain
their existing meanings. No RST-specific legacy prefix or plaintext detection
is built into these fields.

Configure one application-owned resolver in Django settings to return the exact
`EnvelopeBackend` matching the requested `(policy, purpose)`; keep adapters
and key material in managed application configuration, outside migrations.
For example, where `app_envelopes` is a trusted application-owned mapping of
stable identities to preconfigured, persistent-key envelope adapters (see
[DCF v1 envelopes](#dcf-v1-envelopes)):

```python
# settings.py — app_envelopes is populated by the application's secret setup.
from django_cryptic_fields import EnvelopeBackend


def resolve_field_envelope(policy: str, purpose: str) -> EnvelopeBackend:
    return app_envelopes[(policy, purpose)]


DCF_FIELD_ENVELOPE_RESOLVER = resolve_field_envelope
```

```python
# models.py
from django.db import models

from django_cryptic_fields import EncryptedCharField, EncryptedTextField


class Note(models.Model):
    subject = EncryptedCharField(policy="notes", purpose="note.subject", max_length=80)
    body = EncryptedTextField(policy="notes", purpose="note.body", null=True, blank=True)
```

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

### Additional typed fields

All fields use the same explicit `policy`, `purpose`, resolver, binary
storage, authenticated envelope, and fail-closed ORM boundaries. A field's
logical data type is independent of its database column's binary type. Use
native Python values when assigning model attributes, not their serialized
strings or ciphertext. Exact types and configured limits are checked before
writing and again after authenticated decoding.

| Field | Logical type and limits |
| --- | --- |
| `EncryptedBinaryField` | `bytes`, optional positive `max_length` in bytes. Empty bytes are encrypted; no implicit base64/text/bytearray conversion. Non-editable by default; an application must provide an appropriate form for editable binary data. |
| `EncryptedEmailField` | `str`, positive `max_length` (default 254); Django email syntax validation for nonempty values, no identity normalization or network lookups. |
| `EncryptedURLField` | `str`, positive `max_length` (default 200); Django URL syntax validation for nonempty values, no implicit scheme or URL rewriting. |
| `EncryptedJSONField` | Exact Python JSON-compatible types (dict with string keys, list, str, int, finite float, bool; nested `None`). No custom encoders/decoders or type coercion. |
| `EncryptedSmallIntegerField` | Exact `int`, signed 16-bit. |
| `EncryptedIntegerField` | Exact `int`, signed 32-bit. |
| `EncryptedBigIntegerField` | Exact `int`, signed 64-bit. |
| `EncryptedFloatField` | Exact finite `float` (IEEE-754 binary64, including signed zero). |
| `EncryptedDecimalField` | Exact finite `decimal.Decimal`; required positive `max_digits` and nonnegative `decimal_places` not exceeding it. Reject excess precision/scale rather than rounding, preserve sign, coefficient and exponent. |

For example, model fields with a binary payload, structured metadata and an
exact monetary amount:

```python
from django.db import models

from django_cryptic_fields import (
    EncryptedBinaryField,
    EncryptedDecimalField,
    EncryptedJSONField,
)


class Payment(models.Model):
    attachment = EncryptedBinaryField(policy="billing", purpose="payment.attachment", null=True)
    metadata = EncryptedJSONField(policy="billing", purpose="payment.metadata", null=True)
    amount = EncryptedDecimalField(
        policy="billing", purpose="payment.amount", max_digits=18, decimal_places=4
    )
```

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

### Frozen typed payload formats

All these markers live *inside* the existing authenticated envelope payload.
The text version from D.0 is unchanged; Email and URL reuse it with additional
logical syntax validation. No new outer suite or backend identifiers are
introduced. Different typed formats are not interchangeable, even if a
caller uses the same policy/purpose. The codec version must be readable by
all consumers before new writes; do not reinterpret existing bytes.

| Marker (bytes) | Payload after marker |
| --- | --- |
| `DCF-field:text\x01` | Strict UTF-8 bytes. |
| `DCF-field:binary\x01` | Original bytes. |
| `DCF-field:json\x01` | Compact strict UTF-8 JSON document with the above profile limits (object insertion order retained). |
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

### ORM boundaries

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
  constraints over randomized ciphertext. Use the explicit opt-in blind index API below.
- No plaintext defaults, database defaults or secret choices in model schemas
  or migration serialization. To add an encrypted field to a populated table,
  add it nullable, backfill explicitly with the supported per-row API and verify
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
  instances or raw secret data to migrations. A model save that falls back from
  UPDATE to INSERT may encrypt twice; `update_or_create` can encrypt while a
  database lock is held, even when updating another column. Do not use it as a
  bulk rewrap/migration mechanism.
- Encrypted fields are excluded from standard Django fixture serialization,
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
configuration before use. Field hooks do not adopt, re-encrypt or retire old
data automatically.

### Opt-in PostgreSQL ORM batches

For a PostgreSQL alias, keep your Django driver and connection settings but
set `ENGINE` to `"django_cryptic_fields.db.backends.postgresql"`. No manager,
query changes, migrations, or Rust bindings are required. The standard Django
PostgreSQL engine and SQLite keep the original scalar field behavior. A project
can opt in on one alias first; switching engines does not change stored bytes.

```python
DATABASES["default"]["ENGINE"] = "django_cryptic_fields.db.backends.postgresql"

notes = list(Note.objects.only("id", "body").order_by("id"))
for body in Note.objects.order_by("id").values_list("body", flat=True).iterator(chunk_size=64):
    process(body)

Note.objects.bulk_create([Note(subject="a", body=""), Note(subject="b", body=None)])
```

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

### Explicit encrypted bulk updates

On the opt-in PostgreSQL engine, use `bulk_update_encrypted` when a set of
existing model instances already has explicit logical values to write:

```python
from django_cryptic_fields import bulk_update_encrypted

# `notes` contains existing instances with body/category assigned.
changed = bulk_update_encrypted(
    Note.objects.filter(owner_id=owner_id),
    notes,
    ["body", "category"],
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
provider group and SQL batch; keep the resolver’s returned bindings stable
through the call as well.

All SQL batches run in one transaction. If a batch fails, earlier SQL rolls
back, but completed crypto calls cannot be undone. Database errors preserve
standard Django types without details that may contain row values. Crypto runs before the
helper opens its transaction; a caller-owned outer transaction can already
hold locks. This operation is not compare-and-swap and does not check the
old ciphertext before replacing a value. Use the migration engine, not
this helper, for rewrap or race-safe key migration.

### Opt-in blind equality for text fields

`EncryptedTextField`, `EncryptedCharField`, `EncryptedEmailField` and
`EncryptedURLField` accept `blind_index="exact"` or `blind_index="ascii-ci"`.
Without this option, existing values, storage, and migrations are unchanged.
Binary, JSON and numeric fields are not supported. `exact` compares the original
UTF-8 bytes; `ascii-ci` maps only ASCII A–Z to a–z. Neither trims, composes
Unicode, canonicalizes email addresses/URLs, or changes the stored plaintext.
An empty string is searchable. SQL NULL has no index; use `__isnull` for NULL.

```python
from django.db import models
from django_cryptic_fields import BlindIndexKeyring, EncryptedEmailField
from django_cryptic_fields.blind_indexes import BlindIndexPrefix, find_blind_matches

class Contact(models.Model):
    workspace_id = models.IntegerField()
    email = EncryptedEmailField(
        policy="contact", purpose="contact.email", blind_index="exact", null=True,
    )

    class Meta:
        indexes = [models.Index(BlindIndexPrefix("email"), name="contact_email_blind")]

# Set DCF_FIELD_BLIND_INDEX_RESOLVER to a callable (policy, purpose) -> keyring.
# Obtain provisioned bytes from trusted secret configuration, not the database.
email_index_keys = BlindIndexKeyring(active_version=1, keys={1: provisioned_index_key})

def resolve_blind_indexes(policy, purpose):
    if (policy, purpose) != ("contact", "contact.email"):
        raise ValueError("Unknown index scope")
    return email_index_keys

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

**Leakage:** identical normalized values in a field/key version have identical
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
coverage before removing an old read key. No batch runner, plaintext migration,
key retirement, or automatic rewrap is performed.

## Operational maintenance: logical-route migration (E.0)

The `django_cryptic_fields.maintenance` API is opt-in. E.0 handles **logical DCF
routes** already provisioned in the field's authenticated envelope keyring. It
supports authenticated, server-side decrypt/reencrypt to the configured active
route, including local-to-Vault and Vault-to-local transitions when the current
security policy permits both routes. It does not interpret legacy RST ciphertext;
route identity includes suite, key ID and version. A Vault Transit native
`vault:vN:` version is distinct from the DCF route version. Native same-Transit-key
rewrap, changes to native key version on the same logical route, automatic
background execution, and authoritative fleet/key-retirement inventory are not
implemented by E.0. No automatic key deletion, secret rotation, deploy, worker,
or scheduled task is started by importing or installing the package.

### Prerequisites and safety contract

1. Restore a database ciphertext backup and its separate recovery material in
   an isolated environment, and verify both source and target key paths.
2. Provision the target and stage it as a reader, then activate it for **new
   writes** in the field's `DCF_FIELD_ENVELOPE_RESOLVER`. Keep the old reader.
   Fence older writer processes and in-flight write policies before evaluating
   migration completeness; never rebind a published route identity to different
   key material. Do not change the field codec, policy, purpose, normalization,
   or database schema during a job. A migration is not permission to relax the
   configured PQC policy or use a write fallback.
3. Run only on a supported PostgreSQL connection in autocommit with the
   native driver idle (no Django atomic block or explicit SQL `BEGIN`). The migration
   reads the raw stored binary value (not a Django-decrypted attribute),
   authenticates its envelope/field codec and prepares any replacement **before**
   taking a row lock. Within one short transaction it locks and re-reads the
   exact row with `SELECT ... FOR UPDATE`, compares the current raw bytes to
   the expected bytes, and writes the prepared ciphertext only if unchanged, then verifies the
   stored replacement while the same lock is held. A rewriting SQL trigger
   cannot count a different value as the committed replacement. E.0 refuses
   user-deferrable triggers on the target relation/descendants. Arbitrary
   cross-table or maintenance-table triggers that mutate the target value/PK
   at commit, and concurrent schema/search-path changes, are unsupported.
   It never encrypts an already-current row again. A conflict or deletion is
   reported rather than overwriting a concurrent user write. Provider work,
   rate-limit delays and configuration resolution are outside the row lock.
   The maintenance transaction bounds lock waits to at most five seconds
   (or a stricter existing server limit); configure finite provider and
   autocommit database statement/transport timeouts separately.
   Configuration identity must be stable; migration cannot fence a differently
   configured application process or prove secret bytes have not been rebound.
4. Disable Django debug/forced debug cursors and database/observability query
   parameter logging for maintenance; never log row payloads, ciphertext, index
   tokens, secret key material or provider exception contents. Protect the
   maintenance tables and job metadata (including bounded keyset cursors) with
   the same controls as the application data. No SQL or generic raw-storage
   write interface is exposed to application callers.

The single-row API can be used without installing the maintenance Django app:

```python
from django_cryptic_fields import EnvelopeSuite, RouteIdentity
from django_cryptic_fields.maintenance.row import RowMigration, inspect_row, migrate_row

spec = RowMigration(
    model=Contact,
    field_name="email",
    using="default",
    source=RouteIdentity(EnvelopeSuite.FERNET, "contact-old", 1),
    target=RouteIdentity(EnvelopeSuite.AES_256_GCM, "contact-new", 2),
)
# The caller supplies and authorizes this exact model/field/PK. Inspection
# authenticates stored data and performs no replacement or durable job write.
status = inspect_row(spec, authorized_contact_pk)
# Invoke only in a controlled maintenance task, not inside an atomic block.
result = migrate_row(spec, authorized_contact_pk)
```

In strict PQC mode both routes must be allowed by the actual configured policy;
for the illustrative Fernet source, migrate under an appropriately approved
compatible policy before activation of a strict policy that refuses Fernet.
Inspection and migration distinguish SQL NULL, a missing row, authenticated
non-source/target values, and conflicts from errors. Failure does not turn
ciphertext into an empty value. A blind-indexed field retains its exact
already-authenticated blind prefix; independent blind-key rebuild/retirement is
not performed. No legacy/unindexed/indexed reinterpretation is attempted.

### Standalone synchronous runner

Install `django_cryptic_fields.maintenance.apps.MaintenanceConfig` in
`INSTALLED_APPS` **only** for deployments that need the maintenance tools, then
explicitly create its control tables on the same PostgreSQL database as the
field being migrated. Set `USE_TZ=True` for the runner lease clock. The row
primitive supports ordinary unqualified table/column names, standard local
scalar integer/UUID/text primary keys (not composite keys or proxy models);
use a stable PostgreSQL schema/search path throughout the operation. The
runner refuses text PKs above 1024 characters before processing that row
rather than truncating an identifier or advancing the checkpoint:

```shell
python manage.py migrate dcf_maintenance --database default
```

This app has no mandatory task backend or Vault dependency. Choose a single canonical
Django alias for each physical database and do not point different named aliases
at the same maintenance tables. The job, fence, and target row share one
transaction domain. A single valid fenced lease admits one synchronous runner
per database; persistent database-local pacing spaces row reservation
timestamps across jobs on that database. Commit/scheduling delays can still bunch
actual provider starts, so this is not a hard calls-per-second cap. Pause/cancel fence future writes without releasing an unexpired
lease until its holder drains or the lease expires. A provider request can
finish after its lease expires; configure finite operation timeouts below the
two-minute lease where feasible and do not equate fencing with cancellation
of an external request. The job state is durable metadata, not a live
process/health probe. This is not a distributed budget across aliases or Vault profiles.
If application code leaves the maintenance connection in an open transaction,
the runner refuses to write even its final bookkeeping in that transaction.
Restore a clean connection; the previously committed lease remains recoverable
after expiry. A refusal is not a committed pause.
The job persists an immutable model/field/database/route identity, UUID, bounded
keyset cursor, counters, state and sanitized error category. The replacement and
its definitive checkpoint commit atomically, through internal ledger updates
that do not dispatch Django model-save signals. Expired claims are recoverable;
a stale worker cannot overwrite the row or advance the durable cursor.

Use explicit **logical** route tokens `suite:key-id:version` (suite names as
lowercase `EnvelopeSuite` members). First inspect one bounded read-only sample:

```shell
python manage.py crypto_rewrap --database default --model contacts.Contact --field email \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --batch-size 100 --rate-limit 20 --max-duration 30s --dry-run
```

For a live operator run after review, supply a fresh UUID generated and retained
by the operator so even a process killed before printing a result can be resumed.
For example (the values are illustrative logical identifiers, never secret keys):

```shell
python manage.py crypto_rewrap --database default --model contacts.Contact --field email \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --job-id "$JOB_ID" --batch-size 100 --rate-limit 20 --max-duration 30m
```

The job ID is printed before data processing. Subsequent invocations use the
same database and UUID, not a new job:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --status
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --max-duration 30m
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --pause
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --resume --max-duration 30m
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --cancel
```

Defaults: 100 primary keys per batch (range 1–1000), 20 paced row reservations
per second (range 1–100; not a hard provider-start cap), cooperative
30-minute invocation (maximum 1 hour; positive seconds,
or `s`, `m`, `h`). Provider-specific transport timeouts remain required; a
request already in flight can finish. A conflict retries a bounded number of
times and pauses **without advancing past the conflicted row** when unresolved.
Invalid ciphertext, a refused policy, backend unavailability or storage errors
pause with a bounded category; inspect `--status` and resolve the condition
before `--resume`. If a paused runner is still draining, retry the invocation
after it has released its lease or expired. Never use the job output as a
reason to destroy a key.

When the configured envelope has native synchronous batch support, the
runner can prepare a short window of up to 16 consecutive rows, subject to
the envelope, transport and 8 MiB library batch bounds. Only a contiguous
single reader binding with native synchronous batching, and a native active
writer, may use a window. An outer route is only a grouping hint; every row
still authenticates. Each logical phase is limited to one independent native
data request (including the Vault item/body and strict pinned-version bounds);
otherwise use paced scalar work or a shorter contiguous prefix. Preparation reads
bounded raw storage and batches logical-route decrypt and re-encrypt before
any target row locks. It does not call native Transit rewrap on a DCF
envelope: changing the logical route requires authenticating and replacing
the inner envelope context. Single-value/scalar-only operations and the
single-row public API remain available. No database backend switch is needed
for the maintenance runner.

Windows do not change the durable publication or write unit: each row still
has its own reservation, lock/compare/write verification and checkpoint in
one transaction. Permits are paced before crypto, so a native request can
start several already-admitted rows together; this is not a hard calls/s
cap. A byte-limited window may leave a prepared suffix uncommitted; it is
read afresh from the ledger's durable prefix. A permit spent on the next
contiguous PK that did not fit can be consumed once by the following
snapshot under the same live claim; no bytes or permit are carried across
conflict, stop or restart. If a window cannot form a multi-value operation,
its admitted rows use the ordinary scalar retry path with their existing
permits. Short remaining slices (two seconds or less) skip window gathering.

A failed logical multi-value response never supplies partial rows or
triggers an automatic scalar retry. On refusal or uncertain outcome the
job pauses at its existing checkpoint; after diagnosis resume the same
job. A known no-write CAS conflict can retry that row from a fresh snapshot,
but the stale prepared suffix is not committed. Each invocation pins the
application model, database alias, field and primary-key identities, storage
names and resolver/PQC policy before the first resolver call. Known change to
this configuration stops the scan with `policy_changed` rather than adopting
another scope. Use trusted, stable physical relation names and PostgreSQL
search paths; concurrent DDL or search-path retargeting is not supported.
Pause/cancel, claim expiry and policy changes fence new phases and writes.
The deadline stops new reservations and provider phases, not completion of
an in-flight request or the bounded CAS of already-completed preparations;
finite provider timeouts are still essential. If a valid native window reaches
the deadline before its next phase, the job is `ready` with the non-terminal
reason `window_deadline`: its next fresh claim runs scalar work from the
existing checkpoint rather than repeatedly gathering an unaffordable window.
This hint persists through limited slices until scan completion or an explicit
pause/resume. Recovery of a lost background claim with no progress likewise
selects scalar work on the fresh claim; a lost synchronous runner resumes
conservatively. No caught ambiguous batch failure is replayed automatically.
The maintenance migration `0004_window_deadline` only adds a status choice;
before downgrading, drain workers and complete or explicitly pause/resume jobs
with this transient reason so older code never sees an unrecognized status.
No raw value, plaintext or replacement is stored in the ledger or broker.

A dry-run reads/authenticates a limited sample but neither writes encrypted
data nor creates a durable job; it can call decrypt on the configured provider.
It is not a complete inventory; do not run uncoordinated simultaneous
dry-runs and writers because this read-only diagnostic does not claim the
durable runner lease. The command emits JSON with UUID, counts and
status (not PK/ciphertext/plaintext/key data); a `scan_finished` state means the
bounded keyset traversal exhausted its current scope, **not** authoritative
coverage of a live fleet. Schedule another explicit run only with the intended
operator recovery plan, and retain the same job ID for interruption recovery.
For a final census, use the separate authenticated inventory below; neither a
job checkpoint nor a broker acknowledgement can establish that old keys are
unused.

Even an exhausted scan is **not** authorization to retire or destroy a key.
Conflicts, new rows inserted before a cursor, old writers, different fields or
aliases, unrecognized ciphertext, and retained backups all require a separate
complete authenticated inventory and recovery check. Preserve old decrypt-only
keys, verify target decryptability, and keep recovery material in isolation.
Only an explicit operator decision after those checks can retire a key; never
infer absence of ciphertext from a prefix alone or an unavailable backend.

### Optional background runner with Celery (E.1)

Use the same PostgreSQL app and logical-route setup as the synchronous runner.
Apply the new maintenance migration explicitly. Install
`django-cryptic-fields[celery]` on a supported Python (from this checkout,
`python -m pip install '.[celery]'`). The extra uses stable
[Celery 5.7](https://docs.celeryq.dev/en/stable/history/whatsnew-5.7.html) on
Python 3.10–3.14. Python 3.15 does not install this extra's Celery dependency
and cannot register these tasks, even if Celery is installed separately. The
base package and synchronous runner still support Python 3.15. If a Vault
policy requires a TLS/runtime capability unavailable to your Celery workers,
use the synchronous runner or a separately configured Django Tasks worker on
a compatible runtime; do not lower the policy.

Choose **one** canonical alias to one physical PostgreSQL database for this
deployment of the background runner. Keep the same alias, application schema,
queue and logical routes on producer and workers. Configure a trusted private
RabbitMQ (py-amqp) or Redis broker and a queue not consumed by ordinary application
workers. For Redis, install a compatible Redis client (for example via
`celery[redis]>=5.7,<5.8`); the generic DCF extra does not choose a broker.
Restrict broker publish/consume permissions to the intended services. Use
authenticated transport and accept only JSON on the dedicated worker. DCF
declares the configured queue with its existing options, then publishes
directly to its actual name (RabbitMQ's default exchange, not an app-wide
catch-all or shared exchange binding). Broker permissions must allow this
route. A queue alias is not accepted. If Celery's automatic queue creation
is disabled, list the dedicated queue in the app's `task_queues` explicitly. Do not
put this queue on a shared or publicly writable broker. The library produces
only the identifiers described below; it cannot sanitize arbitrary messages
that other publishers inject before Celery calls the task.

In Django settings, after picking a dedicated alias/queue:

```python
DCF_MIGRATION_CELERY_APP = "project.celery.app"  # dotted Celery instance, not a module
DCF_MIGRATION_CELERY_DATABASE = "default"
DCF_MIGRATION_CELERY_QUEUE = "crypto_maintenance"
```

In that Celery application's setup, explicitly register the batch task after configuring
the app. This neither starts workers nor changes global Celery settings:

```python
from django_cryptic_fields.maintenance.celery import register_migration_tasks

register_migration_tasks(app)
```

Configure `CELERY_ACCEPT_CONTENT = ["json"]` on this app, use Celery
protocol 2 with eager execution off, and start a dedicated **prefork**
worker to enforce the task limits. Registration and publishing refuse an
app that accepts additional serialization formats:

```shell
python manage.py migrate dcf_maintenance --database default
celery -A project.celery:app worker --pool=prefork --concurrency=1 \
  --prefetch-multiplier=1 --queues=crypto_maintenance
```

After a dry-run and operator review, schedule with an explicit UUID retained
before the first attempt:

```shell
python manage.py crypto_rewrap_enqueue --database default \
  --model contacts.Contact --field email --job-id "$JOB_ID" \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --batch-size 100 --rate-limit 20 --max-in-flight 2 --max-duration 60s
```

Scheduling commits the job and immutable limits before publishing. The JSON
job report is flushed first. A second JSON line reports reserved, published
and publication-uncertain counts for the reconciliation pass, not guaranteed
broker receipt or completed migrations. Reusing the same UUID with the same
scope and limits is idempotent. Inspect and control it without a working
broker using the synchronous command's **status, pause and cancel** actions:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --status
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --pause
python manage.py crypto_rewrap_enqueue --database default --job-id "$JOB_ID" --resume
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --cancel
```

Resolve the durable error or outage before resuming. Use the background
resume command, not the standalone execution path, to preserve the limits
and fencing of a scheduled job. An in-flight provider call may still
complete after pause/cancel but the old holder cannot write afterward.

Configure the operator's scheduler to reconcile about every 15–30 seconds,
independently of any task completion. A timer that runs the one-shot command
doesn't queue reconciliation messages while the dedicated worker is absent:

```shell
python manage.py crypto_rewrap_enqueue --database default --reconcile
```

Use an external timer (for example systemd) instead of a Beat task on the
broker. Scheduled wakeups otherwise accumulate when the worker is down,
outside the durable slot limit. Keep one schedule in ordinary operation.
Concurrent reconciliation calls are safe because they reserve work under
the same DB fence. The worker task
`django_cryptic_fields.migration.batch` is internal: do not publish it
directly or append application data to the payload.

Backpressure is for **logical batches** (default 2; 1–8), including pending,
processing and due retry. One outstanding batch per job and one valid worker
lease per physical DB share the strictest active limits across jobs and
profiles in that DB. Each batch accounts for at most 100 rows by default
(1–1000) and cooperatively stops after at most 60 seconds; actual I/O
operations still need finite timeouts. Row reservations are paced across jobs
(1–100/s, default 20/s), not a precise provider-start or API-request limit.
This budget cannot coordinate different physical databases or unrelated
application/provider callers; if they share a provider quota, isolate their
profiles or allocate separate budgets. Standalone operator runs do not
compete with active background plans on the same maintenance DB; the
unleased row primitive and dry-run are not covered by this budget.

The message contains only the database alias, job UUID and an opaque delivery
UUID. No plaintext, row identifier, ciphertext, route/secret material or
task result is sent. Commit precedes publication; duplicate/late delivery
cannot take another checkpoint. A broker-side outcome can be uncertain, and
a process can die before or after a data commit. After a DB-clock cooldown
the reconciler replaces an unresolved delivery with a new UUID, with at
most five unresolved publishing attempts per logical batch. Cooldown starts
at 120 seconds and backs off to 480 seconds, each with up to 15 seconds of
jitter. Workers acknowledge late, do not request broker
requeue on child death, and do not publish their own retries; incomplete
committed claims are recovered by the reconciler after expiry. Broker
redelivery remains possible. An exhausted publication budget pauses with
`dispatch_exhausted` and stops admission of new logical batches on that
database. Already-outstanding batches can still reconcile within their own
budgets. This stops a broker outage from repeating indefinitely across a
large list of waiting jobs. Inspect the transport and durable status, then
explicitly resume or cancel each dispatch-exhausted job to reopen admission.
An error during a particular job's crypto work does not trip this circuit.
There is no exactly-once broker delivery guarantee, and stale physical
messages can remain until expiration or consumption. Bound broker retention
and queue length separately where available; monitor the dedicated queue and
the last durable progress, not the task result backend.

### Optional Django Tasks background runner (E.3)

[Django Tasks](https://docs.djangoproject.com/en/6.1/topics/tasks/) defines
how to enqueue tasks, not how to run a production worker. DCF supports this
executor with stable Django 6.0/6.1 on Linux CPython 3.12–3.15, PostgreSQL and
[django-ox 1.10.0](https://pypi.org/project/django-ox/1.10.0/) (no Redis or
RabbitMQ). Install the `django-cryptic-fields[django-tasks]` extra alongside
a supported Django version. The extra does not upgrade Django 5.2 or
configure a worker. The backport, Immediate/Dummy backends and unqualified
third-party backends are not supported for this executor.

Use one canonical PostgreSQL alias for the target rows, DCF ledger and
`OxTask` writes. Keep a stable schema and the same alias, resolver, route and
queue settings across dispatchers and workers. If you use a database router,
its unconditional write decision for the `django_ox.OxTask` model must be this
alias; do not send these task rows to a replica or change the route at runtime.
Configure finite PostgreSQL connection, lock and statement deadlines for this
maintenance connection and finite provider I/O timeouts. The publisher uses
your database connection limits; it supplies no separate network watchdog.

Add `"django_ox"` to `INSTALLED_APPS` alongside the opt-in DCF maintenance app.
Add the dedicated alias to your project's existing `TASKS` without replacing
the application's default backend. If defining `TASKS` for the first time,
also include Django's default ImmediateBackend or your ordinary backend as
the `default` entry (the maintenance task never uses it):

```python
DCF_MIGRATION_TASKS_DATABASE = "default"
DCF_MIGRATION_TASKS_BACKEND = "dcf_rewrap"
DCF_MIGRATION_TASKS_QUEUE = "crypto_maintenance"

TASKS["dcf_rewrap"] = {
    "BACKEND": "django_ox.backend.OxBackend",
    "QUEUES": ["crypto_maintenance"],
    "OPTIONS": {"MAX_ATTEMPTS": 1, "TASK_TIMEOUT": 70, "TASK_TIMEOUT_GRACE": 20},
}
```

That physical queue name must be reserved across the whole Ox task table.
Ox workers claim by queue name, not by backend alias; ordinary workers must
not select this queue or use an all-queues wildcard, even if their settings
are in another process. The DCF backend accepts no schedules, custom worker
or per-queue timeout overrides. DCF isolates **claims** to the dedicated
queue; Ox's reaper also processes expired task leases for other queues in
the same task table. If this shared cleanup is not acceptable, only use
E.3 where its task table has no ordinary tasks. Queue rows and publisher
credentials must be writable only by trusted application services.

Before enabling E.3, stop and drain every pre-E.3 background dispatcher and
worker on this ledger. Apply the schema changes and deploy executor-aware
code to both transports. Existing plans keep their original Celery owner and
publication/checkpoint state. An executor choice is fixed for the job UUID;
no settings change, resume or retry can hand a job over to another executor.
Downgrading the ledger with Django Tasks plans present is refused, rather than
silently converting them to Celery. Use Django's `migrate` command, not a
generated/raw SQL script, for this guarded migration. Do not run old
background code against an E.3 ledger. A transport switch requires an explicitly scoped new job after
stopping and draining the old one; do not reset its plan or checkpoints.

```shell
python manage.py migrate dcf_maintenance --database default
python manage.py migrate django_ox --database default
python manage.py ox_worker --database default --backend dcf_rewrap \
  --queues crypto_maintenance --concurrency 1
```

Run that worker under a process supervisor that restarts a failed/recycled
process. Use that dedicated worker configuration exactly; do not override
its timeout or recycle grace through an alternate launcher. Each Ox row
permits one attempt. The worker's cooperative timeout is 70 s with a 20 s
hard recycle grace, less than the DCF lease of 120 s. A
cooperative interruption inside the migration can pause the job with a
sanitized error; inspect the ledger and resume it after resolving the cause.
A process loss or watchdog recycle with an unfinished durable claim is
reconciled after expiration. Never use the Ox task result as proof that a
row migrated.

After the same dry-run and explicit scope approval as E.1, schedule and
retain the job UUID:

```shell
python manage.py crypto_rewrap_enqueue --database default --executor django-tasks \
  --model contacts.Contact --field email --job-id "$JOB_ID" \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2
python manage.py crypto_rewrap_enqueue --database default --executor django-tasks \
  --job-id "$JOB_ID" --resume
python manage.py crypto_rewrap_enqueue --database default --executor django-tasks --reconcile
```

Use the reconciliation command every 15–30 seconds via an external timer,
and use `crypto_rewrap --status/--pause/--cancel` as for E.1. If both
executors are in use on one ledger, give each its own one-shot timer. The
same PostgreSQL lease, row reservation pacing, logical capacity, FIFO
admission and outage circuit apply across both. Both timers must run if
both executors own runnable jobs; earlier due work reserves its place in
the admission window even when that executor's timer is temporarily down.
A faster timer cannot bypass older jobs to claim their slots. The adapter
sends only the alias, job UUID and
delivery UUID after the ledger commits. It does not requeue a failure,
expose application data, or install migrations, schedules or workers on its
own. Queue receipts and results report transport activity only. Monitor both
the dedicated queue and the DCF ledger; prune finished Ox rows under your
normal retention policy. Old ready rows from unknown publications can
remain until consumed, but their generations are fenced. The ledger's
logical slot cap is not a physical task-table row cap.

### Inventory and operator-owned key lifecycle (E.2)

Treat logical DCF route versions, native Vault key versions and blind-index
HMAC versions as three different namespaces. Rotating a Transit key does not
change the DCF route identifier encrypted inside a DCF v1 envelope. Likewise,
moving a field to a new route does not rotate its blind-index key.

An inventory authenticates and decodes each enumerated stored value, including
the inner policy and purpose and any authenticated blind-index prefix. Use
explicit Django model/field scopes; no ciphertext, field value, primary key or
key material is emitted. Inventory is read-only and can require decrypt
permission, including access to the retained readers. An unavailable reader,
malformed value, wrong domain or incomplete scan must not count as zero old
ciphertexts.

With the opt-in PostgreSQL maintenance app installed, run the census from the
beginning of each scope, for example:

```shell
python manage.py crypto_inventory --database default \
  --scope contacts.Contact.email --scope contacts.Contact.notes \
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

Treat retirement as a separate operator-controlled procedure:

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

DCF v1 includes its logical route, purpose and policy inside the authenticated
plaintext; an outer header and a successful Vault-native rewrap are not a
proof of those inner identities. The native API below deliberately operates on
raw, explicitly scoped Transit ciphertext, not ORM field storage. Do not
strip an envelope or bypass field safeguards. Use the existing authenticated
logical-route migration for DCF fields; new logical route identities require
new authenticated inner framing. Legacy data formats owned by an adopting
application must be classified and migrated within that application.

## Vault Transit (optional)

Install the `vault` extra. Configure your Vault administrator to provision a
non-derived symmetric Transit key before use. Give the application's token
only **update** on `<mount>/encrypt/<key>` and `<mount>/decrypt/<key>`,
not **create** or key administration. With create rights, Vault can create
a missing key during encryption. Keep the token and its Vault scope in your
secret manager; neither is inferred from the machine. For example, with
`app_secrets` supplied by your deployment:

    from django_cryptic_fields import BackendRegistry
    from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend

    profile = VaultProfile(address="https://vault.example.org:8200",
                           token=app_secrets.vault_token,
                           ca_bundle="/etc/service/vault-ca.pem")
    stored = BackendRegistry({"vault": VaultTransitBackend(profile, key="invoices")},
                             default="vault")
    value = stored.encrypt(b"example")
    assert stored.decrypt(value) == b"example"

The bytes are native `vault:vN:…` ciphertext (default key template), not a
DCF envelope. Select the backend, mount, namespace and key from trusted
configuration; never from an input value. This backend passes bytes via
standard Base64 to the [Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit).
It uses [hvac](https://python-hvac.org/en/stable/usage/secrets_engines/transit.html)
with Requests for synchronous calls, and native HTTPX for asynchronous calls.
Both transports are included in the `vault` extra.
It does not fetch key material. Ciphertexts remain readable across an
administrator's native rotation only while Vault permits those key versions.
Plan backup, restore and version retention before storing durable values.

#### Native Transit rotation rewrap (explicit raw bytes)

For raw Transit values originally encrypted without derivation, convergence,
AAD or custom padding, native same-key rewrap does not return plaintext to DCF.
Use a separately provisioned maintenance token with read permission on the
named key's metadata and update permission on its `rewrap` endpoint; do not
grant encrypt, decrypt, rotation, trim or key-management privileges simply
to rewrap. Construct a trusted backend for the exact existing key; this is not
a way to move values between independently named keys.

```python
rewrapped = vault_backend.rewrap(native_ciphertext, source_version=1, target_version=2)
rewrapped_batch = vault_backend.rewrap_many(
    native_ciphertexts, source_version=1, target_version=2
)
```

The operator chooses exact ascending native versions. Every invocation
requires the target to be latest at metadata approval and pins that exact
version in each request, validating the response's version and references.
An intervening administrative rotation does not silently select a newer
target. The batch API accepts at most 1024 values and 8 MiB total native input,
with the backend's existing per-request JSON size and item limits. It returns
no partial batch results; individual errors have bounded indices. The
synchronous API is for bounded maintenance work, not an ASGI loop.

The eligible key is an explicitly provisioned AES-256-GCM Transit key with
no derivation or convergence; on ordinary mode, original/latest key metadata
and version availability are checked, but historical version timestamps
are not a proof of historical algorithms. The operator must ensure the key
has always used the intended algorithm and profile. In strict PQC mode,
exact historical version evidence is required; a Vault edition that lacks
the historical metadata endpoint cannot approve the source version. Grant
the necessary read rule for that endpoint where supported. Keep the strict
flag enabled on refusal. Do not retry with a relaxed profile to work around
it. This API never rewrites DCF's authenticated inner or outer metadata.

This API neither chooses rows nor writes anything to your database. For
application-owned raw storage, use the same compare-under-lock protocol,
durable accounting and concurrency guard as the migration engine, then verify
inventory and recovery separately. A `vault:vN:` prefix alone does not prove
that a value belongs to the configured key or that it is readable. This is not a
general-purpose wrapper for arbitrary Vault key types or DCF envelopes.


**Vault batch limits.** The Vault backend sends one Transit request per chunk
in either transport. Set the keyword-only `max_batch_items` (default `128`,
range `1–1024`) and `max_batch_bytes` (default `262144` bytes, 256 KiB,
range `1–1048576`) on `VaultTransitBackend` to fit your deployment. Both limits
apply per request, not to the total input and not as promises about Vault or
proxy limits. The byte limit counts the JSON body actually sent, including
Base64 expansion for encryption, ciphertext for decryption, and framing and
references.

Before sending any chunk, the backend checks that each item fits by itself and
that every decrypt input has the expected ciphertext format. These checks do
not authenticate ciphertext. The first rejected item is reported by position,
without making a Vault request: an item that does not fit yields
`OPERATION_FAILED`, and malformed ciphertext yields `INVALID_CIPHERTEXT`.
When the outcome of an attempted request is unknown, diagnostics may cover its
entire chunk. Later chunks are not sent after an error.

**Connections.** Supply an HTTPS origin (no path or trailing slash). DCF
always verifies certificates and hostnames on HTTPS. For the sole opt-in
exception for a plaintext loopback origin, see [explicit policy exceptions](#explicit-policy-exceptions).
HTTPS uses the transport's default CA bundle unless you supply an absolute
path to a private CA bundle. Direct requests
only: no ambient proxy credentials, client certificates, or redirects.
Point to a serving endpoint, not a standby that sends 307. The configurable
`timeout` sets connect and read inactivity limits for sync calls; the async
transport bounds waiting for transport startup or handoff, large scalar codec
work, and each HTTP POST. Large scalar Base64 preparation and result
validation run in worker threads; the HTTP client remains native async. A
preparation timeout sends nothing. AppRole login and Transit are separate HTTP
requests, so this is not an end-to-end deadline. DCF does not retry the operation
or switch backends on failure. A failure after dispatch does not prove Vault
did not process it.
For single-value calls, malformed Vault ciphertext raises
`InvalidCiphertextError`. A refusal from Vault is not assumed to be data
corruption: failed permissions, TLS, unexpected responses, and malformed
remote data raise `BackendUnavailableError`;
selected availability errors raise its subclass `RetryableTransportError`.

Profiles with the same address, namespace, authentication settings, CA and timeout
share a process-local pool across backend instances and keys. No connections
open at construction. Each sync request borrows its own session. Async requests
reuse a transport on the calling event loop, not a sync session in a worker.
The eight-slot limit per profile is shared across both modes; a busy pool raises
`RetryableTransportError` without retrying the operation. There can be at most
32 retained profiles per process; exceeding this fixed budget raises
`ConfigurationError`. Use stable profiles, not one per request. A forked child
starts a new pool.

**Async lifecycle.** Use the same `VaultTransitBackend` and your deployment’s
existing static token or AppRole configuration. Create the registry during
application startup and keep it in worker application state. This helper belongs
inside a lifespan-capable ASGI wrapper, once per serving event loop. Django’s
stock `get_asgi_application()` only handles HTTP; it does not call this helper.
Without a lifespan wrapper, use deployment-owned async startup and shutdown
hooks on the same serving loop, not `AppConfig.ready()` or per-request cleanup.
Let requests and tasks using the registry drain before leaving the context:

```python
from contextlib import asynccontextmanager

from django_cryptic_fields import BackendRegistry
from django_cryptic_fields.vault import (
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
)


@asynccontextmanager
async def vault_lifespan(app_secrets):
    # All settings and secrets come from deployment, not from an HTTP request.
    profile = VaultProfile(
        address=app_secrets.vault_address,
        token=app_secrets.vault_token,
        ca_bundle=app_secrets.vault_ca_bundle,
    )
    registry = BackendRegistry(
        {"vault": VaultTransitBackend(profile, key="invoices")}, default="vault"
    )
    try:
        yield registry  # Expose it to async request handlers.
    finally:
        # On this same loop, before it stops; a cleanup timeout propagates.
        await aclose_vault_clients(profile)


async def encrypt_payload(registry: BackendRegistry, payload: bytes) -> bytes:
    return await registry.aencrypt(payload)
```

Await `aclose_vault_clients(profile)` on **each owning loop** before it stops.
It drains and closes async transports for that profile on the current loop;
omit the profile to close all async transports on that loop. It is not a
process-wide reset of credentials or a replacement for sync-session cleanup.
The example makes one cleanup attempt and lets errors propagate. If the wait
exceeds the profile timeout, `RetryableTransportError` means cleanup may still
be running on that loop. In production, handle this inside your async shutdown
hook, before reporting the lifecycle result or stopping the loop. Await cleanup
again on that loop within your deployment's shutdown deadline. If the deadline
expires or cleanup fails, surface that failure; do not resend a Transit
operation or treat a timed-out cleanup as proof the transport closed. If the transport's
close itself fails, subsequent owner-loop cleanup reports `BackendUnavailableError`
and its slot stays quarantined for that loop's lifetime. Do not retry Transit
on it or count that shutdown as successful; drain the worker and restart it.
Cancellation after a request has been sent cannot undo work on Vault. A shared
AppRole login may finish for another caller after one waiter is cancelled.

`close_vault_clients(profile)` is a synchronous, process-wide reset for that
profile, suitable for synchronous shutdown or credential rotation. It clears
cached authentication state, retires sync sessions and asks owning loops to
retire async transports; it does not wait for those async transports to close
or revoke Vault tokens. Call it from synchronous code, not directly on the
serving event loop, and still await owner-loop cleanup at ASGI shutdown.
On rotation, replace the old backends with newly configured ones. A failed or abandoned
sync transport retirement leaves its slot quarantined for the process lifetime;
reset still attempts to close other sessions. Both process-wide reset and
matching async cleanup report the persistent failure as
`BackendUnavailableError`. Healthy slots remain available; if all eight slots
are permanently quarantined, further calls fail rather than retry
indefinitely. Drain and restart the affected worker instead of retrying an
uncertain close.

**AppRole.** Instead of a static token, configure exactly one AppRole. Use
[Vault AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) with a
SecretID that can be reused for subsequent logins (not a one-use or wrapped
SecretID). Give issued tokens only the Transit permissions above. Configure
an expiring token with enough lifetime and uses for normal traffic. The
client does not unwrap, renew, or revoke credentials.

    from django_cryptic_fields.vault import VaultAppRole, VaultProfile

    profile = VaultProfile(
        address="https://vault.example.org:8200",
        approle=VaultAppRole(role_id=app_secrets.vault_role_id,
                            secret_id=app_secrets.vault_secret_id),
        ca_bundle="/etc/service/vault-ca.pem",
    )

Client construction does not log in. Sync and async calls share the same token
lease and coordinate AppRole login per profile. An active caller reauthenticates
30 seconds before the token's lease expires (halfway through leases shorter
than one minute); no background
worker is started. Admitted concurrent callers wait at most twice the profile
timeout for the shared login, without starting their own request to authenticate.
A failed login fails closed and puts later calls into a per-profile backoff
of 1 second, doubling to 30 seconds with consecutive failures. A denied
Transit operation is never replayed; a revoked or usage-exhausted token
can require an explicit pool reset. Requests already admitted keep their
own token. On SecretID rotation, replace the profile and close the old pool;
do not log or serialize profiles or credentials.

**Not included:** automatic token renewal, active-node redirects, mTLS, derived
keys, native rewrap of DCF field envelopes, or automatic key retirement.
ORM batching is available only through the opt-in PostgreSQL engine described
above; the standard engine continues using scalar field hooks.

The Vault integration workflow runs installed-wheel single and batch Transit
checks, native rewrap with a restricted ACL, and AppRole checks on a disposable TLS loopback server. Local unittest discovery still skips this
case unless `DCF_TEST_VAULT_BINARY` points to a trusted local Vault executable.
The test uses temporary credentials and never connects to an existing Vault.

## License

GNU General Public License, version 3. See [LICENSE](LICENSE).

### Agent Skill

The repository includes a [consumer Agent Skill](skills/django-cryptic-fields/SKILL.md). Open the source at the release tag or commit that matches your installed package, then use your agent's documented skill discovery flow or copy the complete `skills/django-cryptic-fields/` directory into a project skill location supported by that agent. Installing the Python package does not register the skill. Copying it does not change your agent settings.
