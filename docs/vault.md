# Configure Vault Transit

Install the `vault` extra (`python -m pip install '.[vault]'` from your checkout).
If enforcing strict PQC, follow the additional [transport and key policy](security.md#enforce-nist-aligned-post-quantum-guidance).

## Configure a profile

Configure your Vault administrator to provision a
non-derived symmetric Transit key before use. Give the application's token
only **update** on `<mount>/encrypt/<key>` and `<mount>/decrypt/<key>`,
not **create** or key administration. With create rights, Vault can create
a missing key during encryption. Keep the token and its Vault scope in your
secret manager; neither is inferred from the machine. For example, with
`app_secrets` supplied by your deployment:

```python
from django_cryptic_fields import BackendRegistry
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend

profile = VaultProfile(address="https://vault.example.org:8200",
                       token=app_secrets.vault_token,
                       ca_bundle="/etc/service/vault-ca.pem")
stored = BackendRegistry({"vault": VaultTransitBackend(profile, key="invoices")},
                         default="vault")
value = stored.encrypt(b"example")
assert stored.decrypt(value) == b"example"
```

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

## Batch limits

The Vault backend sends one Transit request per chunk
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
Strict PQC mode can make metadata GETs to verify the pinned version and wire
budget, but never sends an over-budget data POST (see [Vault key policy](security.md#vault-key-policy)).
When the outcome of an attempted request is unknown, diagnostics may cover its
entire chunk. Later chunks are not sent after an error.

## Connections

Supply an HTTPS origin (no path or trailing slash). DCF
always verifies certificates and hostnames on HTTPS. For the sole opt-in
exception for a plaintext loopback origin, see [explicit policy exceptions](security.md#explicit-policy-exceptions).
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

## Async lifecycle

Use the same `VaultTransitBackend` and your deployment's
existing static token or AppRole configuration. Create the registry during
application startup and keep it in worker application state. This helper belongs
inside a lifespan-capable ASGI wrapper, once per serving event loop. Django's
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

## AppRole

Instead of a static token, configure exactly one AppRole. Use
[Vault AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) with a
SecretID that can be reused for subsequent logins (not a one-use or wrapped
SecretID). Give issued tokens only the [Transit permissions](#configure-a-profile). Configure
an expiring token with enough lifetime and uses for normal traffic. The
client does not unwrap, renew, or revoke credentials.

```python
from django_cryptic_fields.vault import VaultAppRole, VaultProfile

profile = VaultProfile(
    address="https://vault.example.org:8200",
    approle=VaultAppRole(role_id=app_secrets.vault_role_id,
                        secret_id=app_secrets.vault_secret_id),
    ca_bundle="/etc/service/vault-ca.pem",
)
```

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

Automatic token renewal, active-node redirects, mutual TLS, and derived keys
are not supported. For the disposable integration scope, see
[development tests](development.md). For field batching, use the
[opt-in PostgreSQL engine](postgresql-batching.md).

## Native Transit rotation rewrap

For raw Transit values originally encrypted without derivation, convergence,
AAD or custom padding, native same-key rewrap does not return plaintext to DCF.
Use a separately provisioned maintenance token with read permission on the
named key's metadata and update permission on its `rewrap` endpoint; do not
grant encrypt, decrypt, rotation, trim or key-management privileges simply
to rewrap. Construct a trusted backend for the exact existing key; this is not
a way to move values between independently named keys.

With the trusted `vault_backend`, supply the original raw `native_ciphertext`
or `native_ciphertexts` sequence. For example:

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
no derivation or convergence. In ordinary mode, original/latest key metadata
and version availability are checked, but historical version timestamps
are not a proof of historical algorithms. The operator must ensure the key
has always used the intended algorithm and profile. In strict PQC mode,
exact historical version evidence is required; a Vault edition that lacks
the historical metadata endpoint cannot approve the source version. Grant
the necessary read rule for that endpoint where supported. Keep the strict
flag enabled on refusal. Do not retry with a relaxed profile to work around
it. This API never rewrites DCF's authenticated inner or outer metadata.

This API neither chooses rows nor writes to your database. For application-owned
raw storage, use a compare-under-lock protocol and durable accounting comparable
to the [field migration engine](migration.md); verify inventory and recovery
separately. Native raw rewrap is not a DCF field migration. A `vault:vN:` prefix alone does not prove
that a value belongs to the configured key or that it is readable. This is not a
general-purpose wrapper for arbitrary Vault key types or DCF envelopes.
