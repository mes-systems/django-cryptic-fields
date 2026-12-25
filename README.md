# django-cryptic-fields

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
![GitHub License](https://img.shields.io/github/license/mes-systems/django-cryptic-fields)
![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fmes-systems%2Fdjango-cryptic-fields%2Frefs%2Fheads%2Fmain%2Fpyproject.toml)
[![Django 5.2, 6.0, 6.1](https://img.shields.io/badge/Django-5.2%20%7C%206.0%20%7C%206.1-092E20)](#local-development)

An unpublished, early encryption-backend foundation for Django applications.
This slice provides explicit named backend routing and standard Fernet
encryption for bytes, plus an optional Vault Transit backend.
It does not provide Django model fields, an automatic storage format, key
rotation tooling, or a migration engine yet.

## Local development

From a checkout, activate a virtual environment with pip 25.1+ and run:

    python -m pip install --group quality '.[vault]'
    ruff check src tests
    ruff format --check src tests
    ty check --error-on-warning src tests
    python -I -m unittest discover -s tests -v

Use the latest Django patch and a Python version still maintained upstream
for new deployments. The metadata and CI bound the *target* combinations:
Django 5.2 (Python 3.10–3.14, requiring 5.2.8+ on 3.14), Django 6.0
(3.12–3.14), and Django 6.1 (3.12–3.15, requiring 6.1.3+ on 3.15).
Python 3.10 is a legacy compatibility check, not an upstream security
maintenance promise. These checks cover installation and this bytes API,
not Django ORM, database, all Vault versions, or production compatibility. See
[Django's Python compatibility](https://docs.djangoproject.com/en/dev/faq/install/#what-python-version-can-i-use-with-django).

## Bytes API

This example creates a **disposable** key for one process only:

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
the keyword argument "backend". Tokens here are raw Fernet bytes without any
backend or key identifier; persist the backend choice separately if using
more than one. There is no prefix sniffing or backend fallback. Empty
plaintext is encrypted as bytes, not used as a null sentinel. Invalid or
wrong-key ciphertext raises "InvalidCiphertextError" without a plaintext
fallback. Configuration mistakes raise "ConfigurationError". Do not log
keys or either form of application data.

The local adapter depends on cryptography, never connects to Vault, and
does not require Django settings at import time. Do not point it at
existing encrypted database columns until explicit format compatibility,
key inventory, backups, and your migration plan are verified.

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
standard Base64 to the [Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
using [hvac](https://python-hvac.org/en/stable/usage/secrets_engines/transit.html).
It does not fetch key material. Ciphertexts remain readable across an
administrator's native rotation only while Vault permits those key versions.
Plan backup, restore and version retention before storing durable values.

**Connections.** Supply an HTTPS origin (no path or trailing slash); TLS
verification is mandatory. The default uses the Requests trust bundle.
For private PKI, pass the absolute path to the CA bundle. Direct requests
only: no ambient proxy credentials, client certificates, or redirects.
Point to a serving endpoint, not a standby that sends 307. The configurable
`timeout` applies to connect and read inactivity, not end-to-end wall time.
No automatic operation replay, alternate backends, key lookup, or writes on failure.
Malformed Vault ciphertext raises `InvalidCiphertextError`. A refusal from
Vault is not assumed to be data corruption: failed permissions, TLS,
unexpected responses, and malformed remote data raise `BackendUnavailableError`;
selected availability errors raise its subclass `RetryableTransportError`.

Profiles with the same address, namespace, authentication settings, CA and timeout
share a process-local pool across backend instances and keys. No connections or
optional packages are needed at construction. Each active request borrows
its own session. The process caps a profile at eight sessions total (idle,
active, opening, or closing). When busy, it fails immediately with a
`RetryableTransportError` without attempting another connection. There can
be at most 32 retained profiles per process; exceeding this fixed budget
raises `ConfigurationError`. Use stable profiles, not one per request, and
close unused ones. On shutdown or credential
rotation call `close_vault_clients(profile)` (from the same module): idle
sessions are closed and in-flight sessions retire on return. Replace old
backends with newly configured ones; clearing a pool does not revoke a
token. The child of a fork starts a new pool.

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

Client construction does not log in. The first call uses one login per
profile. An active caller reauthenticates 30 seconds before the token's
lease expires (halfway through leases shorter than one minute); no background
worker is started. Admitted concurrent callers wait at most twice the profile
timeout for the shared login, without starting their own request to authenticate.
A failed login fails closed and puts later calls into a per-profile backoff
of 1 second, doubling to 30 seconds with consecutive failures. A denied
Transit operation is never replayed; a revoked or usage-exhausted token
can require an explicit pool reset. Requests already admitted keep their
own token. On SecretID rotation, replace the profile and close the old pool;
do not log or serialize profiles or credentials.

**Not included:** automatic token renewal, active-node redirects, mTLS, derived
keys, rewrap tools, or ORM adoption.

The Vault integration workflow runs installed-wheel Transit and AppRole
checks on a disposable TLS loopback server. Local unittest discovery still skips this
case unless `DCF_TEST_VAULT_BINARY` points to a trusted local Vault executable.
The test uses temporary credentials and never connects to an existing Vault.

## License

GNU General Public License, version 3. See [LICENSE](LICENSE).

### Agent Skill

The repository includes a [consumer Agent Skill](skills/django-cryptic-fields/SKILL.md). Open the source at the release tag or commit that matches your installed package, then use your agent's documented skill discovery flow or copy the complete `skills/django-cryptic-fields/` directory into a project skill location supported by that agent. Installing the Python package does not register the skill. Copying it does not change your agent settings.
