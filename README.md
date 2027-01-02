# django-cryptic-fields

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
![GitHub License](https://img.shields.io/github/license/mes-systems/django-cryptic-fields)
![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fmes-systems%2Fdjango-cryptic-fields%2Frefs%2Fheads%2Fmain%2Fpyproject.toml)
[![Django 5.2, 6.0, 6.1](https://img.shields.io/badge/Django-5.2%20%7C%206.0%20%7C%206.1-092E20)](#compatibility)

Django Cryptic Fields (DCF) encrypts bytes and Django model fields using explicitly configured keys and
backends. Local encryption needs no Vault service. Authenticated envelopes add
logical key routing; PostgreSQL integrations offer opt-in ORM batching and
operator-controlled data migration.

This is an early, unpublished package (`0.1.0.dev0`). Install and read the
source at the exact commit or release tag you use. DCF does not provision keys,
migrate application-specific legacy ciphertext, or automatically retire keys.

## Get started

From the root of your chosen source checkout, install the package in your
Python environment:

```shell
python -m pip install .
```

For a standalone demonstration, encrypt and decrypt bytes with AES-256-GCM:

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django_cryptic_fields import AESGCMBackend, BackendRegistry

# Disposable demonstration key; never generate durable keys at startup.
key = AESGCM.generate_key(bit_length=256)
registry = BackendRegistry({"local": AESGCMBackend(key)}, default="local")
assert registry.decrypt(registry.encrypt(b"example")) == b"example"
```

For durable data, provision persistent random keys in your secret store,
verify recovery, and enforce the [key usage and security requirements](docs/security.md).
For Django models, start with [encrypted fields](docs/fields.md); they require
an explicitly configured envelope resolver and stable field identities.

## Documentation

| If you want to… | Read |
| --- | --- |
| Choose a backend or enforce post-quantum policy | [Backend selection and policy](docs/security.md) |
| Encrypt bytes, use async APIs or explicit batches | [Byte encryption APIs](docs/bytes-api.md) |
| Route old and new ciphertext to the correct keys | [Authenticated envelopes](docs/envelopes.md) |
| Configure models, field types, forms and queries | [Encrypted Django fields](docs/fields.md) |
| Batch PostgreSQL ORM operations and literal updates | [PostgreSQL batching](docs/postgresql-batching.md) |
| Search encrypted text by equality | [Blind equality indexes](docs/blind-indexes.md) |
| Configure Vault, AppRole, connections or raw Transit rewrap | [Vault Transit](docs/vault.md) |
| Migrate encrypted fields between logical routes | [Migration runbook](docs/migration.md) |
| Use Celery or Django Tasks for migration | [Background migration](docs/background-migration.md) |
| Inventory ciphertext and plan key retirement | [Inventory and retirement](docs/inventory.md) |
| Contribute and run tests | [Development](docs/development.md) |
| Publish a reviewed package release | [Releasing](docs/releasing.md) |

These documentation links are relative to the source repository. The source distribution includes the Markdown documentation and skill; wheel
metadata includes this README, not those files.
If reading installed package metadata, open the
[DCF source repository](https://github.com/mes-systems/django-cryptic-fields),
select the exact commit or tag for your installation, and open the named
`docs/` files. The default branch may describe a different version.

## Compatibility

The supported combinations are defined by [`pyproject.toml`](pyproject.toml)
and the CI workflows. Choose maintained upstream runtimes for new deployments.

| Django | Python |
| --- | --- |
| 5.2 | 3.10–3.14 (5.2.8+ on Python 3.14) |
| 6.0 | 3.12–3.14 |
| 6.1 | 3.12–3.15 (6.1.3+ on Python 3.15) |

Python 3.10 is a legacy compatibility check, not an upstream security
maintenance promise. PostgreSQL is the production database path; SQLite
covers local scalar ORM behavior, not maintenance or production recovery.
Other databases are not established by these tests.

| Extra | Purpose |
| --- | --- |
| `xchacha` | Local XChaCha20-Poly1305 |
| `vault` | Vault Transit, including native async HTTP |
| `celery` | Background migration on Python 3.10–3.14 |
| `django-tasks` | Qualified Django 6.0/6.1 worker with django-ox on Linux CPython 3.12–3.15 |

Install only the required extras from your checkout, for example
`python -m pip install '.[vault]'`. Strict Vault over HTTPS requires a
compatible TLS runtime; see [post-quantum policy](docs/security.md).

## Local development

Follow the [development guide](docs/development.md) to install the quality
checks and run tests from a source checkout.

## Agent Skill

The [consumer Agent Skill](skills/django-cryptic-fields/SKILL.md) helps coding
agents integrate DCF safely. Use the complete skill directory from the matching
source revision with your agent's documented skill discovery flow. Installing
the Python package does not register the skill or change agent settings.

## License

[GNU General Public License, version 3](LICENSE).
