# django-cryptic-fields

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![ty](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ty/main/assets/badge/v0.json)](https://github.com/astral-sh/ty)
![GitHub License](https://img.shields.io/github/license/mes-systems/django-cryptic-fields)
![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fmes-systems%2Fdjango-cryptic-fields%2Frefs%2Fheads%2Fmain%2Fpyproject.toml)
[![Django 5.2, 6.0, 6.1](https://img.shields.io/badge/Django-5.2%20%7C%206.0%20%7C%206.1-092E20)](#local-development)

An unpublished, early encryption-backend foundation for Django applications.
This slice provides explicit named backend routing and standard Fernet
encryption for bytes. It does not provide Django model fields, an automatic
storage format, key rotation, a Vault integration, or a migration engine yet.

## Local development

From a checkout, activate a virtual environment with pip 25.1+ and run:

    python -m pip install --group quality .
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
not Django ORM, database, Vault, or production compatibility. See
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

## License

GNU General Public License, version 3. See [LICENSE](LICENSE).

### Agent Skill

The repository includes a [consumer Agent Skill](skills/django-cryptic-fields/SKILL.md). Open the source at the release tag or commit that matches your installed package, then use your agent's documented skill discovery flow or copy the complete `skills/django-cryptic-fields/` directory into a project skill location supported by that agent. Installing the Python package does not register the skill. Copying it does not change your agent settings.
