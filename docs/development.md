# Develop and test DCF

From a checkout, activate a virtual environment with pip 25.1+ and run:

```shell
python -m pip install --group quality -e '.[vault,xchacha]'
ruff check src tests
ruff format --check src tests
ty check --error-on-warning src tests
python -I -m unittest discover -s tests -v
```

For the supported combinations, see [compatibility](../README.md#compatibility).

The repository's GitHub Actions workflows (links target the exact source
checkout, not the contents of a source distribution) define the current installed-wheel and
integration gates: [foundation](../.github/workflows/foundation.yml),
[typed consumer](../.github/workflows/typed-consumer.yml),
[PostgreSQL](../.github/workflows/django-fields-postgresql.yml),
[Vault compatibility](../.github/workflows/vault-compatibility.yml), and
[Vault integration](../.github/workflows/vault-integration.yml). Local discovery
can skip integration tests when optional dependencies or local services are absent.
A skip does not demonstrate compatibility. The Vault live tests use a trusted
local Vault executable (`DCF_TEST_VAULT_BINARY`), temporary test credentials,
and a disposable TLS loopback server, never an existing Vault installation.
Use dedicated disposable PostgreSQL and broker services for integration tests.
Do not use production settings, data, or credentials in a test.
