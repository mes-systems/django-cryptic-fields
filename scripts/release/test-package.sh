#!/usr/bin/env bash
# Test optional integrations, installed public types, source distribution and
# audit the installed runtime dependency set; none of these rebuild release bytes.
set -euo pipefail

wheel=$1
sdist=$2
venv="$RUNNER_TEMP/release-package"
uv venv --python "$(command -v python)" "$venv"
py="$venv/bin/python"
uv pip install --python "$py" --only-binary cryptography "$wheel"
"$py" -I -c "from importlib.util import find_spec; from django_cryptic_fields import XChaCha20Poly1305Backend; assert find_spec('nacl') is None and find_spec('hvac') is None and find_spec('celery') is None"
uv pip install --python "$py" --only-binary cryptography "$wheel[vault]"
"$py" -I -m unittest discover -s tests -v
uv pip install --python "$py" --only-binary cryptography,PyNaCl,cffi "$wheel[vault,xchacha]"
"$py" -I -m unittest discover -s tests -v
uv pip install --python "$py" "$wheel[celery,django-tasks]" 'celery[redis]>=5.7,<5.8'
uv pip check --python "$py"
"$py" -I tests/test_migration_celery.py contract

# Run the existing typed-consumer entry point against the installed release wheel.
uv venv --python "$(command -v python)" "$RUNNER_TEMP/ty"
uv pip install --python "$RUNNER_TEMP/ty/bin/python" ty==1.5.0
consumer_dir="$(mktemp -d "$RUNNER_TEMP/release-consumer.XXXXXXXX")"
cp .github/typed-consumer/*.py "$consumer_dir/"
(
    cd "$consumer_dir"
    unset PYTHONPATH
    export TY_UV=off
    touch ty.toml
    "$py" -I check.py "$RUNNER_TEMP/ty/bin/ty"
)

# A temporary wheel built by pip from the exact published sdist validates
# source installability. It is not retained or substituted for the release wheel.
uv venv --python "$(command -v python)" "$RUNNER_TEMP/release-sdist"
s_py="$RUNNER_TEMP/release-sdist/bin/python"
uv pip install --python "$s_py" --only-binary cryptography --build-constraint scripts/release/build-constraints.txt "$sdist"
uv pip check --python "$s_py"
"$s_py" -I -m unittest discover -s tests -v

# Audit the concrete environment, including extras; the yet-unpublished release
# itself is intentionally not looked up in the public advisory database.
uv pip freeze --strict --exclude django-cryptic-fields --python "$py" > "$RUNNER_TEMP/release-dependencies.txt"
uv venv --python "$(command -v python)" "$RUNNER_TEMP/release-audit"
uv pip install --python "$RUNNER_TEMP/release-audit/bin/python" --require-hashes -r scripts/release/audit-requirements.txt
"$RUNNER_TEMP/release-audit/bin/pip-audit" --strict --no-deps --disable-pip -r "$RUNNER_TEMP/release-dependencies.txt"
