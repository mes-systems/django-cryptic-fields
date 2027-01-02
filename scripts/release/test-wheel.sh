#!/usr/bin/env bash
# Install and test the exact distribution supplied by the release build.
set -euo pipefail

wheel=$1
venv=$2
uv venv --python "$(command -v python)" "$venv"
py="$venv/bin/python"
constraints="$venv/constraints.txt"
printf 'Django%s\n' "${DJANGO_RANGE:- >=5.2,<6.2}" | tr -d ' ' > "$constraints"
if [ -n "${CRYPTO_FLOOR:-}" ]; then
    printf 'cryptography==%s\n' "$CRYPTO_FLOOR" >> "$constraints"
fi
uv pip install --python "$py" --only-binary cryptography -c "$constraints" "$wheel"
uv pip check --python "$py"
"$py" -I -m unittest discover -s tests -v
if [ -n "${XCHACHA_EDGE:-}" ]; then
    if [ "$XCHACHA_EDGE" = floor ]; then
        printf '%s\n' 'PyNaCl==1.6.2' >> "$constraints"
    fi
    uv pip install --python "$py" --only-binary cryptography,PyNaCl,cffi -c "$constraints" "$wheel[xchacha]"
    uv pip check --python "$py"
    "$py" -I - "$GITHUB_WORKSPACE/tests" <<'PY'
import sys
import unittest
from importlib.util import find_spec

assert find_spec("hvac") is None and find_spec("nacl") is not None
sys.path.insert(0, sys.argv[1])
for name in ("test_xchacha_raw", "test_xchacha_contract"):
    suite = unittest.defaultTestLoader.loadTestsFromName(name)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.testsRun or not result.wasSuccessful() or result.skipped:
        raise SystemExit(1)
PY
fi
