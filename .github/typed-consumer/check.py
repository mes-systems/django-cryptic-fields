"""Check the installed wheel and its public types from a separate consumer directory."""

import json
import subprocess
import sys
from importlib.metadata import distribution
from importlib.util import find_spec
from pathlib import Path


def check_marker() -> None:
    wheel = distribution("django-cryptic-fields")
    marker = next(
        (file for file in wheel.files or () if file.as_posix() == "django_cryptic_fields/py.typed"),
        None,
    )
    if marker is None:
        raise SystemExit("Installed wheel does not record django_cryptic_fields/py.typed.")

    installed_marker = Path(str(wheel.locate_file(marker))).resolve()
    spec = find_spec("django_cryptic_fields")
    if (
        not installed_marker.is_relative_to(Path(sys.prefix).resolve())
        or not installed_marker.is_file()
        or spec is None
        or spec.origin is None
        or Path(spec.origin).resolve().parent != installed_marker.parent
    ):
        raise SystemExit("py.typed must be part of the imported package in the wheel environment.")


def check_consumer(ty: str) -> None:
    command = [
        ty,
        "check",
        "--project",
        ".",
        "--config-file",
        "ty.toml",
        "--python",
        sys.executable,
        "--error-on-warning",
        "--color",
        "never",
        "--no-progress",
    ]
    subprocess.run([*command, "--output-format", "concise", "valid.py"], check=True)

    result = subprocess.run(
        [*command, "--output-format", "gitlab", "invalid.py"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 1:
        raise SystemExit(
            f"Expected ty diagnostic exit 1, got {result.returncode}: {result.stdout}{result.stderr}"
        )

    try:
        diagnostics = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(
            f"ty did not produce JSON diagnostics: {result.stdout}{result.stderr}"
        ) from error
    actual = [
        (
            item["check_name"],
            Path(item["location"]["path"]).resolve(),
            item["location"]["positions"]["begin"]["line"],
        )
        for item in diagnostics
    ]
    expected = [
        ("invalid-argument-type", Path("invalid.py").resolve(), line)
        for line in (14, 18, 22, 26, 30, 34, 39, 44, 48, 54)
    ]
    if actual != expected:
        raise SystemExit(
            f"Expected invalid-argument-type only at invalid.py:14,18,22,26,30,34,39,44,48,54; got: {result.stdout}"
        )
    print(
        "External wheel type contract passed; ty rejected invalid bytes, roles, field and bulk update arguments."
    )


if __name__ == "__main__":
    check_marker()
    check_consumer(sys.argv[1])
