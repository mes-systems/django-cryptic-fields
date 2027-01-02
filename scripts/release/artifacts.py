"""Identify release bytes and reject unexpected files at every handoff."""

import argparse
import hashlib
import json
import os
import re
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

import tomllib
from packaging.version import Version

PROJECT = "django-cryptic-fields"
REPOSITORY = "mes-systems/django-cryptic-fields"
WORKFLOW = ".github/workflows/release.yml"
REPO_URL = f"https://github.com/{REPOSITORY}"
WORKFLOWS = (
    "foundation.yml",
    "typed-consumer.yml",
    "django-fields-postgresql.yml",
    "vault-compatibility.yml",
    "vault-integration.yml",
    "release-validation.yml",
)
SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
DIST = Path("release-artifacts")

# Test and production releases have disjoint protected identities and registries.
RELEASE_TARGETS = {
    "pypi": {
        "build_environment": "release-build",
        "publisher_environment": "pypi",
        "enable_flag": "RELEASE_ENABLED",
        "index_host": "pypi.org",
        "files_host": "files.pythonhosted.org",
    },
    "testpypi": {
        "build_environment": "testpypi-build",
        "publisher_environment": "testpypi",
        "enable_flag": "TEST_RELEASE_ENABLED",
        "index_host": "test.pypi.org",
        "files_host": "test-files.pythonhosted.org",
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def release_policy(ctx):
    target = ctx["release_target"]
    require(target in RELEASE_TARGETS, "publication requires an explicit registry target")
    return RELEASE_TARGETS[target]


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    return json.loads(data, object_pairs_hook=pairs)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exact_files(directory, expected):
    require(directory.is_dir() and not directory.is_symlink(), "invalid artifact directory")
    entries = {item.name: item for item in directory.iterdir()}
    require(set(entries) == set(expected), "unexpected or missing files")
    require(
        all(item.is_file() and not item.is_symlink() for item in entries.values()),
        "artifact must be a regular file",
    )
    return entries


def context():
    env = os.environ
    source = env["GITHUB_SHA"]
    require(SHA_RE.fullmatch(source), "invalid source SHA")
    for key in (
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_REPOSITORY_ID",
        "GITHUB_REPOSITORY_OWNER_ID",
    ):
        require(re.fullmatch(r"[1-9][0-9]*", env[key]), f"invalid {key}")
    require(env["GITHUB_REPOSITORY"] == REPOSITORY, "wrong repository")
    target = env.get("DCF_RELEASE_TARGET", "validation")
    require(target in {"validation", *RELEASE_TARGETS}, "unknown release target")
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    require(project["name"] == PROJECT, "wrong project")
    version = str(Version(project["version"]))
    require(version == project["version"], "version is not canonical")
    return {
        "project": PROJECT,
        "version": version,
        "release_target": target,
        "source_sha": source,
        "source_ref": env["GITHUB_REF"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "repository_id": env["GITHUB_REPOSITORY_ID"],
        "repository_owner_id": env["GITHUB_REPOSITORY_OWNER_ID"],
    }


def filenames(ctx):
    stem = f"django_cryptic_fields-{ctx['version']}"
    return (f"{stem}-py3-none-any.whl", f"{stem}.tar.gz")


def check_metadata(file, ctx):
    # Read, never extract, archive metadata. Duplicates are rejected.
    stem = f"django_cryptic_fields-{ctx['version']}"
    if file.name.endswith(".whl"):
        metadata = f"{stem}.dist-info/METADATA"
        with zipfile.ZipFile(file) as archive:
            require(archive.namelist().count(metadata) == 1, "invalid wheel metadata")
            raw = archive.read(metadata)
    else:
        metadata = f"{stem}/PKG-INFO"
        with tarfile.open(file, "r:gz") as archive:
            matches = [member for member in archive.getmembers() if member.name == metadata]
            require(len(matches) == 1 and matches[0].isfile(), "invalid sdist metadata")
            with archive.extractfile(matches[0]) as stream:
                raw = stream.read()
    headers = BytesParser().parsebytes(raw)
    require(headers.get_all("Name") == [PROJECT], "incorrect distribution name")
    require(headers.get_all("Version") == [ctx["version"]], "incorrect distribution version")


def manifest(root, ctx):
    entries = exact_files(root / "dist", filenames(ctx))
    for file in entries.values():
        check_metadata(file, ctx)
    return {
        "schema": 1,
        **ctx,
        "files": [
            {
                "filename": name,
                "sha256": sha256(entries[name]),
                "size": entries[name].stat().st_size,
            }
            for name in filenames(ctx)
        ],
    }


def verify_manifest(root, ctx):
    path = root / "manifest.json"
    require(path.is_file() and not path.is_symlink(), "missing manifest")
    recorded = strict_json(path.read_bytes())
    # Canonical serialization also distinguishes booleans from integers.
    require(
        json.dumps(recorded, sort_keys=True) == json.dumps(manifest(root, ctx), sort_keys=True),
        "artifact manifest mismatch",
    )
    return recorded


def output_names(ctx):
    wheel, sdist = filenames(ctx)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a") as stream:
            stream.write(f"wheel={wheel}\nsdist={sdist}\nversion={ctx['version']}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("--root", type=Path, default=DIST)
    args = parser.parse_args()
    ctx = context()
    if args.command == "create":
        require(not (args.root / "manifest.json").exists(), "manifest already exists")
        write_json(args.root / "manifest.json", manifest(args.root, ctx))
    else:
        verify_manifest(args.root, ctx)
    output_names(ctx)


if __name__ == "__main__":
    main()
