"""Stage exact production assets, publish PyPI, then finalize an immutable GitHub release."""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from artifacts import (
    DIST,
    REPOSITORY,
    context,
    filenames,
    require,
    sha256,
    strict_json,
    verify_manifest,
    write_json,
)
from attestations import PREDICATES, prepare, proof_names, verify_publication
from packaging.version import Version
from preflight import validate_context, validate_current_source, validate_gate
from registry import NoRedirect, verify_registry

SETTINGS_TOKEN = "DCF_RELEASE_SETTINGS_READ_TOKEN"
SETTINGS_URL = f"https://api.github.com/repos/{REPOSITORY}/immutable-releases"
GH_REPO = f"github.com/{REPOSITORY}"
GH_VERIFIER_VERSION = "2.108.0"


def take_settings_token():
    """Never expose the optional settings-only credential to child processes."""
    settings_token = os.environ.pop(SETTINGS_TOKEN, "")
    workflow_token = os.environ.get("GH_TOKEN", "")
    require(workflow_token, "workflow GitHub token required")
    if settings_token:
        require(settings_token != workflow_token, "settings credential must be separate")
    return settings_token or workflow_token


def require_immutable_enabled(settings_token):
    # This endpoint requires Administration:read. Do not pass this credential
    # to gh, environment/config endpoints, uploads, or any redirected request.
    request = Request(
        SETTINGS_URL,
        headers={
            "Authorization": f"Bearer {settings_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        },
        method="GET",
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=30) as response:
            require(response.status == 200, "immutable release setting unreadable")
            data = response.read(65537)
        require(len(data) <= 65536, "invalid immutable release setting response")
        enabled = strict_json(data)["enabled"]
    except (URLError, OSError, ValueError, KeyError, TypeError):
        raise ValueError(
            "Cannot read immutable release setting; owner must qualify the settings-read permission"
        ) from None
    require(enabled is True, "immutable GitHub releases must be enabled")


def gh(*args):
    return subprocess.check_output(["gh", "release", *args, "--repo", GH_REPO])


def require_native_verifier():
    version = subprocess.check_output(["gh", "--version"], text=True).splitlines()
    require(
        bool(version) and version[0].split()[:3] == ["gh", "version", GH_VERIFIER_VERSION],
        "wrong GitHub release verifier version",
    )
    # Older gh versions may exit successfully with generic parent-command
    # help for an unknown subcommand. Require the precise command usage.
    for command, usage in (
        ("verify", "gh release verify [<tag>] [flags]"),
        ("verify-asset", "gh release verify-asset [<tag>] <file-path> [flags]"),
    ):
        help_lines = gh(command, "--help").decode().splitlines()
        require(
            usage in {line.strip() for line in help_lines},
            f"missing native release verifier: {command}",
        )


def api(path, **params):
    query = "?" + urlencode(params) if params else ""
    return strict_json(
        subprocess.check_output(
            ["gh", "api", "--hostname", "github.com", f"repos/{REPOSITORY}/{path}{query}"]
        )
    )


def find_release(tag):
    # Authenticated contents:write sees drafts as well as published releases.
    # Do not interpret a failed lookup as absence; bound the paginated scan.
    found = []
    for page in range(1, 101):
        releases = api("releases", per_page=100, page=page)
        require(isinstance(releases, list), "invalid release list")
        found.extend(release for release in releases if release["tag_name"] == tag)
        if len(releases) < 100:
            require(len(found) <= 1, "duplicate GitHub releases for tag")
            return found[0] if found else None
    raise ValueError("release list too large to establish absence")


def release_id(info):
    value = info["id"]
    require(type(value) is int and value > 0, "invalid GitHub release ID")
    return value


def release_notes(ctx):
    return (
        f"Production package release from {ctx['source_sha']}.\n\n"
        f"Workflow run {ctx['run_id']}, attempt {ctx['run_attempt']}.\n\n"
        "The wheel and source distribution are accompanied by their original SLSA build "
        "provenance and PyPI Publish proofs (including PEP 740 sidecars). "
        "PyPI Publish proofs concern the PyPI files; GitHub's immutable release "
        "attestation independently covers this release and its assets."
    )


def release_assets(root, ctx):
    manifest = verify_manifest(root, ctx)
    paths = [root / "manifest.json"]
    for item in manifest["files"]:
        name = item["filename"]
        paths.append(root / "dist" / name)
        for kind in PREDICATES:
            paths.extend(root / "proofs" / filename for filename in proof_names(name, kind))
    require(len(paths) == len({file.name for file in paths}) == 11, "unexpected release asset set")
    return {
        file.name: {"path": file, "digest": "sha256:" + sha256(file), "size": file.stat().st_size}
        for file in paths
    }


def check_assets(remote, assets):
    require(isinstance(remote, list), "invalid GitHub asset list")
    names = [item["name"] for item in remote]
    require(sorted(names) == sorted(assets), "unexpected/missing/duplicate GitHub assets")
    for item in remote:
        expected = assets[item["name"]]
        require(
            item["state"] == "uploaded"
            and type(item["size"]) is int
            and item["size"] == expected["size"]
            and item["digest"] == expected["digest"],
            "GitHub release asset digest, size or state mismatch",
        )


def check_release(identifier, tag, ctx, assets, *, draft):
    info = api(f"releases/{identifier}")
    require(
        release_id(info) == identifier
        and info["tag_name"] == tag
        and info["name"] == tag
        and info["body"] == release_notes(ctx)
        and info["draft"] is draft
        and info["prerelease"] is Version(ctx["version"]).is_prerelease,
        "GitHub release identity or state mismatch",
    )
    if not draft:
        require(info["immutable"] is True, "published GitHub release is not immutable")
    check_assets(api(f"releases/{identifier}/assets", per_page=100), assets)
    return info


def upload_asset(identifier, name, asset):
    # Upload by immutable API release ID, not by a tag lookup that could
    # select a different draft. The POST never replaces an existing asset.
    url = f"https://uploads.github.com/repos/{REPOSITORY}/releases/{identifier}/assets?{urlencode({'name': name})}"
    data = asset["path"].read_bytes()
    require(
        len(data) == asset["size"]
        and "sha256:" + hashlib.sha256(data).hexdigest() == asset["digest"],
        "local release asset changed",
    )
    request = Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Content-Type": "application/octet-stream",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        },
        method="POST",
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=60) as response:
            require(response.status == 201, "GitHub release asset upload failed")
            result = response.read(65537)
        require(len(result) <= 65536, "invalid asset upload response")
        check_assets([strict_json(result)], {name: asset})
    except (URLError, OSError, ValueError, KeyError, TypeError):
        raise ValueError(
            f"GitHub asset upload or verification failed: {name}; reconcile draft manually"
        ) from None


def create_draft(ctx):
    """Return the exact ID from an authenticated, non-retried creation response."""
    tag = f"v{ctx['version']}"
    prerelease = Version(ctx["version"]).is_prerelease
    payload = {
        "tag_name": tag,
        "target_commitish": ctx["source_sha"],
        "name": tag,
        "body": release_notes(ctx),
        "draft": True,
        "prerelease": prerelease,
    }
    if prerelease:
        payload["make_latest"] = "false"
    request = Request(
        f"https://api.github.com/repos/{REPOSITORY}/releases",
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Content-Type": "application/json",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        },
        method="POST",
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=30) as response:
            require(response.status == 201, "GitHub draft creation failed")
            result = response.read(65537)
        require(len(result) <= 65536, "invalid draft creation response")
        return strict_json(result)
    except (URLError, OSError, ValueError, KeyError, TypeError):
        raise ValueError("GitHub draft creation failed or uncertain; reconcile manually") from None


def stage_release(ctx, assets, evidence):
    tag = f"v{ctx['version']}"
    require(find_release(tag) is None, "GitHub release or draft already exists; reconcile manually")
    # The creation API can create a tag if it no longer exists. Require the exact
    # already-existing remote tag immediately before and after the operation.
    # The owner-managed immutable tag rule prohibits deletion or movement.
    validate_current_source(ctx)
    identifier = release_id(create_draft(ctx))
    # Preserve the ID returned by creation even if the draft disappears or is
    # replaced before the next check. Never acquire a new ID from a tag lookup.
    write_json(
        evidence / "draft.json", {"id": identifier, "tag": tag, "source_sha": ctx["source_sha"]}
    )
    observed = find_release(tag)
    require(
        observed is not None and release_id(observed) == identifier,
        "created draft was replaced or disappeared",
    )
    validate_current_source(ctx)
    check_release(identifier, tag, ctx, {}, draft=True)
    for name, asset in assets.items():
        upload_asset(identifier, name, asset)
    check_release(identifier, tag, ctx, assets, draft=True)
    return identifier


def verify_github_release(identifier, tag, ctx, assets, evidence):
    info = check_release(identifier, tag, ctx, assets, draft=False)
    # GitHub verifies the native immutable-release attestation for the exact tag
    # ref and every supplied file; source ancestry/tag is checked separately.
    proof = strict_json(gh("verify", tag, "--format", "json"))
    require(isinstance(proof, (dict, list)) and proof, "missing native GitHub release attestation")
    write_json(evidence / "release-attestation.json", proof)
    for name, asset in assets.items():
        gh("verify-asset", tag, str(asset["path"]))
        print(f"Native GitHub release asset verified: {name}")
    validate_current_source(ctx)
    check_release(identifier, tag, ctx, assets, draft=False)
    write_json(evidence / "release.json", info)
    write_json(
        evidence / "verified-assets.json",
        {
            name: {"digest": asset["digest"], "size": asset["size"]}
            for name, asset in assets.items()
        },
    )


def publish_production(root, ctx, publication, registry_evidence, evidence, settings_token):
    require(ctx["release_target"] == "pypi", "GitHub releases are production-only")
    validate_context(ctx, os.environ)
    # Require the supported native CLI commands and actual immutability before
    # any draft, registry upload, or other write in this production-only job.
    require_native_verifier()
    validate_gate(ctx, os.environ)
    require_immutable_enabled(settings_token)
    proofs = prepare(root, ctx, publication)
    assets = release_assets(root, ctx)
    evidence.mkdir()
    identifier = stage_release(ctx, assets, evidence)
    tag = f"v{ctx['version']}"
    # A mutable draft is not proof; recheck it and all approved gates before
    # any irreversible registry upload. Never recreate or clobber a release.
    verify_publication(root, ctx, publication, proofs)
    validate_gate(ctx, os.environ)
    require_immutable_enabled(settings_token)
    check_release(identifier, tag, ctx, assets, draft=True)
    wheel, sdist = filenames(ctx)
    publish_env = {
        key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", SETTINGS_TOKEN}
    }
    subprocess.run(
        ["bash", "scripts/release/publish.sh", "publish", str(publication), wheel, sdist],
        env=publish_env,
        check=True,
    )
    verify_registry(root, ctx, registry_evidence)
    # PyPI now contains the verified files. Further failures leave a draft (or
    # an unverified published release) for the operator; no automatic recovery.
    validate_gate(ctx, os.environ)
    require_immutable_enabled(settings_token)
    check_release(identifier, tag, ctx, assets, draft=True)
    # Publish exactly the draft we staged, not a mutable reference to a tag.
    subprocess.run(
        [
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "PATCH",
            f"repos/{REPOSITORY}/releases/{identifier}",
            "-F",
            "draft=false",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    verify_github_release(identifier, tag, ctx, assets, evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DIST)
    parser.add_argument("--publication", type=Path, default=Path("publication"))
    parser.add_argument("--registry-evidence", type=Path, default=Path("registry-evidence"))
    parser.add_argument("--github-evidence", type=Path, default=Path("github-release-evidence"))
    args = parser.parse_args()
    ctx = context()
    require(ctx["release_target"] == "pypi", "GitHub releases are production-only")
    settings_token = take_settings_token()
    publish_production(
        args.root,
        ctx,
        args.publication,
        args.registry_evidence,
        args.github_evidence,
        settings_token,
    )


if __name__ == "__main__":
    main()
