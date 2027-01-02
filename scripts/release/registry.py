"""After publication, verify registry bytes and both per-file Integrity proofs."""

import argparse
import hashlib
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

from artifacts import (
    DIST,
    REPOSITORY,
    context,
    release_policy,
    require,
    strict_json,
    verify_manifest,
    write_json,
)
from attestations import PREDICATES, verified_proofs, verify_attestation
from pypi_attestations import GitHubPublisher, Provenance


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, host, cap):
    parsed = urlsplit(url)
    require(
        parsed.scheme == "https" and parsed.netloc == host and not parsed.fragment,
        "unexpected registry URL",
    )
    with build_opener(NoRedirect()).open(url, timeout=30) as response:
        require(response.status == 200, "registry request failed")
        result = response.read(cap + 1)
    require(len(result) <= cap, "unexpected response size")
    return result


def same_signed_proof(actual, expected):
    return (
        actual.envelope == expected.envelope
        and actual.verification_material.certificate == expected.verification_material.certificate
    )


def check_provenance(data, file, item, ctx, proofs):
    provenance = Provenance.model_validate(data)
    require(len(provenance.attestation_bundles) == 1, "unexpected registry publisher bundle count")
    bundle = provenance.attestation_bundles[0]
    require(
        bundle.publisher
        == GitHubPublisher(
            repository=REPOSITORY,
            workflow="release.yml",
            environment=release_policy(ctx)["publisher_environment"],
        ),
        "wrong registry publisher",
    )
    require(len(bundle.attestations) == 2, "require both and only approved predicates")
    kinds = set()
    for attestation in bundle.attestations:
        predicate = strict_json(attestation.envelope.statement)["predicateType"]
        kind = next((name for name, uri in PREDICATES.items() if uri == predicate), None)
        require(kind is not None and kind not in kinds, "unexpected or repeated registry predicate")
        kinds.add(kind)
        verify_attestation(attestation, file, item, ctx, kind)
        require(
            same_signed_proof(attestation, proofs[(item["filename"], kind)]),
            "registry proof differs from uploaded proof",
        )


def verify_registry(root, ctx, evidence):
    policy = release_policy(ctx)
    index_host, files_host = policy["index_host"], policy["files_host"]
    manifest = verify_manifest(root, ctx)
    proofs = verified_proofs(root, ctx, tuple(PREDICATES))
    evidence.mkdir()
    project, version = quote(ctx["project"], safe=""), quote(ctx["version"], safe="")
    data = strict_json(
        fetch(f"https://{index_host}/pypi/{project}/{version}/json", index_host, 4 * 1024 * 1024)
    )
    items = manifest["files"]
    remote = data["urls"]
    require(
        sorted(entry["filename"] for entry in remote) == sorted(item["filename"] for item in items),
        "unexpected/missing/duplicate registry files",
    )
    for item in items:
        filename = item["filename"]
        entry = next(entry for entry in remote if entry["filename"] == filename)
        require(
            entry["digests"]["sha256"] == item["sha256"]
            and entry["size"] == item["size"]
            and entry["yanked"] is False,
            "registry metadata mismatch",
        )
        raw = fetch(entry["url"], files_host, item["size"])
        require(
            len(raw) == item["size"] and hashlib.sha256(raw).hexdigest() == item["sha256"],
            "downloaded registry bytes mismatch",
        )
        url = f"https://{index_host}/integrity/{project}/{version}/{quote(filename, safe='')}/provenance"
        proof = strict_json(fetch(url, index_host, 8 * 1024 * 1024))
        check_provenance(proof, root / "dist" / filename, item, ctx, proofs)
        write_json(evidence / f"{filename}.provenance.json", proof)
    write_json(evidence / "manifest.json", manifest)
    print("Registry bytes and two signed predicates for each file verified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DIST)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    verify_registry(args.root, context(), args.evidence)


if __name__ == "__main__":
    main()
