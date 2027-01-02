"""Verify original GitHub Sigstore bundles and their PEP 740 representations."""

import argparse
import base64
import shutil
from pathlib import Path

from artifacts import (
    DIST,
    REPO_URL,
    REPOSITORY,
    WORKFLOW,
    context,
    exact_files,
    filenames,
    release_policy,
    require,
    strict_json,
    verify_manifest,
)
from cryptography import x509
from cryptography.hazmat import asn1
from pypi_attestations import Attestation, Distribution, GitHubPublisher
from sigstore.models import Bundle

SLSA = "https://slsa.dev/provenance/v1"
PUBLISH = "https://docs.pypi.org/attestations/publish/v1"
PREDICATES = {"slsa": SLSA, "publish": PUBLISH}
OID_PREFIX = "1.3.6.1.4.1.57264.1."


def workflow_uri(ctx):
    return f"{REPO_URL}/{WORKFLOW}@{ctx['source_ref']}"


def invocation(ctx):
    return f"{REPO_URL}/actions/runs/{ctx['run_id']}/attempts/{ctx['run_attempt']}"


def check_statement(statement, item, kind, ctx):
    require(statement["_type"] == "https://in-toto.io/Statement/v1", "wrong statement type")
    require(statement["predicateType"] == PREDICATES[kind], "unexpected predicate type")
    require(
        statement["subject"] == [{"name": item["filename"], "digest": {"sha256": item["sha256"]}}],
        "require one exact distribution subject",
    )
    predicate = statement["predicate"]
    if kind == "publish":
        require(predicate == {}, "unexpected PyPI Publish predicate")
        return
    definition = predicate["buildDefinition"]
    require(
        definition["buildType"] == "https://actions.github.io/buildtypes/workflow/v1",
        "wrong build type",
    )
    require(
        definition["externalParameters"]["workflow"]
        == {"ref": ctx["source_ref"], "repository": REPO_URL, "path": WORKFLOW},
        "provenance workflow mismatch",
    )
    require(
        definition["internalParameters"]["github"]
        == {
            "event_name": "workflow_dispatch",
            "repository_id": ctx["repository_id"],
            "repository_owner_id": ctx["repository_owner_id"],
            "runner_environment": "github-hosted",
        },
        "provenance execution context mismatch",
    )
    require(
        definition["resolvedDependencies"]
        == [
            {
                "uri": f"git+{REPO_URL}@{ctx['source_ref']}",
                "digest": {"gitCommit": ctx["source_sha"]},
            }
        ],
        "provenance source mismatch",
    )
    run = predicate["runDetails"]
    require(run["builder"]["id"] == workflow_uri(ctx), "provenance builder mismatch")
    require(run["metadata"]["invocationId"] == invocation(ctx), "provenance invocation mismatch")


def required_claims(ctx, kind):
    policy = release_policy(ctx)
    environment = policy["build_environment" if kind == "slsa" else "publisher_environment"]
    expected = {
        8: "https://token.actions.githubusercontent.com",
        9: workflow_uri(ctx),
        10: ctx["source_sha"],
        11: "github-hosted",
        12: REPO_URL,
        13: ctx["source_sha"],
        14: ctx["source_ref"],
        15: ctx["repository_id"],
        17: ctx["repository_owner_id"],
        18: workflow_uri(ctx),
        19: ctx["source_sha"],
        20: "workflow_dispatch",
        21: invocation(ctx),
        22: "public",
        23: environment,
    }
    return {f"{OID_PREFIX}{suffix}": value for suffix, value in expected.items()}


def check_certificate(attestation, ctx, kind):
    # The official verifier authenticates this certificate. The environment
    # extension is not currently exposed by pypi-attestations.certificate_claims.
    cert = x509.load_der_x509_certificate(attestation.verification_material.certificate)
    for oid, value in required_claims(ctx, kind).items():
        extension = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
        require(
            asn1.decode_der(str, extension.value.public_bytes()) == value,
            f"certificate claim mismatch: {oid}",
        )
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    require(
        list(san) == [x509.UniformResourceIdentifier(workflow_uri(ctx))],
        "unexpected certificate subject identity",
    )


def verify_attestation(attestation, file, item, ctx, kind):
    statement = strict_json(attestation.envelope.statement)
    check_statement(statement, item, kind, ctx)
    publisher = GitHubPublisher(
        repository=REPOSITORY,
        workflow="release.yml",
        environment=release_policy(ctx)["publisher_environment"],
    )
    predicate_type, _ = attestation.verify(publisher, Distribution.from_file(file))
    require(predicate_type == PREDICATES[kind], "verified predicate mismatch")
    check_certificate(attestation, ctx, kind)


def convert_bundle(raw):
    obj = strict_json(raw)
    envelope = obj["dsseEnvelope"]
    require(envelope["payloadType"] == "application/vnd.in-toto+json", "wrong DSSE payload type")
    require(len(envelope["signatures"]) == 1, "require one DSSE signature")
    attestation = Attestation.from_bundle(Bundle.from_json(raw))
    require(
        attestation.envelope.statement == base64.b64decode(envelope["payload"], validate=True),
        "conversion changed signed statement",
    )
    require(
        attestation.envelope.signature
        == base64.b64decode(envelope["signatures"][0]["sig"], validate=True),
        "conversion changed signature",
    )
    return attestation


def proof_names(filename, kind):
    return (f"{filename}.{kind}.sigstore.json", f"{filename}.{kind}.attestation")


def find_item(root, ctx, filename):
    items = verify_manifest(root, ctx)["files"]
    return next(item for item in items if item["filename"] == filename)


def record(root, ctx, filename, kind, bundle):
    item = find_item(root, ctx, filename)
    raw = bundle.read_bytes()
    attestation = convert_bundle(raw)
    verify_attestation(attestation, root / "dist" / filename, item, ctx, kind)
    proofs = root / "proofs"
    proofs.mkdir(exist_ok=True)
    require(not proofs.is_symlink(), "invalid proofs directory")
    bundle_name, attestation_name = proof_names(filename, kind)
    with (proofs / bundle_name).open("xb") as stream:
        stream.write(raw)
    with (proofs / attestation_name).open("x", encoding="utf-8") as stream:
        stream.write(attestation.model_dump_json())


def verified_proofs(root, ctx, kinds):
    items = verify_manifest(root, ctx)["files"]
    proofs = root / "proofs"
    expected = [
        name for item in items for kind in kinds for name in proof_names(item["filename"], kind)
    ]
    exact_files(proofs, expected)
    require(
        {item.name for item in root.iterdir()} == {"dist", "manifest.json", "proofs"},
        "unexpected handoff files",
    )
    results = {}
    for item in items:
        filename = item["filename"]
        for kind in kinds:
            bundle_name, attestation_name = proof_names(filename, kind)
            converted = convert_bundle((proofs / bundle_name).read_bytes())
            saved = Attestation.model_validate(
                strict_json((proofs / attestation_name).read_bytes())
            )
            require(converted == saved, "PEP 740 proof differs from original bundle conversion")
            verify_attestation(saved, root / "dist" / filename, item, ctx, kind)
            results[(filename, kind)] = saved
    return results


def prepare(root, ctx, destination):
    proofs = verified_proofs(root, ctx, tuple(PREDICATES))
    destination.mkdir()
    for filename in filenames(ctx):
        shutil.copyfile(root / "dist" / filename, destination / filename)
        for kind in PREDICATES:
            _, name = proof_names(filename, kind)
            shutil.copyfile(root / "proofs" / name, destination / name)
    verify_publication(root, ctx, destination, proofs)
    return proofs


def verify_publication(root, ctx, destination, proofs):
    items = verify_manifest(root, ctx)["files"]
    expected = []
    for item in items:
        filename = item["filename"]
        expected.append(filename)
        expected.extend(proof_names(filename, kind)[1] for kind in PREDICATES)
    exact_files(destination, expected)
    for item in items:
        filename = item["filename"]
        file = destination / filename
        require(Distribution.from_file(file).digest == item["sha256"], "publication bytes changed")
        for kind in PREDICATES:
            _, name = proof_names(filename, kind)
            raw = (destination / name).read_bytes()
            require(
                raw == (root / "proofs" / name).read_bytes(), "publication sidecar bytes changed"
            )
            sidecar = Attestation.model_validate(strict_json(raw))
            require(sidecar == proofs[(filename, kind)], "publication sidecar changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DIST)
    sub = parser.add_subparsers(dest="command", required=True)
    save = sub.add_parser("record")
    save.add_argument("kind", choices=PREDICATES)
    save.add_argument("filename")
    save.add_argument("bundle", type=Path)
    sub.add_parser("verify-provenance")
    for command in ("prepare", "verify-publication"):
        parser_ = sub.add_parser(command)
        parser_.add_argument("destination", type=Path)
    args = parser.parse_args()
    ctx = context()
    if args.command == "record":
        record(args.root, ctx, args.filename, args.kind, args.bundle)
    elif args.command == "verify-provenance":
        verified_proofs(args.root, ctx, ("slsa",))
    elif args.command == "prepare":
        prepare(args.root, ctx, args.destination)
    else:
        verify_publication(
            args.root, ctx, args.destination, verified_proofs(args.root, ctx, tuple(PREDICATES))
        )


if __name__ == "__main__":
    main()
