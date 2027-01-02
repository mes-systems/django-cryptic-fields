"""Release gate tests using only synthetic distributions and identities."""

import base64
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pypi_attestations import Attestation, GitHubPublisher
from pypi_attestations._impl import Envelope, VerificationMaterial

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import artifacts
import attestations
import preflight
import registry

CTX = {
    "project": artifacts.PROJECT,
    "version": "1.2.3",
    "release_target": "pypi",
    "source_sha": "a" * 40,
    "source_ref": "refs/tags/v1.2.3",
    "run_id": "123",
    "run_attempt": "1",
    "repository_id": "456",
    "repository_owner_id": "789",
}
ITEM = {"filename": artifacts.filenames(CTX)[0], "sha256": "b" * 64, "size": 1}


def statement(kind):
    value = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": ITEM["filename"], "digest": {"sha256": ITEM["sha256"]}}],
        "predicateType": attestations.PREDICATES[kind],
        "predicate": {},
    }
    if kind == "slsa":
        value["predicate"] = {
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {
                    "workflow": {
                        "repository": artifacts.REPO_URL,
                        "ref": CTX["source_ref"],
                        "path": artifacts.WORKFLOW,
                    }
                },
                "internalParameters": {
                    "github": {
                        "event_name": "workflow_dispatch",
                        "repository_id": CTX["repository_id"],
                        "repository_owner_id": CTX["repository_owner_id"],
                        "runner_environment": "github-hosted",
                    }
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+{artifacts.REPO_URL}@{CTX['source_ref']}",
                        "digest": {"gitCommit": CTX["source_sha"]},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": attestations.workflow_uri(CTX)},
                "metadata": {"invocationId": attestations.invocation(CTX)},
            },
        }
    return value


def fake_attestation(kind, *, claims=None, san=None):
    """Self-signed certificate for checking claims, not a trusted signature."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic test")])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(san or attestations.workflow_uri(CTX))]
            ),
            critical=False,
        )
    )
    for oid, value in (
        claims if claims is not None else attestations.required_claims(CTX, kind)
    ).items():
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), asn1.encode_der(value)),
            critical=False,
        )
    certificate = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    return Attestation.model_construct(
        version=1,
        verification_material=VerificationMaterial.model_construct(
            certificate=certificate, transparency_entries=[]
        ),
        envelope=Envelope.model_construct(
            statement=json.dumps(statement(kind)).encode(), signature=b"synthetic"
        ),
    )


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        dist = self.root / "dist"
        dist.mkdir()
        wheel, sdist = artifacts.filenames(CTX)
        self.wheel, self.sdist = dist / wheel, dist / sdist
        metadata = b"Name: django-cryptic-fields\nVersion: 1.2.3\n\n"
        with zipfile.ZipFile(self.wheel, "w") as archive:
            archive.writestr("django_cryptic_fields-1.2.3.dist-info/METADATA", metadata)
        with tarfile.open(self.sdist, "w:gz") as archive:
            info = tarfile.TarInfo("django_cryptic_fields-1.2.3/PKG-INFO")
            info.size = len(metadata)
            archive.addfile(info, io.BytesIO(metadata))
        self.manifest = artifacts.manifest(self.root, CTX)
        artifacts.write_json(self.root / "manifest.json", self.manifest)

    def test_exact_manifest(self):
        self.assertEqual(artifacts.verify_manifest(self.root, CTX), self.manifest)

    def test_mutated_bytes(self):
        with self.wheel.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaises(ValueError):
            artifacts.verify_manifest(self.root, CTX)

    def test_wrong_context(self):
        for key in ("source_sha", "source_ref", "run_id", "run_attempt", "release_target"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                artifacts.verify_manifest(self.root, {**CTX, key: "wrong"})

    def test_missing_extra_symlink(self):
        extra = self.wheel.parent / "unexpected.whl"
        extra.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            artifacts.verify_manifest(self.root, CTX)
        extra.unlink()
        self.wheel.rename(extra)
        with self.assertRaises(ValueError):
            artifacts.verify_manifest(self.root, CTX)
        self.wheel.symlink_to(extra)
        with self.assertRaises(ValueError):
            artifacts.verify_manifest(self.root, CTX)

    def test_duplicate_manifest_key(self):
        original = (self.root / "manifest.json").read_text()
        (self.root / "manifest.json").write_text(
            original.replace('"schema": 1', '"schema": 1, "schema": 1')
        )
        with self.assertRaises(ValueError):
            artifacts.verify_manifest(self.root, CTX)

    def test_duplicate_manifest_filename_and_noninteger_schema(self):
        for change in (
            {**self.manifest, "files": [self.manifest["files"][0]] * 2},
            {**self.manifest, "schema": True},
        ):
            artifacts.write_json(self.root / "manifest.json", change)
            with self.assertRaises(ValueError):
                artifacts.verify_manifest(self.root, CTX)

    def test_proof_set_cannot_be_missing_extra(self):
        proofs = self.root / "proofs"
        proofs.mkdir()
        for item in self.manifest["files"]:
            for name in attestations.proof_names(item["filename"], "slsa"):
                (proofs / name).write_text("{}")
        target = proofs / attestations.proof_names(self.wheel.name, "slsa")[0]
        target.unlink()
        with self.assertRaises(ValueError):
            attestations.verified_proofs(self.root, CTX, ("slsa",))
        target.write_text("{}")
        (proofs / "extra").write_text("{}")
        with self.assertRaises(ValueError):
            attestations.verified_proofs(self.root, CTX, ("slsa",))


class StatementTests(unittest.TestCase):
    def test_expected_statements(self):
        for kind in attestations.PREDICATES:
            attestations.check_statement(statement(kind), ITEM, kind, CTX)

    def test_subject_type_or_predicate_mismatch(self):
        for change in (
            {"subject": []},
            {"subject": statement("slsa")["subject"] * 2},
            {"subject": [{"name": "other.whl", "digest": {"sha256": ITEM["sha256"]}}]},
            {"subject": [{"name": ITEM["filename"], "digest": {"sha256": "c" * 64}}]},
            {"predicateType": attestations.PUBLISH},
            {"_type": "bogus"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                attestations.check_statement({**statement("slsa"), **change}, ITEM, "slsa", CTX)

    def test_wrong_build_source_identity_or_invocation(self):
        for category, key in (
            ("buildDefinition", "resolvedDependencies"),
            ("buildDefinition", "externalParameters"),
            ("buildDefinition", "internalParameters"),
            ("runDetails", "builder"),
            ("runDetails", "metadata"),
        ):
            value = statement("slsa")
            value["predicate"][category][key] = {}
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                attestations.check_statement(value, ITEM, "slsa", CTX)

    def test_nonempty_publish_predicate(self):
        value = statement("publish")
        value["predicate"] = {"unapproved": True}
        with self.assertRaises(ValueError):
            attestations.check_statement(value, ITEM, "publish", CTX)

    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):
            artifacts.strict_json('{"subject":[],"subject":[]}')

    def test_exact_certificate_claims(self):
        for kind in attestations.PREDICATES:
            attestations.check_certificate(fake_attestation(kind), CTX, kind)

    def test_wrong_or_missing_certificate_claims(self):
        for suffix in (8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23):
            oid = attestations.OID_PREFIX + str(suffix)
            for missing in (False, True):
                with self.subTest(oid=oid, missing=missing):
                    claims = attestations.required_claims(CTX, "slsa")
                    if missing:
                        del claims[oid]
                    else:
                        claims[oid] = "wrong"
                    with self.assertRaises((ValueError, x509.ExtensionNotFound)):
                        attestations.check_certificate(
                            fake_attestation("slsa", claims=claims), CTX, "slsa"
                        )

    def test_wrong_certificate_san_or_environment(self):
        with self.assertRaises(ValueError):
            attestations.check_certificate(
                fake_attestation("slsa", san="https://invalid.example"), CTX, "slsa"
            )
        with self.assertRaises(ValueError):
            attestations.check_certificate(fake_attestation("slsa"), CTX, "publish")

    def test_verifier_failure_cannot_be_bypassed_by_matching_claims(self):
        with (
            patch.object(Attestation, "verify", side_effect=ValueError("not trusted")),
            patch.object(attestations.Distribution, "from_file"),
            self.assertRaisesRegex(ValueError, "not trusted"),
        ):
            attestations.verify_attestation(
                fake_attestation("slsa"), Path(ITEM["filename"]), ITEM, CTX, "slsa"
            )

    def test_real_converter_preserves_signed_bytes_and_refuses_multiple_signatures(self):
        fixture = fake_attestation("publish")
        b64 = lambda data: base64.b64encode(data).decode()
        bundle = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": b64(fixture.verification_material.certificate)},
                # Structurally valid fake log entry. This proves conversion, never trust.
                "tlogEntries": [
                    {
                        "logIndex": "1",
                        "logId": {"keyId": b64(b"k" * 32)},
                        "kindVersion": {"kind": "dsse", "version": "0.0.1"},
                        "integratedTime": "123",
                        "inclusionPromise": {"signedEntryTimestamp": b64(b"synthetic")},
                        "inclusionProof": {
                            "logIndex": "1",
                            "rootHash": b64(b"r" * 32),
                            "treeSize": "2",
                            "hashes": [b64(b"h" * 32)],
                            "checkpoint": {"envelope": "synthetic checkpoint"},
                        },
                        "canonicalizedBody": b64(b"{}"),
                    }
                ],
            },
            "dsseEnvelope": {
                "payload": b64(fixture.envelope.statement),
                "payloadType": "application/vnd.in-toto+json",
                "signatures": [{"sig": b64(fixture.envelope.signature)}],
            },
        }
        converted = attestations.convert_bundle(json.dumps(bundle).encode())
        self.assertEqual(converted.envelope, fixture.envelope)
        self.assertEqual(
            converted.verification_material.certificate, fixture.verification_material.certificate
        )
        reloaded = Attestation.model_validate(artifacts.strict_json(converted.model_dump_json()))
        self.assertEqual(reloaded, converted)
        bundle["dsseEnvelope"]["signatures"] *= 2
        with self.assertRaises(ValueError):
            attestations.convert_bundle(json.dumps(bundle).encode())

    def test_target_bound_signed_environment_and_registry_publisher(self):
        test_ctx = {**CTX, "release_target": "testpypi"}
        for kind in attestations.PREDICATES:
            test_proof = fake_attestation(kind, claims=attestations.required_claims(test_ctx, kind))
            prod_proof = fake_attestation(kind)
            attestations.check_certificate(test_proof, test_ctx, kind)
            with self.assertRaises(ValueError):
                attestations.check_certificate(test_proof, CTX, kind)
            with self.assertRaises(ValueError):
                attestations.check_certificate(prod_proof, test_ctx, kind)
        # Registry proof bundle's publisher is an independent target-bound check.
        bundle = SimpleNamespace(
            publisher=GitHubPublisher(
                repository=artifacts.REPOSITORY, workflow="release.yml", environment="pypi"
            ),
            attestations=[],
        )
        with (
            patch.object(
                registry.Provenance,
                "model_validate",
                return_value=SimpleNamespace(attestation_bundles=[bundle]),
            ),
            self.assertRaisesRegex(ValueError, "wrong registry publisher"),
        ):
            registry.check_provenance({}, Path(ITEM["filename"]), ITEM, test_ctx, {})

    def test_cross_registry_host_is_refused_before_network(self):
        test_policy = artifacts.release_policy({**CTX, "release_target": "testpypi"})
        prod_policy = artifacts.release_policy(CTX)
        with patch.object(registry, "build_opener") as opener:
            for policy, other in ((test_policy, prod_policy), (prod_policy, test_policy)):
                for key in ("index_host", "files_host"):
                    with self.assertRaises(ValueError):
                        registry.fetch(f"https://{other[key]}/object", policy[key], 1)
            opener.assert_not_called()

    def test_registry_signed_material_mismatch(self):
        original = fake_attestation("slsa")
        changed = original.model_copy(deep=True)
        changed.envelope.signature = b"wrong"
        self.assertFalse(registry.same_signed_proof(changed, original))
        changed = original.model_copy(deep=True)
        changed.verification_material.certificate = b"wrong"
        self.assertFalse(registry.same_signed_proof(changed, original))
        self.assertTrue(registry.same_signed_proof(original, original))


class PreflightTests(unittest.TestCase):
    def test_release_context(self):
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "RELEASE_ENABLED": "true",
            "PUBLISH_INTENT": "true",
            "GITHUB_WORKFLOW_SHA": CTX["source_sha"],
            "GITHUB_WORKFLOW_REF": f"{artifacts.REPOSITORY}/{artifacts.WORKFLOW}@{CTX['source_ref']}",
        }
        preflight.validate_context(CTX, env)
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                preflight.validate_context(CTX, {**env, key: "wrong"})
        for key, value in (("source_ref", "refs/heads/main"), ("version", "1.2.3.dev0")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                preflight.validate_context({**CTX, key: value}, env)

    @staticmethod
    def environment(name, *, prevent_self_review=True):
        return {
            "name": name,
            "can_admins_bypass": False,
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
            "protection_rules": [
                {
                    "type": "required_reviewers",
                    "prevent_self_review": prevent_self_review,
                    "reviewers": [{"type": "User", "reviewer": {"id": 123}}],
                }
            ],
        }

    def test_environment_security(self):
        rules = [{"type": "tag", "name": "v*"}]
        for name, allow_self_review in (
            ("pypi", False),
            ("release-build", False),
            ("testpypi", True),
            ("testpypi-build", True),
        ):
            with self.subTest(environment=name):
                environment = self.environment(name)
                review = environment["protection_rules"][0]

                def validate(
                    candidate=environment,
                    tag_rules=rules,
                    name=name,
                    allow_self_review=allow_self_review,
                ):
                    preflight.validate_environment(
                        candidate, tag_rules, name, allow_self_review=allow_self_review
                    )

                validate()
                for change in ([], [{"type": "branch", "name": "main"}], rules * 2):
                    with self.assertRaises(ValueError):
                        validate(tag_rules=change)
                for changed in (
                    [],
                    [review, review],
                    [{**review, "reviewers": []}],
                    [{**review, "reviewers": None}],
                    [{**review, "reviewers": "reviewer"}],
                    [{**review, "reviewers": [{}]}],
                    [{**review, "reviewers": [{"type": "User", "reviewer": None}]}],
                    [{**review, "reviewers": [{"type": "User", "reviewer": {"id": True}}]}],
                    [{**review, "prevent_self_review": "false"}],
                    [{**review, "prevent_self_review": 0}],
                    [{**review, "prevent_self_review": 1}],
                    [{**review, "prevent_self_review": None}],
                    [{key: value for key, value in review.items() if key != "prevent_self_review"}],
                ):
                    with self.assertRaises(ValueError):
                        validate({**environment, "protection_rules": changed})
                for bypass in (True, None, "false", 0):
                    with self.assertRaises(ValueError):
                        validate({**environment, "can_admins_bypass": bypass})
                with self.assertRaises(ValueError):
                    validate(
                        {
                            key: value
                            for key, value in environment.items()
                            if key != "can_admins_bypass"
                        }
                    )
                with self.assertRaises(ValueError):
                    validate({**environment, "name": "other"})
                with self.assertRaises(ValueError):
                    validate(
                        {
                            **environment,
                            "deployment_branch_policy": {
                                "protected_branches": True,
                                "custom_branch_policies": True,
                            },
                        }
                    )
                permit_self_review = self.environment(name, prevent_self_review=False)
                if allow_self_review:
                    validate(permit_self_review)
                else:
                    with self.assertRaises(ValueError):
                        validate(permit_self_review)

    def test_gate_selects_review_policy_by_target(self):
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "RELEASE_ENABLED": "true",
            "TEST_RELEASE_ENABLED": "true",
            "PUBLISH_INTENT": "true",
            "GITHUB_WORKFLOW_SHA": CTX["source_sha"],
            "GITHUB_WORKFLOW_REF": f"{artifacts.REPOSITORY}/{artifacts.WORKFLOW}@{CTX['source_ref']}",
        }
        green = {
            "head_sha": CTX["source_sha"],
            "head_branch": "main",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "run_number": 1,
        }
        environments = {
            name: self.environment(name, prevent_self_review=name in ("release-build", "pypi"))
            for name in ("pypi", "release-build", "testpypi", "testpypi-build")
        }
        calls = []

        def api(path, **params):
            calls.append(path)
            if path.startswith("actions/"):
                return {"total_count": 1, "workflow_runs": [green]}
            if path.endswith("/deployment-branch-policies"):
                return {"total_count": 1, "branch_policies": [{"type": "tag", "name": "v*"}]}
            return environments[path.rsplit("/", 1)[-1]]

        with (
            patch.object(preflight, "api", side_effect=api),
            patch.object(preflight, "validate_current_source"),
        ):
            for target, names in (
                ("testpypi", ("testpypi-build", "testpypi")),
                ("pypi", ("release-build", "pypi")),
            ):
                ctx = {**CTX, "release_target": target}
                calls.clear()
                preflight.validate_gate(ctx, env)
                self.assertEqual(
                    [path for path in calls if path.startswith("environments/")],
                    [
                        path
                        for name in names
                        for path in (
                            f"environments/{name}",
                            f"environments/{name}/deployment-branch-policies",
                        )
                    ],
                )
                self.assertEqual(
                    len([path for path in calls if path.startswith("actions/")]),
                    len(artifacts.WORKFLOWS),
                )
                for name in names:
                    original = environments[name]
                    for changed in (
                        {**original, "can_admins_bypass": True},
                        {**original, "name": "testpypi" if target == "pypi" else "pypi"},
                    ):
                        environments[name] = changed
                        with self.assertRaises(ValueError):
                            preflight.validate_gate(ctx, env)
                    environments[name] = self.environment(name, prevent_self_review=False)
                    if target == "pypi":
                        with self.assertRaises(ValueError):
                            preflight.validate_gate(ctx, env)
                    else:
                        preflight.validate_gate(ctx, env)
                        environments[name] = self.environment(name, prevent_self_review=True)
                        preflight.validate_gate(ctx, env)
                    environments[name] = original

    def test_testpypi_requires_its_own_enable_flag(self):
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "RELEASE_ENABLED": "true",
            "PUBLISH_INTENT": "true",
            "GITHUB_WORKFLOW_SHA": CTX["source_sha"],
            "GITHUB_WORKFLOW_REF": f"{artifacts.REPOSITORY}/{artifacts.WORKFLOW}@{CTX['source_ref']}",
        }
        test_ctx = {**CTX, "release_target": "testpypi"}
        with self.assertRaises(ValueError):
            preflight.validate_context(test_ctx, env)
        preflight.validate_context(
            test_ctx, {**env, "TEST_RELEASE_ENABLED": "true", "RELEASE_ENABLED": "false"}
        )
        with self.assertRaises(ValueError):
            preflight.validate_context(
                CTX, {**env, "TEST_RELEASE_ENABLED": "true", "RELEASE_ENABLED": "false"}
            )
        for target in ("validation", "other"):
            with self.assertRaises(ValueError):
                preflight.validate_context({**CTX, "release_target": target}, env)

    def test_remote_tag_moved_deleted_or_annotated(self):
        ref, source = CTX["source_ref"], CTX["source_sha"]
        preflight.validate_remote_tag(f"{source}\t{ref}", ref, source)
        preflight.validate_remote_tag(f"{'b' * 40}\t{ref}\n{source}\t{ref}^{{}}", ref, source)
        for output in ("", f"{'b' * 40}\t{ref}", f"{source}\t{ref}\n{source}\t{ref}"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                preflight.validate_remote_tag(output, ref, source)

    def test_recheck_refuses_green_to_pending_or_failed_after_approval(self):
        env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "TEST_RELEASE_ENABLED": "true",
            "PUBLISH_INTENT": "true",
            "GITHUB_WORKFLOW_SHA": CTX["source_sha"],
            "GITHUB_WORKFLOW_REF": f"{artifacts.REPOSITORY}/{artifacts.WORKFLOW}@{CTX['source_ref']}",
        }
        ctx = {**CTX, "release_target": "testpypi"}
        latest = {
            "head_sha": CTX["source_sha"],
            "head_branch": "main",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "run_number": 1,
        }
        green = latest.copy()
        calls = []

        def api(path, **params):
            calls.append(path)
            if path.startswith("actions/"):
                return {"total_count": 2, "workflow_runs": [green, latest.copy()]}
            if path.endswith("/deployment-branch-policies"):
                return {"total_count": 1, "branch_policies": [{"type": "tag", "name": "v*"}]}
            return self.environment(path.rsplit("/", 1)[-1], prevent_self_review=False)

        with (
            patch.object(preflight, "api", side_effect=api),
            patch.object(preflight, "validate_current_source") as source_check,
        ):
            preflight.validate_gate(ctx, env)
            self.assertEqual(
                len([path for path in calls if path.startswith("actions/")]),
                len(artifacts.WORKFLOWS),
            )
            self.assertIn("environments/testpypi", calls)
            self.assertIn("environments/testpypi-build", calls)
            self.assertNotIn("environments/pypi", calls)
            for status, conclusion in (
                ("completed", "failure"),
                ("queued", None),
                ("in_progress", None),
            ):
                with self.subTest(status=status), self.assertRaises(ValueError):
                    latest.update(run_number=2, status=status, conclusion=conclusion)
                    preflight.validate_gate(ctx, env)
            self.assertEqual(source_check.call_count, 4)

    def test_exact_latest_source_check(self):
        green = {
            "head_sha": CTX["source_sha"],
            "head_branch": "main",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "run_number": 1,
        }
        preflight.validate_ci({"workflow_runs": [green]}, CTX["source_sha"])
        for key in ("head_sha", "head_branch", "event", "status", "conclusion"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                preflight.validate_ci(
                    {"workflow_runs": [green, {**green, key: "wrong", "run_number": 2}]},
                    CTX["source_sha"],
                )
        with self.assertRaises(ValueError):
            preflight.validate_ci({"workflow_runs": []}, CTX["source_sha"])


class PublishTransportTests(unittest.TestCase):
    def test_registry_choice_and_enablement_without_any_real_uv_call(self):
        # The executable named uv is this local recording stub. No network or
        # real OIDC client can be invoked in these tests.
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            wheel, sdist = artifacts.filenames(CTX)
            for filename in (wheel, sdist):
                for suffix in ("", ".slsa.attestation", ".publish.attestation"):
                    (directory / (filename + suffix)).write_bytes(b"synthetic")
            stub = directory / "uv"
            stub.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RECORDED_ARGS"\n')
            stub.chmod(0o700)
            recorded = directory / "args"
            env = {
                "PATH": f"{directory}:/usr/bin:/bin",
                "RECORDED_ARGS": str(recorded),
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "PUBLISH_INTENT": "true",
            }
            script = Path(__file__).resolve().parents[1] / "publish.sh"
            for target, flag, url in (
                ("testpypi", "TEST_RELEASE_ENABLED", "https://test.pypi.org/legacy/"),
                ("pypi", "RELEASE_ENABLED", "https://upload.pypi.org/legacy/"),
            ):
                with self.subTest(target=target):
                    command = ["bash", str(script), "publish", str(directory), wheel, sdist]
                    rejected = subprocess.run(
                        command,
                        env={**env, "DCF_RELEASE_TARGET": target},
                        capture_output=True,
                        check=False,
                    )
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertFalse(recorded.exists())
                    subprocess.run(
                        command, env={**env, "DCF_RELEASE_TARGET": target, flag: "true"}, check=True
                    )
                    args = recorded.read_text().splitlines()
                    self.assertEqual(args[args.index("--publish-url") + 1], url)
                    self.assertEqual(args[args.index("--trusted-publishing") + 1], "always")
                    self.assertEqual(args[args.index("--attestations") + 1], "never")
                    self.assertEqual(sum(name.endswith(".attestation") for name in args), 4)
                    recorded.unlink()
            rejected = subprocess.run(
                command,
                env={
                    **env,
                    "DCF_RELEASE_TARGET": "validation",
                    "RELEASE_ENABLED": "true",
                    "TEST_RELEASE_ENABLED": "true",
                },
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(recorded.exists())


if __name__ == "__main__":
    unittest.main()
