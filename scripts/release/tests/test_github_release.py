"""Production release state machine tests; every external operation is simulated."""

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import artifacts
import attestations
import github_release as release
import test_release as fixtures

CTX = fixtures.CTX
ENV = {
    "GH_TOKEN": "fixture-workflow-token",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "RELEASE_ENABLED": "true",
    "PUBLISH_INTENT": "true",
    "GITHUB_WORKFLOW_SHA": CTX["source_sha"],
    "GITHUB_WORKFLOW_REF": f"{artifacts.REPOSITORY}/{artifacts.WORKFLOW}@{CTX['source_ref']}",
}
SETTINGS = "fixture-settings-read-only"


class Response:
    def __init__(self, status, value):
        self.status = status
        self.value = json.dumps(value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def read(self, cap):
        return self.value[:cap]


class CredentialTests(unittest.TestCase):
    def test_isolated_settings_and_upload_credentials(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {**ENV, release.SETTINGS_TOKEN: SETTINGS}, clear=True),
        ):
            file = Path(tmp) / "fixture.whl"
            file.write_bytes(b"synthetic")
            asset = {
                "path": file,
                "size": file.stat().st_size,
                "digest": "sha256:" + artifacts.sha256(file),
            }
            token = release.take_settings_token()
            self.assertEqual(token, SETTINGS)
            self.assertNotIn(release.SETTINGS_TOKEN, os.environ)
            response = {
                "name": file.name,
                "size": asset["size"],
                "digest": asset["digest"],
                "state": "uploaded",
            }
            opener = Mock()
            opener.open.side_effect = [
                Response(200, {"enabled": True}),
                Response(201, {"id": 123}),
                Response(201, response),
            ]
            with patch.object(release, "build_opener", return_value=opener):
                release.require_immutable_enabled(token)
                self.assertEqual(release.release_id(release.create_draft(CTX)), 123)
                release.upload_asset(123, file.name, asset)
            request, create, upload = [call.args[0] for call in opener.open.call_args_list]
            self.assertEqual(request.full_url, release.SETTINGS_URL)
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), f"Bearer {SETTINGS}")
            self.assertEqual(create.get_method(), "POST")
            self.assertEqual(
                create.full_url, f"https://api.github.com/repos/{artifacts.REPOSITORY}/releases"
            )
            self.assertEqual(create.get_header("Authorization"), f"Bearer {ENV['GH_TOKEN']}")
            self.assertEqual(json.loads(create.data)["tag_name"], "v1.2.3")
            self.assertEqual(json.loads(create.data)["target_commitish"], CTX["source_sha"])
            self.assertIs(json.loads(create.data)["draft"], True)
            self.assertEqual(upload.get_method(), "POST")
            self.assertEqual(
                upload.full_url,
                f"https://uploads.github.com/repos/{artifacts.REPOSITORY}/releases/123/assets?name=fixture.whl",
            )
            self.assertEqual(upload.get_header("Authorization"), f"Bearer {ENV['GH_TOKEN']}")
            self.assertEqual(upload.data, file.read_bytes())

    def test_immutable_setting_false_missing_unreadable_or_wrong_type(self):
        for value in (False, None, "true", 1):
            opener = Mock()
            opener.open.return_value = Response(200, {"enabled": value})
            with (
                self.subTest(value=value),
                patch.object(release, "build_opener", return_value=opener),
                self.assertRaises(ValueError),
            ):
                release.require_immutable_enabled(SETTINGS)
        for status in (401, 403, 404):
            opener = Mock()
            opener.open.side_effect = HTTPError(
                release.SETTINGS_URL, status, "not available", {}, None
            )
            with (
                self.subTest(status=status),
                patch.object(release, "build_opener", return_value=opener),
                self.assertRaisesRegex(ValueError, "Cannot read"),
            ):
                release.require_immutable_enabled(SETTINGS)

    def test_no_settings_secret_use_workflow_token_and_refuse_missing_workflow_token(self):
        with patch.dict(os.environ, ENV, clear=True):
            self.assertEqual(release.take_settings_token(), ENV["GH_TOKEN"])
        with (
            patch.dict(os.environ, {release.SETTINGS_TOKEN: SETTINGS}, clear=True),
            self.assertRaises(ValueError),
        ):
            release.take_settings_token()
        with (
            patch.dict(os.environ, {**ENV, release.SETTINGS_TOKEN: ENV["GH_TOKEN"]}, clear=True),
            self.assertRaises(ValueError),
        ):
            release.take_settings_token()


class SimulatedReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.root = self.directory / "artifacts"
        self.root.mkdir()
        (self.root / "dist").mkdir()
        (self.root / "proofs").mkdir()
        wheel, sdist = artifacts.filenames(CTX)
        metadata = b"Name: django-cryptic-fields\nVersion: 1.2.3\n\n"
        with zipfile.ZipFile(self.root / "dist" / wheel, "w") as archive:
            archive.writestr("django_cryptic_fields-1.2.3.dist-info/METADATA", metadata)
        with tarfile.open(self.root / "dist" / sdist, "w:gz") as archive:
            info = tarfile.TarInfo("django_cryptic_fields-1.2.3/PKG-INFO")
            info.size = len(metadata)
            archive.addfile(info, io.BytesIO(metadata))
        artifacts.write_json(self.root / "manifest.json", artifacts.manifest(self.root, CTX))
        for filename in (wheel, sdist):
            for kind in attestations.PREDICATES:
                for name in attestations.proof_names(filename, kind):
                    (self.root / "proofs" / name).write_bytes(name.encode())
        self.assets = release.release_assets(self.root, CTX)
        self.assertEqual(len(self.assets), 11)
        self.tag = "v1.2.3"
        self.info = None
        self.remote_assets = []
        self.events = []
        self.failure = None
        self.gate_count = 0

    def fixture_info(self, *, draft):
        return {
            "id": 123,
            "tag_name": self.tag,
            "name": self.tag,
            "body": release.release_notes(CTX),
            "draft": draft,
            "prerelease": False,
            "immutable": not draft,
        }

    def api(self, path, **params):
        if path == "releases":
            return [self.info.copy()] if self.info else []
        if path == "releases/123":
            return self.info.copy()
        if path == "releases/123/assets":
            return [item.copy() for item in self.remote_assets]
        raise AssertionError(path)

    def gh(self, action, *args):
        if "--help" in args:
            if self.failure == "legacy-generic-help":
                return b"Manage releases\nUsage: gh release <command> [flags]"
            return {
                "verify": b"USAGE\n  gh release verify [<tag>] [flags]\n",
                "verify-asset": b"USAGE\n  gh release verify-asset [<tag>] <file-path> [flags]\n",
            }[action]
        self.events.append(action)
        self.assertEqual(args[0], self.tag)
        self.assertFalse(self.info["draft"])
        if action == "verify":
            if self.failure == "native-release":
                raise ValueError("native release verification failed")
            return b'{"proof":"synthetic"}'
        if action == "verify-asset":
            self.assertIn(Path(args[1]).name, self.assets)
            if self.failure == "native-asset":
                raise ValueError("native asset verification failed")
            return b"verified"
        raise AssertionError(action)

    def create_draft(self, ctx):
        self.events.append("create")
        self.assertIsNone(self.info)
        self.assertEqual(ctx, CTX)
        self.info = self.fixture_info(draft=True)
        created = self.info.copy()
        if self.failure == "replaced-draft":
            self.info["id"] = 222
        return created

    def stage_asset(self, identifier, name, asset):
        self.assertEqual(identifier, 123)
        self.assertTrue(self.info["draft"])
        self.assertEqual(asset, self.assets[name])
        item = {"name": name, "size": asset["size"], "digest": asset["digest"], "state": "uploaded"}
        self.remote_assets.append(item)
        self.events.append("stage-asset")
        if len(self.remote_assets) == 11:
            match self.failure:
                case "digest":
                    item["digest"] = "sha256:" + "0" * 64
                case "size":
                    item["size"] += 1
                case "missing":
                    self.remote_assets.pop()
                case "extra":
                    self.remote_assets.append({**item, "name": "unexpected"})
                case "unuploaded":
                    item["state"] = "starter"

    def gate(self, ctx, env):
        self.gate_count += 1
        self.assertNotIn(release.SETTINGS_TOKEN, os.environ)
        if self.failure == "moved-tag" and self.gate_count == 2:
            raise ValueError("remote release tag moved")

    def immutable(self, credential):
        self.assertEqual(credential, SETTINGS)
        if self.failure == "immutable":
            raise ValueError("immutable setting disabled")

    def subprocess_check_output(self, args, **kwargs):
        self.assertEqual(args, ["gh", "--version"])
        if self.failure == "wrong-cli-version":
            return "gh version 2.46.0 (2025-01-13 Debian)"
        return f"gh version {release.GH_VERIFIER_VERSION} (synthetic)"

    def subprocess_run(self, args, **kwargs):
        self.assertNotIn(release.SETTINGS_TOKEN, os.environ)
        if args[:2] == ["bash", "scripts/release/publish.sh"]:
            self.events.append("pypi")
            self.assertTrue(self.info["draft"])
            self.assertEqual(len(self.remote_assets), 11)
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            self.assertNotIn(release.SETTINGS_TOKEN, kwargs["env"])
            if self.failure == "pypi":
                raise ValueError("PyPI upload refused")
        elif args[:2] == ["gh", "api"]:
            self.events.append("publish-github")
            self.assertIn("verify-pypi", self.events)
            self.assertEqual(args[-2:], ["-F", "draft=false"])
            self.assertIn(f"repos/{artifacts.REPOSITORY}/releases/123", args)
            self.info["draft"] = False
            self.info["immutable"] = self.failure != "published-mutable"
        else:
            raise AssertionError(args)

    def registry(self, root, ctx, evidence):
        self.events.append("verify-pypi")
        self.assertTrue(self.info["draft"])
        self.assertIn("pypi", self.events)
        if self.failure == "integrity":
            raise ValueError("PyPI integrity refused")
        if self.failure == "changed-after-pypi":
            self.remote_assets.pop()

    def exercise(self, ctx=CTX):
        # Actual JSON/digest/asset set/state machine runs. Signature verification
        # and remote APIs are independent mocked boundaries (never real writes).
        with ExitStack() as stack:
            stack.enter_context(
                patch.dict(os.environ, {**ENV, release.SETTINGS_TOKEN: SETTINGS}, clear=True)
            )
            credential = release.take_settings_token()
            for name, fn in (
                ("api", self.api),
                ("gh", self.gh),
                ("upload_asset", self.stage_asset),
                ("create_draft", self.create_draft),
                ("validate_gate", self.gate),
                ("require_immutable_enabled", self.immutable),
                ("verify_registry", self.registry),
                ("prepare", lambda *args: {}),
                ("verify_publication", lambda *args: None),
                ("validate_current_source", lambda *args: None),
            ):
                stack.enter_context(patch.object(release, name, side_effect=fn))
            stack.enter_context(
                patch.object(release.subprocess, "run", side_effect=self.subprocess_run)
            )
            stack.enter_context(
                patch.object(
                    release.subprocess, "check_output", side_effect=self.subprocess_check_output
                )
            )
            return release.publish_production(
                self.root,
                ctx,
                self.directory / "publication",
                self.directory / "registry",
                self.directory / "github",
                credential,
            )

    def test_successful_production_order_and_every_asset(self):
        self.exercise()
        self.assertEqual(
            self.events,
            [
                "create",
                *(["stage-asset"] * 11),
                "pypi",
                "verify-pypi",
                "publish-github",
                "verify",
                *(["verify-asset"] * 11),
            ],
        )
        self.assertTrue(self.info["immutable"])
        self.assertTrue((self.directory / "github" / "verified-assets.json").is_file())
        self.assertEqual(
            len(json.loads((self.directory / "github" / "verified-assets.json").read_text())), 11
        )

    def test_legacy_generic_help_exit_zero_or_wrong_cli_version_refuses_before_write(self):
        for failure in ("wrong-cli-version", "legacy-generic-help"):
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                self.failure = failure
                self.exercise()
            self.assertEqual(self.events, [])
            self.assertIsNone(self.info)
            self.assertEqual(self.gate_count, 0)

    def test_replacement_draft_id_is_never_used_for_assets_or_publication(self):
        self.failure = "replaced-draft"
        with self.assertRaisesRegex(ValueError, "created draft was replaced"):
            self.exercise()
        self.assertEqual(self.events, ["create"])
        self.assertEqual(self.info["id"], 222)
        self.assertEqual(
            json.loads((self.directory / "github" / "draft.json").read_text())["id"], 123
        )
        self.assertEqual(self.remote_assets, [])

    def test_existing_draft_or_release_not_touched(self):
        for draft in (True, False):
            with self.subTest(draft=draft):
                self.info = self.fixture_info(draft=draft)
                # Refusal occurs after evidence dir creation; use a fresh path.
                with self.assertRaisesRegex(ValueError, "already exists"):
                    self.exercise()
                self.assertEqual(self.events, [])
                (self.directory / "github").rmdir()

    def test_draft_asset_mismatch_refuses_before_pypi(self):
        for failure in ("digest", "size", "missing", "extra", "unuploaded"):
            with self.subTest(failure=failure):
                self.failure = failure
                self.events.clear()
                self.remote_assets.clear()
                self.info = None
                with self.assertRaises(ValueError):
                    self.exercise()
                self.assertNotIn("pypi", self.events)
                self.assertTrue(self.info["draft"])
                (self.directory / "github" / "draft.json").unlink()
                (self.directory / "github").rmdir()

    def test_immutable_disabled_or_tag_moved_refuses_before_pypi(self):
        self.failure = "immutable"
        with self.assertRaises(ValueError):
            self.exercise()
        self.assertEqual(self.events, [])
        self.failure = "moved-tag"
        self.gate_count = 0
        with self.assertRaisesRegex(ValueError, "tag moved"):
            self.exercise()
        self.assertNotIn("pypi", self.events)
        self.assertTrue(self.info["draft"])

    def test_pypi_failure_integrity_failure_and_concurrent_draft_edit_never_publish_github(self):
        for failure in ("pypi", "integrity", "changed-after-pypi"):
            with self.subTest(failure=failure):
                self.failure = failure
                self.info = None
                self.events.clear()
                self.remote_assets.clear()
                with self.assertRaises(ValueError):
                    self.exercise()
                self.assertTrue(self.info["draft"])
                self.assertNotIn("publish-github", self.events)
                (self.directory / "github" / "draft.json").unlink()
                (self.directory / "github").rmdir()

    def test_native_verification_failure_never_reports_success(self):
        for failure in ("native-release", "native-asset", "published-mutable"):
            with self.subTest(failure=failure):
                self.failure = failure
                self.info = None
                self.events.clear()
                self.remote_assets.clear()
                with self.assertRaises(ValueError):
                    self.exercise()
                self.assertFalse(self.info["draft"])
                self.assertFalse((self.directory / "github" / "verified-assets.json").exists())
                for file in (self.directory / "github").iterdir():
                    file.unlink()
                (self.directory / "github").rmdir()

    def test_validation_and_testpypi_never_touch_github_release(self):
        for target in ("validation", "testpypi"):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "production-only"):
                self.exercise({**CTX, "release_target": target})
            self.assertIsNone(self.info)
            self.assertEqual(self.events, [])

    def test_sidecar_is_copied_byte_for_byte(self):
        destination = self.directory / "publication"
        with (
            patch.object(attestations, "verified_proofs", return_value={}),
            patch.object(attestations, "verify_publication"),
        ):
            attestations.prepare(self.root, CTX, destination)
        for item in artifacts.filenames(CTX):
            for kind in attestations.PREDICATES:
                _, name = attestations.proof_names(item, kind)
                self.assertEqual(
                    (destination / name).read_bytes(), (self.root / "proofs" / name).read_bytes()
                )
        _, first = attestations.proof_names(artifacts.filenames(CTX)[0], "slsa")
        (destination / first).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "sidecar bytes changed"):
            attestations.verify_publication(self.root, CTX, destination, {})


if __name__ == "__main__":
    unittest.main()
