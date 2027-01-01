"""Contract tests for the pinned Vault 2.2.3 policy format and Enterprise version API."""

import json
import unittest

from django_cryptic_fields import _vault_batch as batch
from django_cryptic_fields import _vault_pqc as pqc
from django_cryptic_fields.errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
)


class KeyPolicyTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "name": "example",
            "type": "aes256-gcm96",
            "latest_version_type": "aes256-gcm96",
            "latest_version": 2,
            "derived": False,
            "keys": {"1": 123, "2": 456},
        }

    def test_latest_type_is_not_policy_original_type(self):
        self.assertEqual(pqc.approved_latest(self.data, "example"), 2)
        # Example after operator's explicit algorithm rotation.
        self.assertEqual(pqc.approved_latest(dict(self.data, type="aes128-gcm96"), "example"), 2)
        for data in (
            dict(self.data, latest_version_type="aes128-gcm96"),
            dict(self.data, name="other"),
            dict(self.data, convergent_encryption=True),
            dict(self.data, derived=0),
            dict(self.data, derived=True),
            dict(self.data, convergent_encryption=None),
            dict(self.data, convergent_encryption_version=1),
            dict(self.data, kdf="anything"),
            dict(self.data, keys={"1": 123}),
            dict(self.data, keys={"2": True}),
        ):
            with self.subTest(data=data), self.assertRaises(BackendUnavailableError):
                pqc.approved_latest(data, "example")
        for field in ("name", "type", "derived", "keys", "latest_version", "latest_version_type"):
            with self.subTest(field=field), self.assertRaises(BackendUnavailableError):
                pqc.approved_latest({k: v for k, v in self.data.items() if k != field}, "example")

    def test_historical_requires_the_requested_versions_own_type(self):
        response = {"type": "aes256-gcm96", "version": 1, "name": "example"}
        pqc.approve_version(response, "example", 1)
        for data in (
            self.data,
            dict(response, version=True),
            dict(response, version=2),
            dict(response, type="chacha20-poly1305"),
            dict(response, name="wrong"),
            {"name": "example", "version": 1, "latest_version_type": "aes256-gcm96"},
        ):
            with self.subTest(data=data), self.assertRaises(BackendUnavailableError):
                pqc.approve_version(data, "example", 1)
        for bad in (-1, 0, "2", 3.0, False, 2**40):
            with self.subTest(v=bad), self.assertRaises(BackendUnavailableError):
                pqc.approved_latest(dict(self.data, latest_version=bad), "example")

    def test_versions_checked_before_post(self):
        v = pqc.versions_for_decrypt((b"vault:v2:eA==", b"vault:v1:eg==", b"vault:v1:eA=="))
        self.assertEqual(v, {1, 2})
        self.assertEqual(pqc.historical_versions(v, 3), (1, 2))
        self.assertEqual(pqc.historical_versions(v, 2), (1,))
        with self.assertRaises(BackendUnavailableError):
            pqc.historical_versions(v, 1)
        for token in (
            b"vault:v01:eA==",
            b"vault:v2147483648:eA==",
            b"vault:v1:",
            b"vault:v" + b"9" * 4096 + b":eA==",
        ):
            with self.subTest(token=token[:16]), self.assertRaises(BatchOperationError) as err:
                pqc.versions_for_decrypt((b"vault:v1:eA==", token))
            self.assertEqual(err.exception.indices, (1,))
            self.assertEqual(err.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)

    def test_envelope_is_bounded_and_unambiguous(self):
        self.assertEqual(pqc.metadata_data(json.dumps({"data": self.data}).encode()), self.data)
        for raw in (
            b'{"data": {}, "data": {}}',
            b'{"data":{"version": 1, "version": 2}}',
            b'{"data": {}, "errors": ["secret"]}',
            b'{"data": {"number": NaN}}',
            b'{"data": null}',
            b"[]",
            b"\xff",
            b"{",
            b" " * (pqc.METADATA_LIMIT + 1),
        ):
            with self.subTest(raw=raw[:64]), self.assertRaises(BackendUnavailableError) as err:
                pqc.metadata_data(raw)
            self.assertIsNone(err.exception.__context__)

    def test_pin_must_match_both_fields(self):
        pqc.require_ciphertext_version("vault:v2:eg==", 2, 2)
        for token, reported in (
            ("vault:v1:eg==", 2),
            ("vault:v2:eg==", None),
            ("vault:v2:eg==", True),
            ("vault:v2:eg==", "2"),
        ):
            with (
                self.subTest(token=token, reported=reported),
                self.assertRaises(BackendUnavailableError),
            ):
                pqc.require_ciphertext_version(token, 2, reported)


class StrictWireTests(unittest.TestCase):
    def test_exact_pinned_frame_and_chunk_split(self):
        version = 2147483647
        first = next(iter(batch.plan([b"x"], 10, 1024, True, key_version=version)))
        threshold = len(first.body)
        rows = list(batch.plan([b"x", b"y"], 10, threshold, True, key_version=version))
        self.assertEqual([len(x.body) for x in rows], [threshold] * 2)
        self.assertEqual([x.key_version for x in rows], [version] * 2)
        self.assertTrue(
            all(json.loads(x.body)["batch_input"][0]["key_version"] == version for x in rows)
        )
        with self.assertRaises(BatchOperationError):
            batch.plan([b"x"], 10, threshold - 1, True, key_version=version)
        original = next(iter(batch.plan([b"x"], 10, 1024, True)))
        self.assertNotIn("key_version", json.loads(original.body)["batch_input"][0])
        for bad in (True, 0, 2**31):
            with self.subTest(bad=bad), self.assertRaises(BackendUnavailableError):
                batch.plan([b"x"], 10, 1024, True, key_version=bad)

    def test_pinned_result_validates_each_declared_and_embedded_version(self):
        req = next(iter(batch.plan([b"x"], 10, 1024, True, key_version=7)))
        row = {"reference": req.prefix + "0", "ciphertext": "vault:v7:eA==", "key_version": 7}

        def result(r):
            return batch.parse(req, 200, json.dumps({"data": {"batch_results": [r]}}).encode())

        self.assertEqual(result(row), [b"vault:v7:eA=="])
        for bad in (
            dict(row, key_version=None),
            dict(row, key_version=9),
            dict(row, ciphertext="vault:v2:eA=="),
        ):
            with self.subTest(bad=bad), self.assertRaises(BatchOperationError) as err:
                result(bad)
            self.assertEqual(err.exception.reason, BatchFailureReason.INVALID_RESULT)
