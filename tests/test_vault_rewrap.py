"""Wire contracts for the public same-key rewrap APIs; no network or credentials."""

import base64
import json
import ssl
import traceback
import unittest
from importlib.util import find_spec
from unittest.mock import patch
from urllib.parse import urlsplit

from django_cryptic_fields.errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
)
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

_META = "/v1/fixture/keys/app"
_OP = "/v1/fixture/rewrap/app"
_SOURCE = b"vault:v1:YWJj"
_TARGET = b"vault:v2:ZGVm"
_MARKER = "fixture-secret-from-provider"
_META_REPLY = {
    "name": "app",
    "type": "aes256-gcm96",
    "latest_version_type": "aes256-gcm96",
    "derived": False,
    "supports_encryption": True,
    "supports_decryption": True,
    "latest_version": 2,
    "min_available_version": 0,
    "min_decryption_version": 1,
    "min_encryption_version": 0,
    "keys": {"1": 123, "2": 456},
}
_HISTORICAL = {"name": "app", "type": "aes256-gcm96", "version": 1}


@unittest.skipUnless(find_spec("hvac"), "requires the vault extra")
class VaultRewrapWireTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.metadata = _META_REPLY
        self.historical = _HISTORICAL
        self.historical_status = 200
        self.reject_metadata = None
        self.change_reply = None
        self.strict = False
        for mock in (
            patch("requests.sessions.Session.send", side_effect=self._send, autospec=True),
            patch(
                "django_cryptic_fields.vault.resolve_pqc_policy",
                side_effect=lambda: (self.strict, frozenset()),
            ),
            patch("django_cryptic_fields._pqc_tls.require_strict_tls_support"),
            patch(
                "django_cryptic_fields._vault_http.strict_tls_context",
                return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            ),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.addCleanup(close_vault_clients)

    def _backend(self, **limits):
        profile = VaultProfile(
            address="https://vault.fixture.invalid",
            token="fixture-only-token",
            namespace="team/subteam",
        )
        return VaultTransitBackend(profile, key="app", mount="fixture", **limits)

    def _send(self, _session, request, **kwargs):
        from requests import Response

        path = urlsplit(request.url).path
        self.assertEqual(request.headers["X-Vault-Token"], "fixture-only-token")
        self.assertEqual(request.headers["X-Vault-Namespace"], "team/subteam")
        self.assertEqual(request.headers["Accept-Encoding"], "identity")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.events.append((request.method, path, request.body))
        status = 200
        if request.method == "GET" and path == _META:
            body = {"data": self.metadata}
            if self.reject_metadata is not None:
                status, body = self.reject_metadata, {"errors": [_MARKER]}
        elif request.method == "GET" and path == f"{_META}/1":
            status, body = self.historical_status, {"data": self.historical}
        else:
            self.assertEqual((request.method, path), ("POST", _OP))
            self.assertEqual(request.headers["Content-Type"], "application/json")
            self.assertEqual(int(request.headers["Content-Length"]), len(request.body))
            envelope = json.loads(request.body)
            self.assertEqual(set(envelope), {"batch_input"})
            sent = envelope["batch_input"]
            for row in sent:
                self.assertEqual(set(row), {"ciphertext", "key_version", "reference"})
                self.assertEqual(row["key_version"], 2)
            result = [
                {
                    "reference": row["reference"],
                    "ciphertext": _TARGET.decode("ascii"),
                    "key_version": 2,
                }
                for row in sent
            ]
            if self.change_reply is not None:
                status, result = self.change_reply(result)
            body = {"data": {"batch_results": result}}
        response = Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response._content_consumed = True
        return response

    def _paths(self):
        return [(method, path) for method, path, _ in self.events]

    def _assert_clean(self, error):
        self.assertIsNone(error.__context__)
        stack = "".join(traceback.format_exception(error))
        for value in (str(_SOURCE), _MARKER, "fixture-only-token", "vault.fixture.invalid"):
            self.assertNotIn(value, stack)

    def test_pins_both_metadata_and_each_row_once_on_same_wire(self):
        backend = self._backend(max_batch_items=2)
        self.assertEqual(backend.rewrap(_SOURCE, source_version=1, target_version=2), _TARGET)
        self.assertEqual(self._paths(), [("GET", _META), ("POST", _OP)])
        self.events.clear()
        self.assertEqual(
            backend.rewrap_many([_SOURCE] * 5, source_version=1, target_version=2), [_TARGET] * 5
        )
        self.assertEqual(self._paths(), [("GET", _META), *([("POST", _OP)] * 3)])
        chunks = [
            json.loads(body)["batch_input"] for method, _, body in self.events if method == "POST"
        ]
        self.assertEqual([len(chunk) for chunk in chunks], [2, 2, 1])
        references = {row["reference"] for chunk in chunks for row in chunk}
        self.assertEqual(len(references), 5)

    def test_limits_apply_before_reading_metadata_also_for_late_bad_values(self):
        backend = self._backend(max_batch_bytes=512)
        self.assertEqual(backend.rewrap_many([], source_version=1, target_version=2), [])
        for source, target in ((1, 1), (2, 1), (True, 2), (1, 2**31)):
            with self.subTest(source=source, target=target), self.assertRaises(ConfigurationError):
                backend.rewrap_many([], source_version=source, target_version=target)
        for token in (_TARGET, b"vault:v1:not+canonical=", b"DCF\x01" + _SOURCE):
            with self.subTest(token=token), self.assertRaises(BatchOperationError) as raised:
                backend.rewrap_many([_SOURCE, token], source_version=1, target_version=2)
            self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
            self.assertEqual(raised.exception.indices, (1,))
        with self.assertRaises(InvalidCiphertextError) as raised:
            backend.rewrap(b"vault:v1:=", source_version=1, target_version=2)
        self._assert_clean(raised.exception)
        cases = (
            ([_SOURCE, b"vault:v1:" + base64.b64encode(b"x" * 512)], 512, (1,)),
            ([_SOURCE] * 1025, 512, ()),
            ([b"vault:v1:" + base64.b64encode(b"x" * (512 * 1024))] * 13, 1024**2, ()),
        )
        for values, limit, indices in cases:
            with (
                self.subTest(limit=limit, count=len(values)),
                self.assertRaises(BatchOperationError) as e,
            ):
                self._backend(max_batch_bytes=limit).rewrap_many(
                    values, source_version=1, target_version=2
                )
            self.assertEqual(e.exception.reason, BatchFailureReason.OPERATION_FAILED)
            self.assertEqual(e.exception.indices, indices)
        self.assertEqual(self.events, [])

    def test_metadata_refusals_do_not_reach_rewrap(self):
        cases = (
            {"name": "other"},
            {"derived": True},
            {"convergent_encryption": True},
            {"kdf": "unsupported"},
            {"type": "aes128-gcm96"},
            {"latest_version_type": "aes128-gcm96"},
            {"latest_version": 3, "keys": {"1": 123, "2": 456, "3": 789}},
            {"keys": {"2": 456}},
            {"min_decryption_version": 2},
            {"min_available_version": 2},
            {"min_encryption_version": 3},
            {"supports_encryption": False},
            {"supports_decryption": 1},
        )
        backend = self._backend()
        for change in cases:
            self.events.clear()
            self.metadata = {**_META_REPLY, **change}
            with self.subTest(change=change), self.assertRaises(BackendUnavailableError) as raised:
                backend.rewrap(_SOURCE, source_version=1, target_version=2)
            self._assert_clean(raised.exception)
            self.assertEqual(self._paths(), [("GET", _META)])

    def test_strict_verifies_exact_historical_algorithm_without_fallback(self):
        self.strict = True
        backend = self._backend()
        self.assertEqual(backend.rewrap(_SOURCE, source_version=1, target_version=2), _TARGET)
        self.assertEqual(self._paths(), [("GET", _META), ("GET", f"{_META}/1"), ("POST", _OP)])
        for status, data in (
            (404, _HISTORICAL),
            (200, dict(_HISTORICAL, type="aes128-gcm96")),
            (200, dict(_HISTORICAL, version=2)),
            (200, dict(_HISTORICAL, derived=True)),
        ):
            self.events.clear()
            self.historical_status, self.historical = status, data
            with self.subTest(status=status, data=data), self.assertRaises(BackendUnavailableError):
                backend.rewrap(_SOURCE, source_version=1, target_version=2)
            self.assertEqual(self._paths(), [("GET", _META), ("GET", f"{_META}/1")])

    def test_partial_error_uses_global_indices_stops_chunks_and_redacts(self):
        backend = self._backend(max_batch_items=2)

        def reply(rows):
            if len(self.events) == 3:
                rows[1] = {"reference": rows[1]["reference"], "error": _MARKER}
                return 400, rows
            return 200, rows

        self.change_reply = reply
        with self.assertRaises(BatchOperationError) as raised:
            backend.rewrap_many([_SOURCE] * 6, source_version=1, target_version=2)
        self.assertEqual(raised.exception.reason, BatchFailureReason.OPERATION_FAILED)
        self.assertEqual(raised.exception.indices, (3,))
        self.assertEqual(self._paths(), [("GET", _META), ("POST", _OP), ("POST", _OP)])
        self._assert_clean(raised.exception)

    def test_each_reply_is_pinned_and_references_cannot_be_substituted(self):
        backend = self._backend()
        for override in (
            {"key_version": 1},
            {"key_version": None},
            {"ciphertext": _SOURCE.decode()},
            {"reference": "unknown"},
            {"ciphertext": "vault:v2:broken"},
            {"plaintext": _MARKER},
        ):
            self.events.clear()
            self.change_reply = lambda rows, override=override: (
                200,
                [rows[0], {**rows[1], **override}],
            )
            with self.subTest(override=override), self.assertRaises(BatchOperationError) as raised:
                backend.rewrap_many([_SOURCE] * 2, source_version=1, target_version=2)
            self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_RESULT)
            self._assert_clean(raised.exception)

    def test_transient_preflight_and_request_errors_are_never_retried(self):
        backend = self._backend(max_batch_items=1)
        self.reject_metadata = 503
        with self.assertRaises(RetryableTransportError) as raised:
            backend.rewrap(_SOURCE, source_version=1, target_version=2)
        self._assert_clean(raised.exception)
        self.assertEqual(self._paths(), [("GET", _META)])
        self.events.clear()
        self.reject_metadata = None
        self.change_reply = lambda rows: (429, rows)
        with self.assertRaises(BatchOperationError) as batch:
            backend.rewrap_many([_SOURCE] * 2, source_version=1, target_version=2)
        self.assertEqual(batch.exception.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
        self.assertEqual(batch.exception.indices, (0,))
        self.assertEqual(self._paths(), [("GET", _META), ("POST", _OP)])
