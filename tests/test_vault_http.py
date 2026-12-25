import json
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from django_cryptic_fields import BackendRegistry, BackendUnavailableError, RetryableTransportError
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients


@unittest.skipUnless(find_spec("hvac"), "requires the vault extra")
class TransitHTTPTests(unittest.TestCase):
    def setUp(self):
        from requests import Response

        self.profile = VaultProfile(
            address="https://example.invalid",
            token="fixture-only",
            ca_bundle="/fixture.pem",
            namespace="org/team",
        )
        self.registry = BackendRegistry(
            {"v": VaultTransitBackend(self.profile, key="key")}, default="v"
        )
        self.response = Response()
        self.response.status_code = 200
        self.response._content_consumed = True
        self.response._content = b"{}"
        self.addCleanup(close_vault_clients)
        sender = patch("requests.sessions.Session.send", autospec=True, return_value=self.response)
        self.send = sender.start()
        self.addCleanup(sender.stop)

    def test_real_hvac_routes_tls_settings_and_standard_base64(self):
        self.response._content = b'{"data":{"ciphertext":"vault:v2:cGxhY2Vob2xkZXI="}}'
        native = self.registry.encrypt(b"\xfb\xff\0")
        session, request = self.send.call_args.args
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url, "https://example.invalid/v1/transit/encrypt/key")
        self.assertEqual(request.headers["X-Vault-Token"], "fixture-only")
        self.assertEqual(request.headers["X-Vault-Namespace"], "org/team")
        self.assertEqual(json.loads(request.body)["plaintext"], "+/8A")
        self.assertFalse(session.trust_env)
        self.assertFalse(self.send.call_args.kwargs["allow_redirects"])
        self.assertEqual(self.send.call_args.kwargs["verify"], "/fixture.pem")
        self.assertEqual(self.send.call_args.kwargs["timeout"], 5)
        self.response._content = b'{"data":{"plaintext":"+/8A"}}'
        self.assertEqual(self.registry.decrypt(native), b"\xfb\xff\0")
        request = self.send.call_args.args[1]
        self.assertEqual(request.url, "https://example.invalid/v1/transit/decrypt/key")
        self.assertEqual(json.loads(request.body)["ciphertext"], native.decode())

    def test_remote_errors_fail_closed_and_never_repeat(self):
        for status in (301, 307, 400, 403, 429, 500, 503):
            with self.subTest(status=status):
                self.response.status_code = status
                self.response.headers["Location"] = "https://elsewhere.invalid"
                self.response._content = (
                    b'{"data":{"plaintext":"cGxhaW50ZXh0"},"errors":["private"]}'
                )
                with self.assertRaises(BackendUnavailableError) as error:
                    self.registry.decrypt(b"vault:v1:YWJj")
                self.assertEqual(
                    type(error.exception) is RetryableTransportError, status in (429, 503)
                )
                self.assertNotIn("private", str(error.exception))
                self.assertIsNone(error.exception.__context__)
                self.assertEqual(self.send.call_count, 1)
                self.send.reset_mock()

    def test_malformed_success_cannot_become_plaintext(self):
        for raw in (
            b"[]",
            b"no-json",
            b'{"data":{}}',
            b'{"data":{"plaintext":"Zg"}}',
            b'{"data":{"plaintext":"YR=="}}',
            b'{"data":{"plaintext":0}}',
        ):
            self.response._content = raw
            with self.assertRaises(BackendUnavailableError):
                self.registry.decrypt(b"vault:v1:YWJj")
        for raw in (
            "not-a-transit-token",
            "vault:v1:A",
            "vault:v1:ABC=",
            "vault:v1:YWJj=",
            "vault:v1:AA__",
        ):
            self.response._content = json.dumps({"data": {"ciphertext": raw}}).encode()
            with self.subTest(raw=raw), self.assertRaises(BackendUnavailableError):
                self.registry.encrypt(b"")

    def test_tls_failure_not_retried_or_exposed(self):
        from requests.exceptions import SSLError, Timeout

        for exc in (SSLError("PRIVATE"), Timeout("PRIVATE")):
            self.send.side_effect = exc
            with self.assertRaises(BackendUnavailableError) as error:
                self.registry.encrypt(b"test")
            self.assertIsNone(error.exception.__context__)
            self.assertNotIn("PRIVATE", str(error.exception))
            self.assertEqual(
                type(error.exception) is RetryableTransportError, isinstance(exc, Timeout)
            )
            self.assertEqual(self.send.call_count, 1)
            self.send.reset_mock()
