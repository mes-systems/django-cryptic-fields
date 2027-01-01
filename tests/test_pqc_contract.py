"""Installed public Vault clients over real loopback TLS, without a real Vault here.

Set DCF_TEST_PQC_TLS=1 in the mandatory hybrid-runtime lane: missing capabilities
or Vault extras then fail the tests rather than making them disappear.
"""

import asyncio
import json
import os
import ssl
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django.test import override_settings

from django_cryptic_fields import BackendUnavailableError, RetryableTransportError
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)

_LOGIN = "/v1/auth/approle/login"
_METADATA = "/v1/transit/keys/invoices"
_ENCRYPT = "/v1/transit/encrypt/invoices"
_TOKEN = "ephemeral-fixture-client"
_NATIVE = "vault:v2:cHJvb2Y="


@contextmanager
def _peer(pair, *, group="X25519MLKEM768", cipher="TLS_AES_256_GCM_SHA384", metadata="ok"):
    # This peer records the first request as well (including a rejected login).
    # A missing callback is only meaningful after the positive/ordinary-policy control.
    observations = []
    received_application_bytes = threading.Event()

    class ReceivingSocket(ssl.SSLSocket):
        def recv_into(self, *args, **kwargs):
            size = super().recv_into(*args, **kwargs)
            if size > 0:
                received_application_bytes.set()
            return size

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def handle_one_request(self):
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionResetError):
                # Refusing a post-handshake certificate policy closes the peer
                # without an HTTP request. Positive controls still require a reply.
                self.close_connection = True

        def dispatch(self):
            received = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.loads(received) if received else {}
            connection = self.connection
            assert sys.version_info >= (3, 15) and isinstance(connection, ssl.SSLSocket)
            selected = connection.cipher()
            assert selected is not None
            observations.append(
                (
                    self.command,
                    self.path,
                    connection.version(),
                    connection.group(),
                    selected[0],
                    body.get("key_version"),
                )
            )
            status, response = 403, {}
            if self.command == "POST" and self.path == _LOGIN:
                if body.get("role_id") == "test-role" and body.get("secret_id") == "test-secret":
                    status, response = (
                        200,
                        {"auth": {"client_token": _TOKEN, "lease_duration": 120}},
                    )
            elif self.headers.get("X-Vault-Token") == _TOKEN:
                if self.command == "GET" and self.path == _METADATA and metadata != "deny":
                    typ = "aes256-gcm96" if metadata == "ok" else "aes128-gcm96"
                    status, response = (
                        200,
                        {
                            "data": {
                                "type": typ,
                                "latest_version_type": typ,
                                "latest_version": 2,
                                "name": "invoices",
                                "derived": False,
                                "keys": {"1": 1720960000, "2": 1720960001},
                            }
                        },
                    )
                elif (
                    self.command == "POST"
                    and self.path == _ENCRYPT
                    and body.get("plaintext") == "cHJvb2Y="
                ):
                    status, response = 200, {"data": {"ciphertext": _NATIVE, "key_version": 2}}
            wire = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        do_POST = do_GET = dispatch

    if sys.version_info < (3, 15):
        raise RuntimeError("hybrid TLS contract requires CPython 3.15 or later")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.sslsocket_class = ReceivingSocket
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_groups(group)
    context.set_ciphersuites(cipher)
    context.load_cert_chain(*pair)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.05), daemon=True
        )
        worker.start()
        try:
            yield (
                f"https://localhost:{server.server_port}",
                observations,
                received_application_bytes,
            )
        finally:
            server.shutdown()
            worker.join(timeout=5)
            if worker.is_alive():
                raise RuntimeError("TLS test peer did not exit")


def _backend(origin, ca):
    return VaultTransitBackend(
        VaultProfile(
            address=origin,
            ca_bundle=ca,
            approle=VaultAppRole(role_id="test-role", secret_id="test-secret"),
        ),
        key="invoices",
    )


def _write(backend, native_async):
    if not native_async:
        return backend.encrypt(b"proof")

    async def write_and_close():
        try:
            return await backend.aencrypt(b"proof")
        finally:
            await aclose_vault_clients()

    return asyncio.run(write_and_close())


@unittest.skipUnless(os.environ.get("DCF_TEST_PQC_TLS") == "1", "dedicated hybrid TLS lane")
class StrictVaultWireContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from django.conf import settings
        from django.utils.functional import empty
        from test_pqc_tls import _identity

        # Do not initialize the caller’s global Django settings during suite discovery.
        reset = patch.object(settings, "_wrapped", empty)
        reset.start()
        cls.addClassCleanup(reset.stop)
        settings.configure()
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        ca, (cls.ca, _) = _identity(root, "ca", ec.generate_private_key(ec.SECP384R1()))
        _, cls.good = _identity(root, "good", ec.generate_private_key(ec.SECP384R1()), issuer=ca)
        _, cls.small = _identity(root, "small", rsa.generate_private_key(65537, 2048), issuer=ca)

    def tearDown(self):
        close_vault_clients()

    def test_negotiated_full_handshake_binds_login_metadata_and_pinned_write(self):
        for native_async in (False, True):
            with self.subTest(native_async=native_async), _peer(self.good) as (origin, seen, _):
                with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
                    self.assertEqual(
                        _write(_backend(origin, self.ca), native_async), _NATIVE.encode()
                    )
                self.assertEqual(
                    [(m, p) for m, p, *_ in seen],
                    [("POST", _LOGIN), ("GET", _METADATA), ("POST", _ENCRYPT)],
                )
                self.assertEqual(
                    {row[2:5] for row in seen},
                    {("TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384")},
                )
                self.assertEqual(seen[-1][-1], 2)

    def test_unacceptable_peer_never_receives_approle_or_application_bytes(self):
        for case, pair, kwargs in (
            ("classical group", self.good, {"group": "X25519"}),
            ("wrong suite", self.good, {"cipher": "TLS_AES_128_GCM_SHA256"}),
            ("small RSA leaf", self.small, {}),
        ):
            for native_async in (False, True):
                with (
                    self.subTest(case=case, native_async=native_async),
                    _peer(pair, **kwargs) as (origin, seen, received),
                ):
                    with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=False):
                        self.assertEqual(
                            _write(_backend(origin, self.ca), native_async), _NATIVE.encode()
                        )
                    self.assertEqual([row[1] for row in seen], [_LOGIN, _ENCRYPT])
                    self.assertTrue(received.is_set())
                    seen.clear()
                    received.clear()
                    with (
                        override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True),
                        self.assertRaises(BackendUnavailableError) as denied,
                    ):
                        _write(_backend(origin, self.ca), native_async)
                    self.assertNotIsInstance(denied.exception, RetryableTransportError)
                    self.assertEqual(seen, [], "strict refusal came after HTTP dispatch")
                    self.assertFalse(received.is_set(), "peer received bytes before refusal")

    def test_metadata_denial_or_disallowed_type_sends_no_transit_payload(self):
        for metadata in ("deny", "wrong-type"):
            for native_async in (False, True):
                with (
                    self.subTest(metadata=metadata, native_async=native_async),
                    _peer(self.good, metadata=metadata) as (origin, seen, _),
                ):
                    with (
                        override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True),
                        self.assertRaises(BackendUnavailableError),
                    ):
                        _write(_backend(origin, self.ca), native_async)
                    self.assertEqual([row[1] for row in seen], [_LOGIN, _METADATA])
