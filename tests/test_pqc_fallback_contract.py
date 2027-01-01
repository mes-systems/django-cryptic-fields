"""Independent public exception-policy contracts; TLS uses both actual HTTP clients.

Only the loopback HTTP responder is simulated. The TLS handshake, certificate
validation, client pool, request dispatch and settings are real. Dedicated CI
sets DCF_TEST_PQC_TLS=1 and treats skips as failures.
"""

import asyncio
import json
import os
import ssl
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    BackendUnavailableError,
    ConfigurationError,
    EnvelopeBackend,
    EnvelopeSuite,
    FernetBackend,
    InsecureFallbacks,
    KeyringSnapshot,
    RouteIdentity,
    XChaCha20Poly1305Backend,
)
from django_cryptic_fields.vault import (
    VaultProfile,
    VaultTransitBackend,
    close_vault_clients,
)


def _policy(*exceptions, strict=True):
    return override_settings(
        DCF_FORCE_NIST_PQC_GUIDANCE=strict,
        DCF_ACCEPTED_INSECURE_FALLBACKS=exceptions,
    )


class SettingsTests(unittest.TestCase):
    def setUp(self):
        from django.conf import settings
        from django.utils.functional import empty

        # Preserve whatever Django settings the enclosing process had.
        reset = patch.object(settings, "_wrapped", empty)
        reset.start()
        self.addCleanup(reset.stop)
        settings.configure()
        self.addCleanup(close_vault_clients)


class FallbackPolicyTests(SettingsTests):
    def test_strict_configuration_requires_a_builtin_collection_of_enum_members(self):
        class InheritedCollection(list):
            pass

        member = InsecureFallbacks.FERNET
        for accepted in ((member,), [member], {member}, frozenset({member})):
            with (
                self.subTest(kind=type(accepted).__name__),
                override_settings(
                    DCF_FORCE_NIST_PQC_GUIDANCE=True,
                    DCF_ACCEPTED_INSECURE_FALLBACKS=accepted,
                ),
            ):
                cipher = FernetBackend(Fernet.generate_key())
                self.assertEqual(cipher.decrypt(cipher.encrypt(b"proof")), b"proof")
        for bad in (
            None,
            True,
            "FERNET",
            member,
            (member.value,),
            (member, object()),
            InheritedCollection([member]),
            iter((member,)),
        ):
            with (
                self.subTest(kind=type(bad).__name__),
                override_settings(
                    DCF_FORCE_NIST_PQC_GUIDANCE=True,
                    DCF_ACCEPTED_INSECURE_FALLBACKS=bad,
                ),
                self.assertRaises(ConfigurationError),
            ):
                # Even an otherwise approved backend cannot silently ignore invalid policy.
                AESGCMBackend(bytes(32)).encrypt(b"proof")

    def test_fernet_exception_allows_only_exact_backend_and_staged_route(self):
        class Inherited(FernetBackend):
            pass

        key = Fernet.generate_key()
        with _policy(strict=False):
            legacy = FernetBackend(key)
            inherited = Inherited(key)
            record = legacy.encrypt(b"proof")
        with _policy(InsecureFallbacks.AES_128_GCM), self.assertRaises(ConfigurationError):
            legacy.decrypt(record)
        with _policy(InsecureFallbacks.FERNET):
            approved = FernetBackend(key)
            self.assertEqual(asyncio.run(approved.adecrypt(record)), b"proof")
            with self.assertRaises(ConfigurationError):
                inherited.encrypt(b"proof")
            route = RouteIdentity(EnvelopeSuite.FERNET, "local", 1)
            envelope = EnvelopeBackend(
                keyring=KeyringSnapshot(active=route, routes={route: "legacy"}),
                backends={"legacy": approved},
                policy_id="example",
                purpose="example",
            )
            registry = BackendRegistry({"legacy": envelope}, default="legacy")
            token = registry.encrypt(b"proof")
            self.assertEqual(asyncio.run(registry.adecrypt(token)), b"proof")
        with _policy():
            for call in (
                lambda: approved.encrypt(b"proof"),
                lambda: envelope.decrypt(token),
                lambda: registry.decrypt_many([token]),
            ):
                with self.assertRaises(ConfigurationError):
                    call()
        with _policy(strict=False):
            self.assertEqual(registry.decrypt(token), b"proof")

    def test_no_tls_exception_accepts_only_exact_loopback_origins(self):
        # Profile construction is the contract under test; do not make a network
        # request to any of these inputs. The transport witness below uses only
        # an ephemeral listener bound to the local machine.
        approved = ("http://127.0.0.1", "http://127.0.0.1:8200", "http://[::1]:8200")
        for origin in approved:
            with self.subTest(origin=origin), _policy(InsecureFallbacks.NO_TLS_VAULT):
                VaultProfile(address=origin, token="local-fixture")
            for strict in (True, False):
                fallback = () if strict else (InsecureFallbacks.NO_TLS_VAULT,)
                with (
                    self.subTest(strict=strict, origin=origin),
                    _policy(*fallback, strict=strict),
                    self.assertRaises(ConfigurationError),
                ):
                    VaultProfile(address=origin, token="local-fixture")
        for origin in (
            "http://localhost:8200",
            "http://127.0.0.2:8200",
            "http://192.0.2.1:8200",
            "http://127.1:8200",
            "http://2130706433:8200",
            "http://[::ffff:127.0.0.1]:8200",
            "http://[0:0:0:0:0:0:0:1]:8200",
            "http://127.0.0.1:8200/extra",
            "http://127.0.0.1:8200?value=1",
            "http://127.0.0.1:0",
        ):
            with (
                self.subTest(origin=origin),
                _policy(InsecureFallbacks.NO_TLS_VAULT),
                self.assertRaises(ConfigurationError),
            ):
                VaultProfile(address=origin, token="local-fixture")


@unittest.skipUnless(find_spec("nacl") is not None, "requires optional XChaCha provider")
class OptionalFallbackBackendTests(SettingsTests):
    def test_xchacha_exception_is_distinct_from_tls_chacha_and_fernet(self):
        with _policy(InsecureFallbacks.CHACHA20_POLY1305), self.assertRaises(ConfigurationError):
            XChaCha20Poly1305Backend(bytes(32))
        with _policy(InsecureFallbacks.XCHACHA20_POLY1305):
            cipher = XChaCha20Poly1305Backend(bytes(32))
            token = asyncio.run(cipher.aencrypt(b"proof"))
            self.assertEqual(cipher.decrypt(token), b"proof")
            with self.assertRaises(ConfigurationError):
                FernetBackend(Fernet.generate_key())
        with _policy(InsecureFallbacks.FERNET), self.assertRaises(ConfigurationError):
            asyncio.run(cipher.adecrypt(token))


@unittest.skipUnless(os.environ.get("DCF_TEST_PQC_TLS") == "1", "dedicated hybrid TLS lane")
class FallbackTLSContract(SettingsTests):
    @classmethod
    def setUpClass(cls):
        from test_pqc_tls import _identity

        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        authority, (cls.ca, _) = _identity(root, "ca", ec.generate_private_key(ec.SECP384R1()))
        outsider, _ = _identity(root, "outsider", ec.generate_private_key(ec.SECP384R1()))
        _, cls.good = _identity(
            root, "good", ec.generate_private_key(ec.SECP384R1()), issuer=authority
        )
        _, cls.rsa2048 = _identity(
            root, "small", rsa.generate_private_key(65537, 2048), issuer=authority
        )
        _, cls.p256 = _identity(
            root, "p256", ec.generate_private_key(ec.SECP256R1()), issuer=authority
        )
        _, cls.untrusted = _identity(
            root, "untrusted", ec.generate_private_key(ec.SECP384R1()), issuer=outsider
        )

    def test_each_transport_exception_removes_only_its_own_guard(self):
        from test_pqc_contract import _ENCRYPT, _LOGIN, _METADATA, _NATIVE, _backend, _peer, _write

        for case, pair, cipher, missing, allowed in (
            (
                "AES128",
                self.good,
                "TLS_AES_128_GCM_SHA256",
                (InsecureFallbacks.FERNET,),
                (InsecureFallbacks.AES_128_GCM,),
            ),
            (
                "ChaCha",
                self.good,
                "TLS_CHACHA20_POLY1305_SHA256",
                (InsecureFallbacks.XCHACHA20_POLY1305,),
                (InsecureFallbacks.CHACHA20_POLY1305,),
            ),
            (
                "P256",
                self.p256,
                "TLS_AES_256_GCM_SHA384",
                (InsecureFallbacks.RSA_2048_CERTIFICATES,),
                (InsecureFallbacks.ECDSA_P256_CERTIFICATES,),
            ),
            (
                "RSA2048",
                self.rsa2048,
                "TLS_AES_256_GCM_SHA384",
                (InsecureFallbacks.ECDSA_P256_CERTIFICATES,),
                (InsecureFallbacks.RSA_2048_CERTIFICATES,),
            ),
            (
                "AES128 and RSA2048",
                self.rsa2048,
                "TLS_AES_128_GCM_SHA256",
                (InsecureFallbacks.AES_128_GCM,),
                (InsecureFallbacks.AES_128_GCM, InsecureFallbacks.RSA_2048_CERTIFICATES),
            ),
        ):
            for native_async in (False, True):
                with (
                    self.subTest(case=case, native_async=native_async),
                    _peer(pair, cipher=cipher) as (origin, seen, received),
                ):
                    with _policy(*missing), self.assertRaises(BackendUnavailableError):
                        _write(_backend(origin, self.ca), native_async)
                    self.assertFalse(
                        received.is_set(), "peer received data despite the remaining guard"
                    )
                    with _policy(*allowed):
                        self.assertEqual(
                            _write(_backend(origin, self.ca), native_async), _NATIVE.encode()
                        )
                    self.assertEqual([row[1] for row in seen], [_LOGIN, _METADATA, _ENCRYPT])
                    self.assertEqual(
                        {row[2:5] for row in seen}, {("TLSv1.3", "X25519MLKEM768", cipher)}
                    )
                    self.assertEqual(seen[-1][-1], 2)

    def test_even_all_exceptions_keep_ca_verification_and_hybrid_required(self):
        from test_pqc_contract import _backend, _peer, _write

        for name, pair, group in (
            ("classical", self.good, "X25519"),
            ("untrusted", self.untrusted, "X25519MLKEM768"),
            ("wrong SAN", self.good, "X25519MLKEM768"),
        ):
            for native_async in (False, True):
                with (
                    self.subTest(case=name, native_async=native_async),
                    _policy(*InsecureFallbacks),
                    _peer(pair, group=group) as (origin, seen, received),
                    self.assertRaises(BackendUnavailableError),
                ):
                    try:
                        if name == "wrong SAN":
                            origin = origin.replace("localhost", "127.0.0.1")
                        _write(_backend(origin, self.ca), native_async)
                    finally:
                        self.assertEqual(seen, [])
                        self.assertFalse(received.is_set())

    def test_tls_cipher_exception_does_not_authorize_weak_vault_key(self):
        from test_pqc_contract import _LOGIN, _METADATA, _backend, _peer, _write

        for native_async in (False, True):
            with (
                self.subTest(native_async=native_async),
                _policy(InsecureFallbacks.AES_128_GCM),
                _peer(self.good, cipher="TLS_AES_128_GCM_SHA256", metadata="wrong-type") as (
                    origin,
                    seen,
                    _,
                ),
            ):
                with self.assertRaises(BackendUnavailableError):
                    _write(_backend(origin, self.ca), native_async)
                self.assertEqual([row[1] for row in seen], [_LOGIN, _METADATA])


@contextmanager
def _plain_peer(*, metadata="aes256-gcm96", redirect=None):
    from test_pqc_contract import _ENCRYPT, _LOGIN, _METADATA, _NATIVE, _TOKEN

    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def dispatch(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            payload = json.loads(raw) if raw else {}
            seen.append((self.command, self.path, payload.get("key_version")))
            if redirect is not None and self.path == _LOGIN:
                self.send_response(307)
                self.send_header("Location", redirect + _LOGIN)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status, response = 403, {}
            if self.path == _LOGIN and payload.get("role_id") == "test-role":
                if payload.get("secret_id") == "test-secret":
                    status, response = (
                        200,
                        {"auth": {"client_token": _TOKEN, "lease_duration": 120}},
                    )
            elif self.headers.get("X-Vault-Token") == _TOKEN:
                if self.path == _METADATA and self.command == "GET":
                    status, response = (
                        200,
                        {
                            "data": {
                                "type": metadata,
                                "latest_version_type": metadata,
                                "latest_version": 2,
                                "name": "invoices",
                                "derived": False,
                                "keys": {"1": 1720960000, "2": 1720960001},
                            }
                        },
                    )
                elif (
                    self.path == _ENCRYPT
                    and self.command == "POST"
                    and payload.get("plaintext") == "cHJvb2Y="
                ):
                    status, response = 200, {"data": {"ciphertext": _NATIVE, "key_version": 2}}
            body = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET = dispatch

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.05), daemon=True
        )
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen
        finally:
            server.shutdown()
            worker.join(timeout=5)
            if worker.is_alive():
                raise RuntimeError("HTTP test peer did not exit")


@unittest.skipUnless(os.environ.get("DCF_TEST_PQC_TLS") == "1", "dedicated Vault transport lane")
class PlainVaultFallbackContract(SettingsTests):
    def test_plain_loopback_still_verifies_vault_key_and_ignores_proxy_environment(self):
        from test_pqc_contract import _ENCRYPT, _LOGIN, _METADATA, _NATIVE, _backend, _write

        with (
            _plain_peer() as (proxy, proxy_seen),
            patch.dict(
                os.environ,
                {
                    name: proxy
                    for name in (
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "http_proxy",
                        "https_proxy",
                        "all_proxy",
                    )
                }
                | {"NO_PROXY": "", "no_proxy": ""},
            ),
        ):
            for native_async in (False, True):
                with (
                    self.subTest(native_async=native_async),
                    _policy(InsecureFallbacks.NO_TLS_VAULT),
                    _plain_peer() as (origin, seen),
                ):
                    # A previously authenticated pool cannot outlive revocation.
                    accepted = [InsecureFallbacks.NO_TLS_VAULT]
                    with override_settings(DCF_ACCEPTED_INSECURE_FALLBACKS=accepted):
                        backend = _backend(origin, None)
                        self.assertEqual(_write(backend, native_async), _NATIVE.encode())
                        self.assertEqual(
                            seen,
                            [
                                ("POST", _LOGIN, None),
                                ("GET", _METADATA, None),
                                ("POST", _ENCRYPT, 2),
                            ],
                        )
                        accepted.clear()  # In-place removal must not edit the profile snapshot.
                        with self.assertRaises(ConfigurationError):
                            _write(backend, native_async)
                    with (
                        _policy(InsecureFallbacks.NO_TLS_VAULT, strict=False),
                        self.assertRaises(ConfigurationError),
                    ):
                        _write(backend, native_async)
                    self.assertEqual(len(seen), 3)
                with (
                    _policy(InsecureFallbacks.NO_TLS_VAULT),
                    _plain_peer(metadata="aes128-gcm96") as (origin, seen),
                ):
                    with self.assertRaises(BackendUnavailableError):
                        _write(_backend(origin, None), native_async)
                    self.assertEqual([row[1] for row in seen], [_LOGIN, _METADATA])
            self.assertEqual(proxy_seen, [])

    def test_plain_loopback_exception_does_not_authorize_redirects(self):
        from test_pqc_contract import _LOGIN, _backend, _write

        for native_async in (False, True):
            with (
                self.subTest(native_async=native_async),
                _policy(InsecureFallbacks.NO_TLS_VAULT),
                _plain_peer() as (target, target_seen),
                _plain_peer(redirect=target) as (origin, seen),
            ):
                with self.assertRaises(BackendUnavailableError):
                    _write(_backend(origin, None), native_async)
                self.assertEqual([row[1] for row in seen], [_LOGIN])
                self.assertEqual(target_seen, [])


@unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires pinned local Vault binary")
class LiveVaultFallbackContract(SettingsTests):
    def test_relaxed_tls_policy_interoperates_with_real_vault_without_relaxing_transit(self):
        from test_vault_pqc_live import _server

        from django_cryptic_fields.vault import aclose_vault_clients

        binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with _server(binary, work) as (origin, setup):
                setup("sys/mounts/transit", type="transit")
                setup("transit/keys/invoices", type="aes256-gcm96")
                setup("transit/keys/refused", type="aes128-gcm96")
                setup(
                    "sys/policies/acl/app",
                    policy="""
path "transit/keys/invoices" { capabilities = ["read"] }
path "transit/encrypt/invoices" { capabilities = ["update"] }
path "transit/decrypt/invoices" { capabilities = ["update"] }
path "transit/keys/refused" { capabilities = ["read"] }
path "transit/encrypt/refused" { capabilities = ["update"] }
""",
                )
                token = setup("auth/token/create", policies=["app"], no_default_policy=True).json()[
                    "auth"
                ]["client_token"]
                observations = set()

                # Observe, rather than force: Vault's Go TLS implementation can
                # choose either allowed suite. The constrained OpenSSL peer above
                # remains the deterministic witness for actual AES-128 selection.
                def observer(transport, original):
                    def observe(peer):
                        cipher = original(peer)
                        if cipher is not None:
                            observations.add((transport, peer.version(), peer.group(), cipher[0]))
                        return cipher

                    return observe

                with (
                    _policy(InsecureFallbacks.AES_128_GCM),
                    patch.object(ssl.SSLSocket, "cipher", observer("sync", ssl.SSLSocket.cipher)),
                    patch.object(ssl.SSLObject, "cipher", observer("async", ssl.SSLObject.cipher)),
                ):
                    profile = VaultProfile(
                        address=origin, token=token, ca_bundle=str(work / "ca.pem")
                    )
                    permitted = VaultTransitBackend(profile, key="invoices")
                    refused = VaultTransitBackend(profile, key="refused")
                    self.assertEqual(permitted.decrypt(permitted.encrypt(b"proof")), b"proof")
                    with self.assertRaises(BackendUnavailableError):
                        refused.encrypt(b"proof")

                    async def exercise():
                        try:
                            record = await permitted.aencrypt(b"proof")
                            self.assertEqual(await permitted.adecrypt(record), b"proof")
                            with self.assertRaises(BackendUnavailableError):
                                await refused.aencrypt(b"proof")
                        finally:
                            await aclose_vault_clients()

                    asyncio.run(exercise())
                self.assertEqual({row[0] for row in observations}, {"sync", "async"})
                self.assertTrue(
                    all(
                        protocol == "TLSv1.3"
                        and group in {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
                        and cipher in {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"}
                        for _, protocol, group, cipher in observations
                    ),
                    observations,
                )
