"""Profile/Requests isolation and operation-scoped Transit wire contracts; no live service."""

from __future__ import annotations

import json
import ssl
import unittest
from contextlib import ExitStack
from importlib.util import find_spec
from unittest.mock import patch
from urllib.parse import urlsplit

from django_cryptic_fields import BackendUnavailableError
from django_cryptic_fields.vault import VaultProfile

_EXTRA = all(find_spec(pkg) for pkg in ("hvac", "httpx", "requests"))
_ADDRESS = "https://vault.example.invalid"
_N = "/v1/mount/keys/app"
_C = "/v1/mount/encrypt/app"
_D = "/v1/mount/decrypt/app"
_TOKEN = "fixture-only"
_LATEST = {
    "name": "app",
    "type": "aes256-gcm96",
    "latest_version_type": "aes256-gcm96",
    "latest_version": 3,
    "derived": False,
    "keys": {"2": 1, "3": 2},
}


def _profile(ca: str | None = None) -> VaultProfile:
    # Production construction uses the capability check on the real runtime.
    # These are wire-only tests that must also execute on supported older Pythons.
    with (
        patch("django_cryptic_fields.vault.resolve_pqc_policy", return_value=(True, frozenset())),
        patch("django_cryptic_fields._pqc_tls.require_strict_tls_support"),
    ):
        return VaultProfile(address=_ADDRESS, token=_TOKEN, namespace="team/project", ca_bundle=ca)


@unittest.skipUnless(_EXTRA, "requires the vault extra")
class StrictAdapterTests(unittest.TestCase):
    def test_requests_pool_uses_only_bound_context_and_trust(self):
        from requests import Request
        from requests.exceptions import SSLError
        from urllib3 import HTTPSConnectionPool

        from django_cryptic_fields._vault_http import VaultHTTP, _StrictAdapter

        first = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        second = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch(
            "django_cryptic_fields._vault_http.strict_tls_context", side_effect=[first, second]
        ) as factory:
            clients = [VaultHTTP(_profile("/fixtures/root.pem")), VaultHTTP(_profile())]
        self.assertEqual(
            [(x.args, x.kwargs) for x in factory.call_args_list],
            [
                (("/fixtures/root.pem",), {"fallbacks": frozenset()}),
                ((None,), {"fallbacks": frozenset()}),
            ],
        )
        for client, context, verify in zip(clients, (first, second), ("/fixtures/root.pem", True)):
            self.addCleanup(client.close)
            session = client.adapter.session
            adapter = session.get_adapter(_ADDRESS)
            assert isinstance(adapter, _StrictAdapter)
            self.assertFalse(session.trust_env)
            self.assertFalse(client.adapter.allow_redirects)
            request = Request("GET", _ADDRESS + _N).prepare()
            pool = adapter.get_connection_with_tls_context(request, verify=verify)
            assert isinstance(pool, HTTPSConnectionPool)
            adapter.cert_verify(pool, _ADDRESS + _N, verify, None)
            self.assertIs(pool.conn_kw["ssl_context"], context)
            self.assertEqual(pool.cert_reqs, ssl.CERT_REQUIRED)
            self.assertIsNone(pool.ca_certs)
            self.assertIsNone(pool.ca_cert_dir)
            self.assertIs(pool, adapter.get_connection_with_tls_context(request, verify=verify))
            for bad_verify, cert in ((False, None), ("/other/ca", None), (verify, "/other/key")):
                with self.assertRaises(SSLError):
                    adapter.get_connection_with_tls_context(request, verify=bad_verify, cert=cert)
                with self.assertRaises(SSLError):
                    adapter.cert_verify(pool, _ADDRESS + _N, bad_verify, cert)
            with self.assertRaises(SSLError):
                adapter.get_connection_with_tls_context(request, verify, {"https": _ADDRESS})
            request = Request("POST", "http://vault.example.invalid" + _C).prepare()
            with self.assertRaises(SSLError):
                http_adapter = session.get_adapter("http://vault.example.invalid")
                assert isinstance(http_adapter, _StrictAdapter)
                http_adapter.get_connection_with_tls_context(request, verify)


@unittest.skipUnless(_EXTRA, "requires the vault extra")
class StrictTransitWireTests(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, asynchronous, cases, *, value="YWJj", encrypt=True):
        """Collect method/path/principal/body at the final SDK dispatch boundary."""
        import httpx
        from requests import Response

        from django_cryptic_fields._vault_async_http import VaultAsyncHTTP
        from django_cryptic_fields._vault_http import VaultHTTP

        self.seen = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        def reply(method, path, headers, body):
            path = urlsplit(str(path)).path
            self.assertEqual(headers["X-Vault-Token"], _TOKEN)
            self.assertEqual(headers["X-Vault-Namespace"], "team/project")
            self.seen.append((method, path, json.loads(body) if body else None))
            self.assertIn(path, cases)
            status, data, encoding = cases[path]
            return (
                status,
                data if isinstance(data, bytes) else json.dumps({"data": data}).encode(),
                encoding,
            )

        def sync_send(session, request, **kwargs):
            status, raw, encoding = reply(
                request.method, request.url, request.headers, request.body
            )
            response = Response()
            response.status_code = status
            response._content = raw
            response._content_consumed = True
            response.headers["Content-Encoding"] = encoding
            return response

        def async_handle(request):
            status, raw, encoding = reply(
                request.method, request.url, request.headers, request.content
            )
            return httpx.Response(status, content=raw, headers={"Content-Encoding": encoding})

        profile = _profile()
        with ExitStack() as stack:
            if asynchronous:
                original = httpx.AsyncClient

                def factory(**kwargs):
                    self.assertIs(kwargs["verify"], context)
                    self.assertIs(kwargs["trust_env"], False)
                    self.assertIs(kwargs["follow_redirects"], False)
                    return original(transport=httpx.MockTransport(async_handle), **kwargs)

                stack.enter_context(patch("httpx.AsyncClient", side_effect=factory))
                stack.enter_context(
                    patch(
                        "django_cryptic_fields._vault_async_http.strict_tls_context",
                        return_value=context,
                    )
                )
                client = VaultAsyncHTTP(profile)
                try:
                    return await client.call("mount", "app", value, encrypt, _TOKEN)
                finally:
                    await client.aclose()
            stack.enter_context(patch("requests.sessions.Session.send", new=sync_send))
            stack.enter_context(
                patch("django_cryptic_fields._vault_http.strict_tls_context", return_value=context)
            )
            sync_client = VaultHTTP(profile)
            try:
                return sync_client.call("mount", "app", value, encrypt)
            finally:
                sync_client.close()

    async def test_pins_each_scalar_and_checks_exact_old_version_before_decrypt(self):
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous):
                cipher = "vault:v3:YWJj"
                value = await self.exercise(
                    asynchronous,
                    {
                        _N: (200, _LATEST, ""),
                        _C: (200, {"ciphertext": cipher, "key_version": 3}, ""),
                    },
                )
                self.assertEqual(value, cipher)
                self.assertEqual(
                    self.seen,
                    [("GET", _N, None), ("POST", _C, {"plaintext": "YWJj", "key_version": 3})],
                )
                older = "vault:v2:YWJj"
                data = {"name": "app", "version": 2, "type": "aes256-gcm96"}
                value = await self.exercise(
                    asynchronous,
                    {
                        _N: (200, _LATEST, ""),
                        _N + "/2": (200, data, ""),
                        _D: (200, {"plaintext": "YWJj"}, ""),
                    },
                    value=older,
                    encrypt=False,
                )
                self.assertEqual(value, "YWJj")
                self.assertEqual(
                    self.seen,
                    [
                        ("GET", _N, None),
                        ("GET", _N + "/2", None),
                        ("POST", _D, {"ciphertext": older}),
                    ],
                )

    async def test_unknown_oversized_denied_or_ambiguous_metadata_never_leads_to_payload(self):
        cases = (
            ({_N: (403, {}, "")}, True, "YWJj", [_N]),
            (
                {_N: (200, {**_LATEST, "latest_version_type": "aes128-gcm96"}, "")},
                True,
                "YWJj",
                [_N],
            ),
            (
                {_N: (200, b'{"data": {}, "data": ' + json.dumps(_LATEST).encode() + b"}", "")},
                True,
                "YWJj",
                [_N],
            ),
            ({_N: (200, _LATEST, "unrecognized")}, True, "YWJj", [_N]),
            (
                {_N: (200, b" " * 2048 + json.dumps({"data": _LATEST}).encode(), "")},
                True,
                "YWJj",
                [_N],
            ),
            ({_N: (200, _LATEST, "")}, False, "vault:v4:YWJj", [_N]),
            (
                {_N: (200, _LATEST, ""), _N + "/2": (404, {}, "")},
                False,
                "vault:v2:YWJj",
                [_N, _N + "/2"],
            ),
        )
        with patch("django_cryptic_fields._vault_pqc.METADATA_LIMIT", 1024):
            for asynchronous in (False, True):
                for i, (replies, encrypt, value, paths) in enumerate(cases):
                    with self.subTest(asynchronous=asynchronous, case=i):
                        with self.assertRaises(BackendUnavailableError) as error:
                            await self.exercise(asynchronous, replies, value=value, encrypt=encrypt)
                        self.assertEqual(type(error.exception), BackendUnavailableError)
                        self.assertIsNone(error.exception.__context__)
                        self.assertEqual(self.seen, [("GET", path, None) for path in paths])

    async def test_wrong_version_or_duplicate_result_cannot_escape(self):
        for asynchronous in (False, True):
            for result in (
                {"ciphertext": "vault:v3:YWJj"},
                {"ciphertext": "vault:v3:YWJj", "key_version": 2},
                {"ciphertext": "vault:v2:YWJj", "key_version": 3},
                b'{"data":{"ciphertext":"vault:v3:YWJj","key_version":2,"key_version":3}}',
            ):
                with self.subTest(asynchronous=asynchronous, result=result):
                    with self.assertRaises(BackendUnavailableError):
                        await self.exercise(
                            asynchronous, {_N: (200, _LATEST, ""), _C: (200, result, "")}
                        )
                    self.assertEqual([p for _, p, _ in self.seen], [_N, _C])


@unittest.skipUnless(_EXTRA, "requires the vault extra")
class LoopbackFallbackTransportTests(unittest.IsolatedAsyncioTestCase):
    LOGIN = "/v1/auth/approle/login"
    KEYS = "/v1/transit/keys/app"
    ENCRYPT = "/v1/transit/encrypt/app"

    async def asyncSetUp(self):
        from test_pqc_vault_profile import policy

        from django_cryptic_fields import InsecureFallbacks

        self.policy = policy
        self.fallback = InsecureFallbacks.NO_TLS_VAULT
        self.addAsyncCleanup(self._close_pools)

    async def _close_pools(self):
        from django_cryptic_fields.vault import aclose_vault_clients, close_vault_clients

        await aclose_vault_clients()
        close_vault_clients()

    def _serve(self, respond, *, ipv6=False):
        import socket
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread

        seen = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def _respond(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                payload = json.loads(raw) if raw else None
                seen.append((self.command, self.path, self.headers.get("X-Vault-Token"), payload))
                status, headers, body = respond(self.command, self.path, payload)
                reply = json.dumps(body).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            do_GET = _respond
            do_POST = _respond

        if ipv6:

            class IPv6Server(ThreadingHTTPServer):
                address_family = socket.AF_INET6

            try:
                server = IPv6Server(("::1", 0), Handler)
            except OSError:
                self.skipTest("IPv6 loopback server unavailable")
        else:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()

        def stop():
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
            self.assertFalse(thread.is_alive(), "HTTP test peer did not exit")

        self.addCleanup(stop)
        host, port = server.server_address[:2]
        origin = f"http://[{host}]:{port}" if ipv6 else f"http://{host}:{port}"
        return origin, seen

    @staticmethod
    def _reply(method, path, payload, *, weak=False):
        if path == "/v1/auth/approle/login":
            return 200, {}, {"auth": {"client_token": _TOKEN, "lease_duration": 3600}}
        if path == "/v1/transit/keys/app":
            meta = {**_LATEST}
            if weak:
                meta["latest_version_type"] = "aes128-gcm96"
            return 200, {}, {"data": meta}
        if path == "/v1/transit/encrypt/app":
            assert method == "POST"
            rows = payload.get("batch_input")
            if rows is not None:
                assert all(row["key_version"] == 3 for row in rows)
                return (
                    200,
                    {},
                    {
                        "data": {
                            "batch_results": [
                                {
                                    "ciphertext": "vault:v3:YWJj",
                                    "reference": row["reference"],
                                    "key_version": 3,
                                }
                                for row in rows
                            ]
                        }
                    },
                )
            assert payload["key_version"] == 3
            return 200, {}, {"data": {"ciphertext": "vault:v3:YWJj", "key_version": 3}}
        return 404, {}, {}

    def _backend(self, address):
        from django_cryptic_fields.vault import VaultAppRole, VaultTransitBackend

        profile = VaultProfile(
            address=address,
            approle=VaultAppRole(role_id="role-fixture", secret_id="secret-fixture"),
        )
        return VaultTransitBackend(profile, key="app", max_batch_items=1)

    async def test_real_loopback_preserves_metadata_pins_and_ignores_ambient_proxy(self):
        from os import environ

        from django_cryptic_fields import ConfigurationError

        proxy, redirected = self._serve(lambda *_: (500, {}, {}))
        origin, seen = self._serve(self._reply)
        proxy_env = {name: proxy for name in ("http_proxy", "https_proxy", "all_proxy")}
        proxy_env.update({name.upper(): value for name, value in proxy_env.items()})
        proxy_env.update({"no_proxy": "", "NO_PROXY": ""})
        with (
            patch.dict(environ, proxy_env),
            patch(
                "django_cryptic_fields._pqc_tls.require_strict_tls_support",
                side_effect=ConfigurationError("Unavailable runtime"),
            ) as capability,
        ):
            for native_async in (False, True):
                accepted = [self.fallback]
                with self.subTest(native_async=native_async), self.policy(True, accepted):
                    seen.clear()
                    backend = self._backend(origin)
                    scalar = await backend.aencrypt(b"x") if native_async else backend.encrypt(b"x")
                    expected = b"vault:v3:YWJj"
                    self.assertEqual(scalar, expected)
                    # Cross clients: both reuse the lease from the first scalar login.
                    batch = (
                        backend.encrypt_many([b"x", b"y"])
                        if native_async
                        else await backend.aencrypt_many([b"x", b"y"])
                    )
                    self.assertEqual(batch, [expected, expected])
                    self.assertEqual(
                        [(method, path, token) for method, path, token, _ in seen],
                        [
                            ("POST", self.LOGIN, None),
                            ("GET", self.KEYS, _TOKEN),
                            ("POST", self.ENCRYPT, _TOKEN),
                            ("GET", self.KEYS, _TOKEN),
                            ("POST", self.ENCRYPT, _TOKEN),
                            ("POST", self.ENCRYPT, _TOKEN),
                        ],
                    )
                    self.assertEqual(
                        seen[0][3], {"role_id": "role-fixture", "secret_id": "secret-fixture"}
                    )
                    self.assertEqual(seen[2][3], {"plaintext": "eA==", "key_version": 3})
                    self.assertEqual(
                        [
                            (row["plaintext"], row["key_version"])
                            for *_, body in seen[4:]
                            for row in body["batch_input"]
                        ],
                        [("eA==", 3), ("eQ==", 3)],
                    )
                    accepted.clear()  # In-place removal must not edit the cached profile snapshot.
                    with self.assertRaises(ConfigurationError):
                        backend.encrypt(b"x")
                    with self.assertRaises(ConfigurationError):
                        await backend.aencrypt(b"x")
                for leftover in ([], [self.fallback]):
                    with self.policy(False, leftover):
                        with self.assertRaises(ConfigurationError):
                            backend.encrypt(b"x")
                        with self.assertRaises(ConfigurationError):
                            await backend.aencrypt(b"x")
                self.assertEqual(len(seen), 6)
                await self._close_pools()
            capability.assert_not_called()
            self.assertEqual(redirected, [])

    async def test_real_weak_metadata_and_redirect_never_dispatch_crypto_or_follow(self):
        target, redirected = self._serve(lambda *_: (500, {}, {}))
        for refused_at, weak, expected in (
            (self.LOGIN, False, [self.LOGIN]),
            (self.KEYS, False, [self.LOGIN, self.KEYS]),
            (self.KEYS, True, [self.LOGIN, self.KEYS]),
            (self.ENCRYPT, False, [self.LOGIN, self.KEYS, self.ENCRYPT]),
        ):

            def reply(method, path, payload, refused_at=refused_at, weak=weak):
                if path == refused_at and not weak:
                    return 307, {"Location": target + "/redirected"}, {}
                return self._reply(method, path, payload, weak=weak)

            origin, seen = self._serve(reply)
            with self.policy(True, [self.fallback]):
                for native_async in (False, True):
                    with self.subTest(refused_at=refused_at, weak=weak, native_async=native_async):
                        seen.clear()
                        backend = self._backend(origin)
                        with self.assertRaises(BackendUnavailableError):
                            if native_async:
                                await backend.aencrypt(b"x")
                            else:
                                backend.encrypt(b"x")
                        self.assertEqual([path for _, path, _, _ in seen], expected)
                        self.assertEqual(redirected, [])
                        await self._close_pools()

    async def test_private_transport_rejects_another_origin_and_revocation_after_metadata(self):
        from requests.exceptions import SSLError

        from django_cryptic_fields import ConfigurationError
        from django_cryptic_fields._vault_async_http import VaultAsyncHTTP
        from django_cryptic_fields._vault_http import VaultHTTP

        target, redirected = self._serve(lambda *_: (500, {}, {}))

        def reply(method, path, payload):
            if "/keys/" in path:
                from django.conf import settings as active_settings

                active_settings.DCF_ACCEPTED_INSECURE_FALLBACKS = []
            return self._reply(method, path, payload)

        origin, seen = self._serve(reply)
        with self.policy(True, [self.fallback]):
            prof = VaultProfile(address=origin, token=_TOKEN)
            sync_client = VaultHTTP(prof)
            async_client = VaultAsyncHTTP(prof)
            try:
                with self.assertRaises(SSLError):
                    sync_client.adapter.session.get(target + "/forbidden", timeout=1)
                with self.assertRaises(BackendUnavailableError):
                    await async_client.client.get(target + "/forbidden")
            finally:
                sync_client.close()
                await async_client.aclose()
        self.assertFalse(redirected)
        for asynchronous in (False, True):
            with self.policy(True, [self.fallback]):
                seen.clear()
                backend = self._backend(origin)
                with self.assertRaises(ConfigurationError):
                    if asynchronous:
                        await backend.aencrypt(b"x")
                    else:
                        backend.encrypt(b"x")
                self.assertEqual([path for _, path, _, _ in seen], [self.LOGIN, self.KEYS])
            await self._close_pools()

    async def test_real_ipv6_loopback_origin(self):
        origin, seen = self._serve(self._reply, ipv6=True)
        with self.policy(True, [self.fallback]):
            backend = self._backend(origin)
            self.assertEqual(backend.encrypt(b"x"), b"vault:v3:YWJj")
            self.assertEqual(await backend.aencrypt(b"y"), b"vault:v3:YWJj")
        self.assertEqual(sum("/encrypt/" in path for _, path, _, _ in seen), 2)

    async def test_no_tls_acceptance_does_not_weaken_https_transport(self):
        import httpx

        from django_cryptic_fields._vault_async_http import VaultAsyncHTTP
        from django_cryptic_fields._vault_http import VaultHTTP, _StrictAdapter

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        fallback_set = frozenset({self.fallback})
        with (
            self.policy(True, [self.fallback]),
            patch("django_cryptic_fields._pqc_tls.require_strict_tls_support"),
            patch(
                "django_cryptic_fields._vault_http.strict_tls_context", return_value=context
            ) as sync_context,
            patch(
                "django_cryptic_fields._vault_async_http.strict_tls_context", return_value=context
            ) as async_context,
            patch("httpx.AsyncClient", spec=httpx.AsyncClient) as async_factory,
        ):
            prof = VaultProfile(address=_ADDRESS, token=_TOKEN)
            sync_client, async_client = VaultHTTP(prof), VaultAsyncHTTP(prof)
            self.addCleanup(sync_client.close)
            self.assertIsInstance(sync_client.adapter.session.get_adapter(_ADDRESS), _StrictAdapter)
            self.assertIs(async_factory.call_args.kwargs["verify"], context)
            sync_context.assert_called_once_with(None, fallbacks=fallback_set)
            async_context.assert_called_once_with(None, fallbacks=fallback_set)
            self.assertIs(async_client.client, async_factory.return_value)
