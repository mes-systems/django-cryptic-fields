"""Public scalar and AppRole response contracts, with no external service."""

from __future__ import annotations

import asyncio
import json
import ssl
import unittest
from importlib.util import find_spec
from unittest.mock import patch
from urllib.parse import urlsplit

from django_cryptic_fields import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    RetryableTransportError,
)
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)

_EXTRAS = all(find_spec(name) for name in ("hvac", "httpx", "requests"))
_ORIGIN = "https://vault.fixture.invalid"
_LOGIN = "/v1/auth/approle/login"
_ENCRYPT = "/v1/transit/encrypt/app"
_DECRYPT = "/v1/transit/decrypt/app"
_TOKEN = b"vault:v2:YWJj"
_MARKER = "fixture-only-provider-message"


@unittest.skipUnless(_EXTRAS, "requires the vault extra")
class VaultResponseContractTests(unittest.IsolatedAsyncioTestCase):
    records: list[dict[str, object]]

    async def exercise(
        self, asynchronous, cases, *, approle=False, encrypt=True, close_fails=False, batch=False
    ):
        """Use actual SDK sessions; substitute only the final transport I/O."""
        import httpx
        from requests import Response
        from requests.exceptions import ConnectionError

        self.records = []

        def response_for(path):
            status, body = cases[path]
            record = {"path": path, "reads": 0, "close_attempted": False}
            self.records.append(record)
            return status, body, record

        class Raw:
            # Requests recognizes raw.stream() on its urllib3 response.
            def __init__(self, body, record):
                self.body, self.record = body, record

            def stream(self, amt, decode_content):
                self.record["reads"] += 1
                if self.body is None:
                    raise ConnectionError(_MARKER)
                yield self.body

            def close(self):
                self.record["close_attempted"] = True
                if close_fails:
                    raise ConnectionError(_MARKER)

            def release_conn(self):
                self.close()

        class AsyncStream(httpx.AsyncByteStream):
            def __init__(self, body, record):
                self.body, self.record = body, record

            async def __aiter__(self):
                self.record["reads"] += 1
                if self.body is None:
                    raise httpx.ReadTimeout(_MARKER)
                yield self.body

            async def aclose(self):
                self.record["close_attempted"] = True
                if close_fails:
                    raise httpx.ReadError(_MARKER)

        def sync_send(adapter, request, **kwargs):
            status, body, record = response_for(urlsplit(request.url).path)
            response = Response()
            response.status_code = status
            response.url = request.url
            response.request = request
            if status == 307:
                response.headers["Location"] = _ORIGIN + "/unused"
            response.raw = Raw(body, record)
            return response

        def async_send(request):
            status, body, record = response_for(request.url.path)
            headers = {"Location": _ORIGIN + "/unused"} if status == 307 else {}
            return httpx.Response(status, headers=headers, stream=AsyncStream(body, record))

        profile = VaultProfile(
            address=_ORIGIN,
            token=None if approle else "fixture-token",
            approle=VaultAppRole(role_id="fixture-role", secret_id="fixture-secret")
            if approle
            else None,
        )
        backend = VaultTransitBackend(profile, key="app")
        original = httpx.AsyncClient
        mocks = (
            patch("requests.adapters.HTTPAdapter.send", autospec=True, side_effect=sync_send),
            patch(
                "httpx.AsyncClient",
                side_effect=lambda **kw: original(transport=httpx.MockTransport(async_send), **kw),
            ),
        )
        with mocks[0], mocks[1]:
            try:
                if batch:
                    items = [b"abc", b"xyz"]
                    if asynchronous:
                        return await backend.aencrypt_many(items)
                    return await asyncio.to_thread(backend.encrypt_many, items)
                if asynchronous:
                    return await (backend.aencrypt(b"abc") if encrypt else backend.adecrypt(_TOKEN))
                if encrypt:
                    return await asyncio.to_thread(backend.encrypt, b"abc")
                return await asyncio.to_thread(backend.decrypt, _TOKEN)
            finally:
                await aclose_vault_clients(profile)
                close_vault_clients(profile)

    async def test_reported_errors_cannot_be_accepted_as_success(self):
        for asynchronous in (False, True):
            for approle in (False, True):
                for errors in ([_MARKER], _MARKER, None):
                    with self.subTest(async_transport=asynchronous, approle=approle, errors=errors):
                        path = _LOGIN if approle else _ENCRYPT
                        section = (
                            {"auth": {"client_token": "fixture-token", "lease_duration": 120}}
                            if approle
                            else {"data": {"ciphertext": _TOKEN.decode()}}
                        )
                        body = json.dumps(dict(section, errors=errors)).encode()
                        with self.assertRaises(BackendUnavailableError) as caught:
                            await self.exercise(
                                asynchronous,
                                {
                                    _ENCRYPT: (
                                        200,
                                        json.dumps(
                                            {"data": {"ciphertext": _TOKEN.decode()}}
                                        ).encode(),
                                    ),
                                    path: (200, body),
                                },
                                approle=approle,
                            )
                        self.assertIs(type(caught.exception), BackendUnavailableError)
                        self.assertNotIn(_MARKER, str(caught.exception))
                        self.assertIsNone(caught.exception.__context__)
                        self.assertEqual(
                            self.records, [{"path": path, "reads": 1, "close_attempted": True}]
                        )

    async def test_rejected_status_is_classified_without_consuming_body(self):
        for asynchronous in (False, True):
            for approle in (False, True):
                for status in (403, 429, 307):
                    with self.subTest(async_transport=asynchronous, approle=approle, status=status):
                        path = _LOGIN if approle else _ENCRYPT
                        expected = (
                            RetryableTransportError if status == 429 else BackendUnavailableError
                        )
                        with self.assertRaises(BackendUnavailableError) as caught:
                            await self.exercise(
                                asynchronous, {path: (status, None)}, approle=approle
                            )
                        self.assertIs(type(caught.exception), expected)
                        self.assertNotIn(_MARKER, str(caught.exception))
                        self.assertIsNone(caught.exception.__context__)
                        self.assertEqual(
                            self.records, [{"path": path, "reads": 0, "close_attempted": True}]
                        )

    async def test_duplicate_keys_cannot_replace_reported_errors(self):
        for asynchronous in (False, True):
            for approle in (False, True):
                with self.subTest(async_transport=asynchronous, approle=approle):
                    path = _LOGIN if approle else _ENCRYPT
                    result = (
                        {"auth": {"client_token": "fixture-token", "lease_duration": 120}}
                        if approle
                        else {"data": {"ciphertext": _TOKEN.decode()}}
                    )
                    duplicate_errors = (
                        json.dumps(result).encode()[:-1]
                        + b',"errors":['
                        + json.dumps(_MARKER).encode()
                        + b'],"errors":[]}'
                    )
                    with self.assertRaises(BackendUnavailableError) as caught:
                        await self.exercise(
                            asynchronous,
                            {
                                _ENCRYPT: (
                                    200,
                                    json.dumps({"data": {"ciphertext": _TOKEN.decode()}}).encode(),
                                ),
                                path: (200, duplicate_errors),
                            },
                            approle=approle,
                        )
                    self.assertIs(type(caught.exception), BackendUnavailableError)
                    self.assertNotIn(_MARKER, str(caught.exception))
                    self.assertIsNone(caught.exception.__context__)
                    self.assertEqual(
                        self.records, [{"path": path, "reads": 1, "close_attempted": True}]
                    )

    async def test_cleanup_failure_cannot_reclassify_known_rejection(self):
        for asynchronous in (False, True):
            for approle in (False, True):
                for status in (200, 307, 403, 429):
                    with self.subTest(async_transport=asynchronous, approle=approle, status=status):
                        path = _LOGIN if approle else _ENCRYPT
                        result = (
                            {"auth": {"client_token": "fixture-token", "lease_duration": 120}}
                            if approle
                            else {"data": {"ciphertext": _TOKEN.decode()}}
                        )
                        body = json.dumps(result).encode() if status == 200 else None
                        expected = (
                            RetryableTransportError
                            if status in (200, 429)
                            else BackendUnavailableError
                        )
                        with self.assertRaises(BackendUnavailableError) as caught:
                            await self.exercise(
                                asynchronous,
                                {path: (status, body)},
                                approle=approle,
                                close_fails=True,
                            )
                        self.assertIs(type(caught.exception), expected)
                        self.assertNotIn(_MARKER, str(caught.exception))
                        self.assertIsNone(caught.exception.__context__)
                        self.assertEqual(
                            self.records,
                            [{"path": path, "reads": int(status == 200), "close_attempted": True}],
                        )

    async def test_metadata_denial_preserves_status_and_stops_before_transit(self):
        path = "/v1/transit/keys/app"
        # This is a response/status contract test, not a TLS negotiation
        # witness. Keep the actual request path and both SDK sessions intact.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with (
            patch(
                "django_cryptic_fields.vault.resolve_pqc_policy", return_value=(True, frozenset())
            ),
            patch("django_cryptic_fields._pqc_tls.require_strict_tls_support"),
            patch("django_cryptic_fields._vault_http.strict_tls_context", return_value=context),
            patch(
                "django_cryptic_fields._vault_async_http.strict_tls_context", return_value=context
            ),
        ):
            for asynchronous in (False, True):
                for status in (403, 429):
                    with self.subTest(async_transport=asynchronous, status=status):
                        expected = (
                            RetryableTransportError if status == 429 else BackendUnavailableError
                        )
                        with self.assertRaises(BackendUnavailableError) as caught:
                            await self.exercise(
                                asynchronous, {path: (status, None)}, close_fails=True
                            )
                        self.assertIs(type(caught.exception), expected)
                        self.assertNotIn(_MARKER, str(caught.exception))
                        self.assertIsNone(caught.exception.__context__)
                        self.assertEqual(
                            self.records, [{"path": path, "reads": 0, "close_attempted": True}]
                        )

    async def test_batch_status_determines_whether_details_are_needed(self):
        for asynchronous in (False, True):
            for status in (200, 400, 403, 429, 500):
                with self.subTest(async_transport=asynchronous, status=status):
                    # Detail-status responses may contain per-item outcomes.
                    # If their body read/close fails, no detail is available.
                    has_details = status in (200, 400, 500)
                    with self.assertRaises(BatchOperationError) as caught:
                        await self.exercise(
                            asynchronous,
                            {_ENCRYPT: (status, None)},
                            close_fails=True,
                            batch=True,
                        )
                    expected = (
                        BatchFailureReason.BACKEND_UNAVAILABLE
                        if status == 403
                        else BatchFailureReason.RETRYABLE_TRANSPORT
                    )
                    self.assertIs(caught.exception.reason, expected)
                    self.assertEqual(caught.exception.indices, (0, 1))
                    self.assertNotIn(_MARKER, str(caught.exception))
                    self.assertIsNone(caught.exception.__context__)
                    self.assertEqual(
                        self.records,
                        [{"path": _ENCRYPT, "reads": int(has_details), "close_attempted": True}],
                    )

    async def test_successful_streams_read_and_close_with_the_expected_result(self):
        for asynchronous in (False, True):
            for encrypt in (False, True):
                with self.subTest(async_transport=asynchronous, encrypt=encrypt):
                    path = _ENCRYPT if encrypt else _DECRYPT
                    result = {"ciphertext": _TOKEN.decode()} if encrypt else {"plaintext": "YWJj"}
                    cases = {
                        _LOGIN: (
                            200,
                            b'{"auth":{"client_token":"fixture-token","lease_duration":120}}',
                        ),
                        path: (200, json.dumps({"data": result, "errors": []}).encode()),
                    }
                    self.assertEqual(
                        await self.exercise(asynchronous, cases, approle=True, encrypt=encrypt),
                        _TOKEN if encrypt else b"abc",
                    )
                    self.assertEqual(
                        self.records,
                        [{"path": p, "reads": 1, "close_attempted": True} for p in (_LOGIN, path)],
                    )
