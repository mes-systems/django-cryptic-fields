"""Installed-wheel contract at the boundary between the envelope and native backends."""

from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import sys
import unittest
from importlib.util import find_spec
from textwrap import dedent
from unittest.mock import patch

from cryptography.fernet import Fernet

from django_cryptic_fields import (
    AESGCMBackend,
    BatchFailureReason,
    BatchOperationError,
    FernetBackend,
    InvalidCiphertextError,
)
from django_cryptic_fields._envelope import EnvelopeBackend, EnvelopeLimits
from django_cryptic_fields._envelope_codec import EnvelopeSuite, RouteIdentity, encode_header
from django_cryptic_fields._keyring import KeyringSnapshot

LOCAL = RouteIdentity(EnvelopeSuite.FERNET, "local", 1)
VA = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "primary", 1)
VB = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "secondary", 1)
POLICY = "billing"
PURPOSE = "invoice"


class LocalEnvelopeContractTests(unittest.TestCase):
    def test_local_envelope_without_loading_optional_integration(self):
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                dedent("""
                    import sys
                    from cryptography.fernet import Fernet
                    from django_cryptic_fields import FernetBackend
                    from django_cryptic_fields._envelope import EnvelopeBackend, EnvelopeLimits
                    from django_cryptic_fields._envelope_codec import EnvelopeSuite, RouteIdentity
                    from django_cryptic_fields._keyring import KeyringSnapshot
                    route = RouteIdentity(EnvelopeSuite.FERNET, "only", 1)
                    adapter = EnvelopeBackend(
                        keyring=KeyringSnapshot(active=route, routes={route: "local"}),
                        backends={"local": FernetBackend(Fernet.generate_key())},
                        policy_id="orders", purpose="document",
                    )
                    assert adapter.decrypt(adapter.encrypt(b"order")) == b"order"
                    assert not {"django_cryptic_fields.vault", "hvac", "httpx", "requests"} & sys.modules.keys()
                """),
            ],
            check=True,
        )

    def test_policy_purpose_and_route_must_match_the_selected_native_record(self):
        second = RouteIdentity(EnvelopeSuite.FERNET, "local", 2)
        ring = KeyringSnapshot(active=LOCAL, routes={LOCAL: "old", second: "new"})
        # Distinct backend instances can use the same material; native authentication
        # by itself cannot tell these two legitimate application routes apart.
        key = Fernet.generate_key()
        old, new = FernetBackend(key), FernetBackend(key)
        backends = {"old": old, "new": new}

        def adapter(policy=POLICY, purpose=PURPOSE):
            return EnvelopeBackend(
                keyring=ring, backends=backends, policy_id=policy, purpose=purpose
            )

        reader = adapter()
        good = reader.encrypt(b"document")
        native = good[len(encode_header(LOCAL)) :]
        self.assertEqual(reader.decrypt(good), b"document")
        for record, expected in (
            (adapter("payments").encrypt(b"document"), old),
            (adapter(purpose="receipt").encrypt(b"document"), old),
            (encode_header(second) + native, new),
        ):
            with (
                self.subTest(expected=expected),
                patch.object(
                    FernetBackend, "decrypt", autospec=True, side_effect=FernetBackend.decrypt
                ) as calls,
            ):
                with self.assertRaises(InvalidCiphertextError):
                    reader.decrypt(record)
                self.assertEqual([call.args[0] for call in calls.call_args_list], [expected])


@unittest.skipUnless(find_spec("hvac") and find_spec("httpx"), "requires the vault extra")
class EnvelopeVaultContractTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import httpx
        from requests import Response

        from django_cryptic_fields.vault import (
            VaultProfile,
            aclose_vault_clients,
            close_vault_clients,
        )

        self.profile = VaultProfile(address="https://envelope.invalid", token="test-token")
        self.addCleanup(close_vault_clients)
        self.addAsyncCleanup(aclose_vault_clients)
        self.local = FernetBackend(Fernet.generate_key())
        self.wire: list[tuple[str, str, int]] = []
        self.saved: dict[tuple[str, str], str] = {}
        self.reject: set[int] = set()

        # Only the actual HTTP I/O is replaced. Native JSON, row references,
        # chunk planning, session ownership and error mapping all run unmodified.
        def sync(_session, prepared, **_kwargs):
            status, data = self.answer("sync", prepared.url, prepared.body)
            response = Response()
            response.status_code = status
            response._content = json.dumps(data).encode()
            response._content_consumed = True
            return response

        async def route(request: httpx.Request) -> httpx.Response:
            status, data = self.answer("async", request.url.path, request.content)
            return httpx.Response(status, json=data)

        client = httpx.AsyncClient
        mocks = (
            patch("requests.sessions.Session.send", autospec=True, side_effect=sync),
            patch(
                "httpx.AsyncClient",
                side_effect=lambda **kw: client(transport=httpx.MockTransport(route), **kw),
            ),
        )
        for mock in mocks:
            mock.start()
            self.addCleanup(mock.stop)

    def answer(self, mode, url, raw):
        if url.endswith("/login"):
            self.wire.append((mode, "login", 0))
            return 403, {"errors": ["synthetic-denial"]}
        operation, key = url.rsplit("/", 2)[-2:]
        items = json.loads(raw)["batch_input"]
        self.wire.append((mode, key, len(items)))
        rows = []
        for pos, item in enumerate(items):
            row = {"reference": item["reference"]}
            if operation == "encrypt":
                token = "vault:v1:" + base64.b64encode(str(len(self.saved)).encode()).decode()
                self.saved[key, token] = item["plaintext"]
                row["ciphertext"] = token
            elif key == "b" and pos in self.reject:
                row["error"] = "synthetic-refusal"
            else:
                row["plaintext"] = self.saved[key, item["ciphertext"]]
            rows.append(row)
        return (400 if any("error" in row for row in rows) else 200), {
            "data": {"batch_results": rows}
        }

    def adapter(
        self, active=LOCAL, *, second_profile=None, second_limit=8192, limits=None, purpose=PURPOSE
    ):
        from django_cryptic_fields.vault import VaultTransitBackend

        ring = KeyringSnapshot(active=active, routes={LOCAL: "local", VA: "a", VB: "b"})
        return EnvelopeBackend(
            keyring=ring,
            backends={
                "local": self.local,
                "a": VaultTransitBackend(self.profile, key="a"),
                "b": VaultTransitBackend(
                    second_profile or self.profile, key="b", max_batch_bytes=second_limit
                ),
            },
            policy_id=POLICY,
            purpose=purpose,
            limits=limits if limits is not None else EnvelopeLimits(),
        )

    async def read_many(self, adapter, mode, tokens):
        if mode == "sync":
            return await asyncio.to_thread(adapter.decrypt_many, tokens)
        return await adapter.adecrypt_many(tokens)

    async def test_native_mixed_routes_restore_global_order_and_map_partial_failures(self):
        reader = self.adapter()
        local = reader.encrypt(b"local")
        a, b = self.adapter(VA), self.adapter(VB)
        a1, a2 = await asyncio.to_thread(a.encrypt_many, [b"first", b"second"])
        b1, b2 = await b.aencrypt_many([b"third", b"fourth"])
        self.assertEqual(self.wire, [("sync", "a", 2), ("async", "b", 2)])
        tokens = [a2, b1, local, b2, b1, a1]
        for mode in ("sync", "async"):
            with self.subTest(mode=mode):
                self.wire.clear()
                self.reject.clear()
                self.assertEqual(
                    await self.read_many(reader, mode, tokens),
                    [b"second", b"third", b"local", b"fourth", b"third", b"first"],
                )
                self.assertCountEqual(self.wire, [(mode, "a", 2), (mode, "b", 3)])
                self.wire.clear()
                self.reject = {0, 2}
                with self.assertRaises(BatchOperationError) as failed:
                    await self.read_many(reader, mode, tokens)
                self.assertEqual(failed.exception.indices, (1, 4))
                self.assertIs(failed.exception.reason, BatchFailureReason.OPERATION_FAILED)
                self.assertEqual(self.wire.count((mode, "b", 3)), 1)

    async def test_invalid_last_item_prevents_every_earlier_transport_call(self):
        first = (await self.adapter(VA).aencrypt_many([b"first"]))[0]
        last = (await self.adapter(VB).aencrypt_many([b"last"]))[0]
        reader = self.adapter(second_limit=128)
        self.assertEqual(await reader.adecrypt_many([first, last]), [b"first", b"last"])
        oversized = b"vault:v1:" + base64.b64encode(b"x" * 100)
        for record, reason in (
            (encode_header(VB) + b"not-a-vault-token", BatchFailureReason.INVALID_CIPHERTEXT),
            (encode_header(VB) + oversized, BatchFailureReason.OPERATION_FAILED),
            (encode_header(VB), BatchFailureReason.INVALID_CIPHERTEXT),
        ):
            for mode in ("sync", "async"):
                with self.subTest(mode=mode, reason=reason):
                    self.wire.clear()
                    with self.assertRaises(BatchOperationError) as failed:
                        await self.read_many(reader, mode, [first, last, record])
                    self.assertEqual(failed.exception.indices, (2,))
                    self.assertIs(failed.exception.reason, reason)
                    self.assertEqual(self.wire, [])

    async def test_locally_impossible_body_lengths_prevent_all_transport_calls(self):
        from django_cryptic_fields.vault import VaultTransitBackend

        (remote,) = await self.adapter(VA).aencrypt_many([b"remote"])
        for route, backend in (
            (LOCAL, self.local),
            (RouteIdentity(EnvelopeSuite.AES_256_GCM, LOCAL.key_id, 1), AESGCMBackend(b"a" * 32)),
        ):
            ring = KeyringSnapshot(active=route, routes={route: "local", VA: "a"})
            backends = {"local": backend, "a": VaultTransitBackend(self.profile, key="a")}
            broad = EnvelopeBackend(
                keyring=ring, backends=backends, policy_id=POLICY, purpose=PURPOSE
            )
            reader = EnvelopeBackend(
                keyring=ring,
                backends=backends,
                policy_id=POLICY,
                purpose=PURPOSE,
                limits=EnvelopeLimits(max_plaintext_bytes=8),
            )
            empty = broad.encrypt(b"")
            exact = broad.encrypt(b"x" * 8)
            oversized = broad.encrypt(b"x" * 64)
            # Native ciphertext of an empty raw value is valid, but cannot
            # contain even the authenticated envelope prefix.
            undersized = encode_header(route) + backend.encrypt(b"")
            self.assertLess(len(undersized), len(empty))
            self.assertGreater(len(oversized), len(exact))
            for mode in ("sync", "async"):
                with self.subTest(suite=route.suite, mode=mode, case="exact bounds"):
                    self.wire.clear()
                    self.assertEqual(
                        await self.read_many(reader, mode, [remote, empty, exact]),
                        [b"remote", b"", b"x" * 8],
                    )
                    self.assertEqual(self.wire, [(mode, "a", 1)])
                for record in (undersized, oversized):
                    with self.subTest(suite=route.suite, mode=mode, size=len(record), batch=True):
                        self.wire.clear()
                        with self.assertRaises(BatchOperationError) as failed:
                            await self.read_many(reader, mode, [remote, exact, record])
                        self.assertEqual(failed.exception.indices, (2,))
                        self.assertIs(
                            failed.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT
                        )
                        self.assertEqual(self.wire, [])
                    with (
                        self.subTest(suite=route.suite, mode=mode, size=len(record), batch=False),
                        patch.object(
                            type(backend),
                            "decrypt",
                            autospec=True,
                            side_effect=type(backend).decrypt,
                        ) as native,
                    ):
                        with self.assertRaises(InvalidCiphertextError):
                            if mode == "sync":
                                reader.decrypt(record)
                            else:
                                await reader.adecrypt(record)
                        native.assert_not_called()

    async def test_fernet_ambiguous_size_still_requires_authenticated_context_and_limit(self):
        broad = self.adapter()
        reader = self.adapter(limits=EnvelopeLimits(max_plaintext_bytes=8))
        (remote,) = await self.adapter(VA).aencrypt_many([b"remote"])
        exact = broad.encrypt(b"x" * 8)
        # With these policy/route labels, one extra byte fits the same padding
        # plateau; neither this nor a wrong purpose is a locally decidable failure.
        over = broad.encrypt(b"x" * 9)
        wrong = self.adapter(purpose="receipt").encrypt(b"x" * 8)
        self.assertEqual(len(over), len(exact))
        self.assertEqual(len(wrong), len(exact))
        for mode in ("sync", "async"):
            for record in (over, wrong):
                with self.subTest(mode=mode, case="ambiguous body length"):
                    self.wire.clear()
                    with self.assertRaises(BatchOperationError) as failed:
                        await self.read_many(reader, mode, [remote, record])
                    self.assertEqual(failed.exception.indices, (1,))
                    self.assertIs(failed.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                    self.assertEqual(self.wire, [(mode, "a", 1)])

    async def test_predispatch_failure_keeps_unknown_indices_and_skips_later_group(self):
        from django_cryptic_fields.vault import VaultAppRole, VaultProfile

        local = self.adapter().encrypt(b"local")
        token = (await self.adapter(VB).aencrypt_many([b"test"]))[0]
        later = (await self.adapter(VA).aencrypt_many([b"later"]))[0]
        for mode in ("sync", "async"):
            with self.subTest(mode=mode):
                self.wire.clear()
                # Separate auth pools: neither mode can hit a cached login failure.
                denied = VaultProfile(
                    address=f"https://denied-{mode}.invalid",
                    approle=VaultAppRole(role_id="role-fixture", secret_id="synthetic-only"),
                )
                reader = self.adapter(second_profile=denied)
                with self.assertRaises(BatchOperationError) as failed:
                    await self.read_many(reader, mode, [local, token, later, token])
                self.assertEqual(failed.exception.indices, ())
                self.assertIs(failed.exception.reason, BatchFailureReason.BACKEND_UNAVAILABLE)
                self.assertEqual(self.wire, [(mode, "login", 0)])

    async def test_authenticated_output_budget_does_not_mask_invalid_context_or_item_size(self):
        # The synthetic provider deliberately emits short opaque token IDs, so
        # input size alone cannot prove the returned payload aggregate is in budget.
        # This is an admission test at the real transport boundary, not a claim
        # about a particular native Vault ciphertext expansion ratio.
        writer = self.adapter(VA)
        first, exact, over, too_large = await writer.aencrypt_many(
            [b"a" * 64, b"b" * 64, b"b" * 65, b"c" * 129]
        )
        wrong = (await self.adapter(VA, purpose="receipt").aencrypt_many([b"b" * 65]))[0]
        reader = self.adapter(
            VA, limits=EnvelopeLimits(max_plaintext_bytes=128, max_batch_bytes=128)
        )
        for mode in ("sync", "async"):
            with self.subTest(mode=mode):
                self.assertEqual(
                    await self.read_many(reader, mode, [first, exact]),
                    [
                        b"a" * 64,
                        b"b" * 64,
                    ],
                )
            for token, indices, reason in (
                (over, (), BatchFailureReason.OPERATION_FAILED),
                (wrong, (1,), BatchFailureReason.INVALID_CIPHERTEXT),
                (too_large, (1,), BatchFailureReason.INVALID_CIPHERTEXT),
            ):
                with self.subTest(mode=mode, reason=reason, indices=indices):
                    self.wire.clear()
                    with self.assertRaises(BatchOperationError) as failed:
                        await self.read_many(reader, mode, [first, token])
                    self.assertEqual(failed.exception.indices, indices)
                    self.assertIs(failed.exception.reason, reason)
                    self.assertEqual(self.wire, [(mode, "a", 2)])
