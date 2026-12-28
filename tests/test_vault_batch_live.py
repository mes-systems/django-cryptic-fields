"""Opt-in real TLS Vault Transit batches; loopback, disposable keys only."""

import asyncio
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_vault_live import _stop

from django_cryptic_fields.errors import BatchFailureReason, BatchOperationError
from django_cryptic_fields.vault import (
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)


class DisposableVaultBatchTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires a local Vault binary")
    def test_batch_and_single_interop_and_partial_failure_both_transports(self):
        import httpx
        from requests import Session
        from requests.exceptions import RequestException

        binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock, Session() as admin:
            sock.bind(("127.0.0.1", 0))
            listen = "127.0.0.1:" + str(sock.getsockname()[1])
            sock.close()
            origin = "https://" + listen
            root = secrets.token_urlsafe()
            with subprocess.Popen(
                [
                    str(binary),
                    "server",
                    "-dev",
                    "-dev-tls",
                    "-dev-no-store-token",
                    f"-dev-tls-cert-dir={tmp}",
                    f"-dev-listen-address={listen}",
                ],
                env={"HOME": tmp, "PATH": os.defpath, "VAULT_DEV_ROOT_TOKEN_ID": root},
                cwd=tmp,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as server:
                try:
                    admin.trust_env = False
                    ca = str(Path(tmp) / "vault-ca.pem")
                    admin.verify = ca
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        if server.poll() is not None:
                            self.fail("disposable Vault exited during startup")
                        if Path(ca).is_file():
                            try:
                                if (
                                    admin.get(origin + "/v1/sys/health", timeout=0.5).status_code
                                    == 200
                                ):
                                    break
                            except RequestException:
                                pass
                        time.sleep(0.1)
                    else:
                        self.fail("disposable Vault was not ready")
                    admin.headers["X-Vault-Token"] = root

                    def setup(path, **body):
                        result = admin.post(
                            f"{origin}/v1/{path}", json=body, timeout=3, allow_redirects=False
                        )
                        self.assertIn(result.status_code, (200, 204), "Vault fixture setup failed")
                        return result

                    setup("sys/mounts/transit", type="transit")
                    setup("transit/keys/invoices")
                    setup("transit/keys/receipts")
                    setup(
                        "sys/policies/acl/dcf-batch",
                        policy="""
path "transit/encrypt/invoices" { capabilities = ["update"] }
path "transit/decrypt/invoices" { capabilities = ["update"] }
path "transit/encrypt/receipts" { capabilities = ["update"] }
""",
                    )
                    token = setup(
                        "auth/token/create", policies=["dcf-batch"], no_default_policy=True
                    ).json()["auth"]["client_token"]
                    profile = VaultProfile(address=origin, token=token, ca_bundle=ca)
                    backend = VaultTransitBackend(profile, key="invoices", max_batch_items=2)
                    other = VaultTransitBackend(profile, key="receipts")
                    values = [b"", b"same", b"same", b"\x00\xffsecond", b"last"]
                    events: list[tuple[str, int, int]] = []
                    old_sync, old_async = Session.send, httpx.AsyncClient.send

                    def capture(transport, raw, status):
                        data = json.loads(raw)
                        if "batch_input" in data:
                            events.append((transport, len(data["batch_input"]), status))

                    def sync(client, request, **kwargs):
                        result = old_sync(client, request, **kwargs)
                        capture("sync", request.body, result.status_code)
                        return result

                    async def async_(client, request, **kwargs):
                        result = await old_async(client, request, **kwargs)
                        capture("async", request.content, result.status_code)
                        return result

                    with (
                        patch.object(Session, "send", sync),
                        patch.object(httpx.AsyncClient, "send", async_),
                    ):
                        self.assertEqual(backend.encrypt_many([]), [])
                        self.assertEqual(events, [])
                        sync_result = backend.encrypt_many(values)
                        self.assertEqual([backend.decrypt(item) for item in sync_result], values)
                        self.assertEqual(
                            events, [("sync", 2, 200), ("sync", 2, 200), ("sync", 1, 200)]
                        )
                        events.clear()
                        different_key = other.encrypt(b"legitimate-but-for-another-key")
                        malformed_input = [*sync_result[:3], different_key, sync_result[4]]
                        with self.assertRaises(BatchOperationError) as sync_failure:
                            backend.decrypt_many(malformed_input)
                        self.assertEqual(sync_failure.exception.indices, (3,))
                        self.assertIs(
                            sync_failure.exception.reason, BatchFailureReason.OPERATION_FAILED
                        )
                        self.assertEqual(events, [("sync", 2, 200), ("sync", 2, 400)])
                        events.clear()

                        async def verify():
                            try:
                                self.assertEqual(await backend.adecrypt_many([]), [])
                                self.assertEqual(await backend.adecrypt_many(sync_result), values)
                                async_result = await backend.aencrypt_many(values)
                                self.assertEqual(
                                    await asyncio.to_thread(backend.decrypt_many, async_result),
                                    values,
                                )
                                self.assertEqual(
                                    events,
                                    [
                                        (mode, count, 200)
                                        for mode in ("async", "async", "sync")
                                        for count in (2, 2, 1)
                                    ],
                                )
                                for bad_values, indices in (
                                    (malformed_input, (3,)),
                                    ([different_key, different_key], (0, 1)),
                                ):
                                    events.clear()
                                    with self.assertRaises(BatchOperationError) as async_failure:
                                        await backend.adecrypt_many(bad_values)
                                    self.assertEqual(async_failure.exception.indices, indices)
                                    self.assertIs(
                                        async_failure.exception.reason,
                                        BatchFailureReason.OPERATION_FAILED,
                                    )
                                    self.assertEqual(
                                        events,
                                        ([("async", 2, 200)] if len(indices) == 1 else [])
                                        + [("async", 2, 400)],
                                    )
                            finally:
                                await aclose_vault_clients()

                        asyncio.run(verify())
                finally:
                    try:
                        close_vault_clients()
                    finally:
                        _stop(server)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DisposableVaultBatchTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.testsRun or not result.wasSuccessful() or result.skipped:
        raise SystemExit("Required live Vault batch tests did not all pass.")
