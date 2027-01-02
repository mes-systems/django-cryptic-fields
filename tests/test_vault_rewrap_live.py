"""Real Vault ACL/rotation evidence on a disposable TLS server and synthetic data."""

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from test_vault_pqc_live import _server

from django_cryptic_fields.errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
)
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients


class DisposableVaultRewrapTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires a local Vault binary")
    def test_scoped_rewrap_without_plaintext_and_pinned_target_during_rotation(self):
        from requests import Session

        binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            with _server(binary, work) as (origin, setup):
                setup("sys/mounts/transit", type="transit")
                setup("transit/keys/invoices", type="aes256-gcm96")
                setup("transit/keys/other", type="aes256-gcm96")
                setup("transit/keys/derived", type="aes256-gcm96", derived=True)
                payloads = [b"", b"fixture", b"fixture", b"\x00\xff"]
                source = [
                    setup("transit/encrypt/invoices", plaintext=base64.b64encode(value).decode())
                    .json()["data"]["ciphertext"]
                    .encode("ascii")
                    for value in payloads
                ]
                wrong_key = (
                    setup("transit/encrypt/other", plaintext="Zml4dHVyZQ==")
                    .json()["data"]["ciphertext"]
                    .encode("ascii")
                )
                context = base64.b64encode(b"fixture derivation context").decode()
                derived = (
                    setup("transit/encrypt/derived", plaintext="Zml4dHVyZQ==", context=context)
                    .json()["data"]["ciphertext"]
                    .encode("ascii")
                )
                aad = (
                    setup(
                        "transit/encrypt/invoices",
                        plaintext="Zml4dHVyZQ==",
                        associated_data=base64.b64encode(b"fixture AAD").decode(),
                    )
                    .json()["data"]["ciphertext"]
                    .encode("ascii")
                )
                setup("transit/keys/invoices/rotate")
                setup("transit/keys/derived/rotate")
                setup(
                    "sys/policies/acl/rewrap-only",
                    policy="""
path "transit/rewrap/invoices" { capabilities = ["update"] }
path "transit/keys/invoices" { capabilities = ["read"] }
path "transit/rewrap/derived" { capabilities = ["update"] }
path "transit/keys/derived" { capabilities = ["read"] }
""",
                )
                token = setup(
                    "auth/token/create", policies=["rewrap-only"], no_default_policy=True
                ).json()["auth"]["client_token"]
                profile = VaultProfile(address=origin, token=token, ca_bundle=str(work / "ca.pem"))
                self.addCleanup(close_vault_clients, profile)
                worker = VaultTransitBackend(profile, key="invoices", max_batch_items=2)
                refused = VaultTransitBackend(profile, key="derived")

                # A rewrap principal cannot call either endpoint, even for
                # fixture inputs known to be valid. A different principal is
                # used for verifying payloads after all rewrap calls.
                with self.assertRaises(BackendUnavailableError):
                    worker.decrypt(source[0])
                with self.assertRaises(BackendUnavailableError):
                    worker.encrypt(b"fixture")

                events = []
                transport = Session.send
                rotate = False

                def observe(session, prepared, **kwargs):
                    nonlocal rotate
                    # Only record this role, not the administrative key setup
                    # or independent post-operation verifier.
                    scoped = prepared.headers.get("X-Vault-Token") == token
                    path = urlsplit(prepared.url).path
                    pins = None
                    if scoped and "/rewrap/" in path:
                        rows = json.loads(prepared.body)["batch_input"]
                        self.assertTrue(
                            all(
                                set(row) == {"ciphertext", "key_version", "reference"}
                                for row in rows
                            )
                        )
                        pins = tuple(row["key_version"] for row in rows)
                        if rotate:
                            # Rotate after the metadata check, before dispatch.
                            # The worker must request and return v2, not v3.
                            rotate = False
                            setup("transit/keys/invoices/rotate")
                    response = transport(session, prepared, **kwargs)
                    if scoped:
                        events.append((prepared.method, path, pins, response.status_code))
                    return response

                metadata = ("GET", "/v1/transit/keys/invoices", None, 200)
                with patch("requests.sessions.Session.send", new=observe):
                    one = worker.rewrap(source[0], source_version=1, target_version=2)
                    self.assertEqual(
                        events, [metadata, ("POST", "/v1/transit/rewrap/invoices", (2,), 200)]
                    )
                    events.clear()
                    # Exact metadata/structured partial failure against one
                    # other key and one value requiring unavailable AAD.
                    with self.assertRaises(BatchOperationError) as partial:
                        worker.rewrap_many(
                            [source[0], source[1], wrong_key, aad],
                            source_version=1,
                            target_version=2,
                        )
                    self.assertEqual(partial.exception.indices, (2, 3))
                    self.assertIs(partial.exception.reason, BatchFailureReason.OPERATION_FAILED)
                    self.assertEqual(
                        [(method, path, pins) for method, path, pins, _ in events],
                        [metadata[:3], *([("POST", "/v1/transit/rewrap/invoices", (2, 2))] * 2)],
                    )
                    events.clear()
                    with self.assertRaises(BackendUnavailableError):
                        refused.rewrap(derived, source_version=1, target_version=2)
                    self.assertEqual(events, [("GET", "/v1/transit/keys/derived", None, 200)])
                    events.clear()
                    rotate = True
                    output = worker.rewrap_many(source, source_version=1, target_version=2)
                    self.assertEqual(
                        events,
                        [metadata, *([("POST", "/v1/transit/rewrap/invoices", (2, 2), 200)] * 2)],
                    )
                    self.assertFalse(rotate)
                    events.clear()
                    with self.assertRaises(BackendUnavailableError):
                        worker.rewrap(source[0], source_version=1, target_version=2)
                    self.assertEqual(events, [metadata])

                self.assertEqual(len(output), len(source))
                for original, updated in zip([payloads[0], *payloads], [one, *output], strict=True):
                    self.assertTrue(updated.startswith(b"vault:v2:"))
                    value = setup(
                        "transit/decrypt/invoices", ciphertext=updated.decode("ascii")
                    ).json()["data"]["plaintext"]
                    self.assertEqual(base64.b64decode(value), original)
