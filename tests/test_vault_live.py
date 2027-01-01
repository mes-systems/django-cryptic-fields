"""Live TLS fixture. Discovery is opt-in; running this file directly requires a pass."""

import asyncio
import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from django_cryptic_fields import BackendRegistry, BackendUnavailableError
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)


def _stop(server: subprocess.Popen) -> None:
    if server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=3)


class DisposableVaultTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires a local Vault binary")
    def test_roundtrip_permission_boundary_ca_and_native_rotation(self):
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
                                    admin.get(
                                        origin + "/v1/sys/health",
                                        timeout=0.5,
                                        allow_redirects=False,
                                    ).status_code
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
                            origin + "/v1/" + path, json=body, timeout=3, allow_redirects=False
                        )
                        self.assertIn(
                            result.status_code, (200, 204), msg="Vault fixture setup failed"
                        )
                        return result

                    setup("sys/mounts/transit", type="transit")
                    setup("transit/keys/invoices")
                    setup("transit/keys/receipts")
                    # A valid request for a pre-existing, out-of-scope key must be denied.
                    other_plaintext = "YQ=="  # b"a", encoded for the Transit API
                    other_ciphertext = setup("transit/encrypt/receipts", plaintext=other_plaintext)
                    setup(
                        "sys/policies/acl/app",
                        policy="""
path "transit/encrypt/invoices" { capabilities = ["update"] }
path "transit/decrypt/invoices" { capabilities = ["update"] }
""",
                    )
                    token = setup(
                        "auth/token/create", policies=["app"], no_default_policy=True
                    ).json()["auth"]["client_token"]
                    profile = VaultProfile(address=origin, token=token, ca_bundle=ca)
                    backend = BackendRegistry(
                        {"v": VaultTransitBackend(profile, key="invoices")}, default="v"
                    )
                    value = b"\x00\xff\xfbfixture"
                    before = backend.encrypt(value)
                    self.assertTrue(before.startswith(b"vault:v1:"))
                    self.assertEqual(backend.decrypt(before), value)
                    self.assertEqual(backend.decrypt(backend.encrypt(b"")), b"")
                    for operation, payload in (
                        ("encrypt", {"plaintext": other_plaintext}),
                        ("decrypt", {"ciphertext": other_ciphertext.json()["data"]["ciphertext"]}),
                    ):
                        with self.subTest(operation=operation):
                            denied = admin.post(
                                origin + f"/v1/transit/{operation}/receipts",
                                headers={"X-Vault-Token": token},
                                json=payload,
                                timeout=3,
                                allow_redirects=False,
                            )
                            self.assertEqual(denied.status_code, 403)
                    setup("transit/keys/invoices/rotate")
                    after = backend.encrypt(value)
                    self.assertTrue(after.startswith(b"vault:v2:"))
                    self.assertEqual(backend.decrypt(after), value)
                    self.assertEqual(backend.decrypt(before), value)
                    with self.assertRaises(BackendUnavailableError):
                        VaultTransitBackend(profile, key="nonexistent").encrypt(value)
                    self.assertEqual(
                        admin.get(
                            origin + "/v1/transit/keys/nonexistent",
                            timeout=3,
                            allow_redirects=False,
                        ).status_code,
                        404,
                    )
                    with self.assertRaises(BackendUnavailableError):
                        VaultTransitBackend(
                            VaultProfile(address=origin, token=token), key="invoices"
                        ).encrypt(value)

                    # Admin provisioning is separate; DCF only logs in and uses Transit.
                    setup("sys/auth/roles", type="approle")
                    role_path = "auth/roles/role/dcf"
                    setup(
                        role_path,
                        token_type="service",
                        token_policies=["app"],
                        token_no_default_policy=True,
                        token_ttl="120s",
                        # Each round-trip exhausts one token, so the second proves re-login.
                        token_num_uses=2,
                        secret_id_num_uses=0,
                    )
                    role_response = admin.get(
                        origin + "/v1/" + role_path + "/role-id",
                        timeout=3,
                        allow_redirects=False,
                    )
                    self.assertEqual(role_response.status_code, 200)
                    app_role = VaultAppRole(
                        role_id=role_response.json()["data"]["role_id"],
                        secret_id=setup(role_path + "/secret-id").json()["data"]["secret_id"],
                        mount="roles",
                    )
                    profile = VaultProfile(address=origin, approle=app_role, ca_bundle=ca)
                    backend = BackendRegistry(
                        {"v": VaultTransitBackend(profile, key="invoices")}, default="v"
                    )
                    with patch("django_cryptic_fields.vault.monotonic", return_value=1000) as clock:
                        self.assertEqual(backend.decrypt(backend.encrypt(value)), value)
                        clock.return_value += 90
                        self.assertEqual(backend.decrypt(backend.encrypt(value)), value)

                        async def cross_transport():
                            native = VaultTransitBackend(profile, key="invoices")
                            try:
                                # Two uses per token: one sync and one native async, both
                                # directions, with a new lease between the two round-trips.
                                clock.return_value += 90
                                encrypted = await native.aencrypt(value)
                                self.assertEqual(
                                    await asyncio.to_thread(native.decrypt, encrypted), value
                                )
                                clock.return_value += 90
                                encrypted = await asyncio.to_thread(native.encrypt, value)
                                self.assertEqual(await native.adecrypt(encrypted), value)
                                untrusted = VaultTransitBackend(
                                    VaultProfile(address=origin, token=token), key="invoices"
                                )
                                with self.assertRaises(BackendUnavailableError) as denied:
                                    await untrusted.aencrypt(value)
                                self.assertIs(type(denied.exception), BackendUnavailableError)
                            finally:
                                await aclose_vault_clients()

                        asyncio.run(cross_transport())
                finally:
                    try:
                        close_vault_clients()
                    finally:
                        _stop(server)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DisposableVaultTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if (
        not result.testsRun
        or not result.wasSuccessful()
        or result.skipped
        or result.expectedFailures
    ):
        raise SystemExit("Required live Vault tests did not all pass.")
