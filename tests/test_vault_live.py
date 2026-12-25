"""Opt-in integration using a new TLS dev server only; never targets an existing Vault."""

import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from django_cryptic_fields import BackendRegistry, BackendUnavailableError
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients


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
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as server:
                try:
                    admin.trust_env = False
                    ca = str(Path(tmp) / "vault-ca.pem")
                    admin.verify = ca
                    admin.headers["X-Vault-Token"] = root
                    for _ in range(150):
                        if server.poll() is not None:
                            self.fail("disposable Vault exited during startup")
                        if Path(ca).is_file():
                            try:
                                if (
                                    admin.get(origin + "/v1/sys/health", timeout=1).status_code
                                    == 200
                                ):
                                    break
                            except RequestException:
                                pass
                        time.sleep(0.1)
                    else:
                        self.fail("disposable Vault was not ready")

                    def setup(path, **body):
                        result = admin.post(origin + "/v1/" + path, json=body, timeout=3)
                        self.assertIn(
                            result.status_code, (200, 204), msg="Vault fixture setup failed"
                        )
                        return result

                    setup("sys/mounts/transit", type="transit")
                    setup("transit/keys/invoices")
                    setup(
                        "sys/policies/acl/app",
                        policy="""
path "transit/encrypt/*" { capabilities = ["update"] }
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
                    setup("transit/keys/invoices/rotate")
                    self.assertTrue(backend.encrypt(value).startswith(b"vault:v2:"))
                    self.assertEqual(backend.decrypt(before), value)
                    with self.assertRaises(BackendUnavailableError):
                        VaultTransitBackend(profile, key="nonexistent").encrypt(value)
                    self.assertEqual(
                        admin.get(origin + "/v1/transit/keys/nonexistent", timeout=3).status_code,
                        404,
                    )
                    with self.assertRaises(BackendUnavailableError):
                        VaultTransitBackend(
                            VaultProfile(address=origin, token=token), key="invoices"
                        ).encrypt(value)
                finally:
                    close_vault_clients()
                    server.terminate()
                    try:
                        server.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        server.kill()
