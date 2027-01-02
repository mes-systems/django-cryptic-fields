"""One strict-mode interoperability witness with the pinned, loopback-only Vault CE.

Do not use the generated certificates, single-share init, or in-memory storage
outside this disposable fixture. No Enterprise-version availability is claimed.
"""

import asyncio
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from test_vault_live import _stop

from django_cryptic_fields import BackendUnavailableError
from django_cryptic_fields.vault import (
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)


@contextmanager
def _server(binary, work):
    from cryptography.hazmat.primitives.asymmetric import ec
    from requests import Session
    from requests.exceptions import RequestException
    from test_pqc_tls import _identity

    ca, _ = _identity(work, "ca", ec.generate_private_key(ec.SECP384R1()))
    _identity(work, "leaf", ec.generate_private_key(ec.SECP384R1()), issuer=ca)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    listen = f"127.0.0.1:{port}"
    origin = f"https://localhost:{port}"
    config = work / "server.json"
    config.write_text(
        json.dumps(
            {
                "api_addr": origin,
                "disable_mlock": True,
                "disable_clustering": True,
                "storage": {"inmem": {}},
                "listener": {
                    "tcp": {
                        "address": listen,
                        "cluster_address": "127.0.0.1:0",
                        "tls_cert_file": str(work / "leaf.pem"),
                        "tls_key_file": str(work / "leaf.key"),
                        "tls_min_version": "tls13",
                    }
                },
            }
        ),
        encoding="ascii",
    )
    with (
        Session() as session,
        subprocess.Popen(
            [str(binary), "server", "-config=" + str(config)],
            env={"HOME": str(work), "PATH": os.defpath},
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as server,
    ):
        try:
            session.trust_env = False
            session.verify = str(work / "ca.pem")

            def api(method, path, **kwargs):
                return session.request(
                    method, origin + "/v1/" + path, timeout=3, allow_redirects=False, **kwargs
                )

            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and server.poll() is None:
                try:
                    if api("GET", "sys/init").status_code == 200:
                        break
                except RequestException:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("Disposable Vault did not become ready.")
            init = api("PUT", "sys/init", json={"secret_shares": 1, "secret_threshold": 1})
            init.raise_for_status()
            material = init.json()
            api("PUT", "sys/unseal", json={"key": material["keys_base64"][0]}).raise_for_status()
            session.headers["X-Vault-Token"] = material["root_token"]

            def setup(path, **data):
                result = api("POST", path, json=data)
                result.raise_for_status()
                return result

            yield origin, setup
        finally:
            _stop(server)


class DisposableVaultPQCTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires a local Vault binary")
    def test_strict_real_vault_metadata_rotation_and_roundtrip(self):
        import django.conf

        binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with _server(binary, work) as (origin, setup):
                setup("sys/mounts/transit", type="transit")
                setup("transit/keys/invoices", type="aes256-gcm96")
                setup("transit/keys/refused", type="aes128-gcm96")
                # The application has NO create, rotate, export, backup or key administration rights.
                policy = (
                    "\n".join(
                        f'path "transit/{path}/{key}" {{ capabilities=["{capability}"] }}'
                        for key in ("invoices", "refused")
                        for path, capability in (
                            ("encrypt", "update"),
                            ("decrypt", "update"),
                            ("rewrap", "update"),
                            ("keys", "read"),
                        )
                    )
                    + '\npath "transit/keys/invoices/1" {capabilities=["read"]}'
                )
                setup("sys/policies/acl/application", policy=policy)
                token = setup(
                    "auth/token/create", policies=["application"], no_default_policy=True
                ).json()["auth"]["client_token"]
                # Count the actual Transit data operations. Never emit/read request values.
                audit = work / "audit.jsonl"
                setup("sys/audit/local", type="file", options={"file_path": str(audit)})

                # Vault's file audit engine HMACs input fields. Match only the
                # public versions; never turn off audit redaction for this test.
                versions = {
                    setup("sys/audit-hash/local", input=str(v)).json()["data"]["hash"]: v
                    for v in (1, 2)
                }

                def crypto_calls():
                    with audit.open(encoding="utf-8") as entries:
                        requests = (
                            item["request"]
                            for line in entries
                            if (item := json.loads(line))["type"] == "request"
                        )
                        result = []
                        for req in requests:
                            path = req["path"]
                            if path.startswith("transit/encrypt/"):
                                # Read only public key version numbers, not data values.
                                data = req["data"]
                                rows = data.get("batch_input", [data])
                                result.append(
                                    (path, [versions.get(row.get("key_version")) for row in rows])
                                )
                            elif path.startswith(("transit/decrypt/", "transit/rewrap/")):
                                result.append((path, []))
                        return result

                with patch.dict(vars(django.conf), settings=django.conf.LazySettings()):
                    django.conf.settings.configure(DCF_FORCE_NIST_PQC_GUIDANCE=True)
                    profile = VaultProfile(
                        address=origin, token=token, ca_bundle=str(work / "ca.pem")
                    )
                    permitted = VaultTransitBackend(profile, key="invoices")
                    refused = VaultTransitBackend(profile, key="refused")

                    async def current_version():
                        try:
                            token2 = await permitted.aencrypt(b"after")
                            self.assertTrue(token2.startswith(b"vault:v2:"))
                            self.assertEqual(await permitted.adecrypt(token2), b"after")
                            batch = await permitted.aencrypt_many([b"one", b"two"])
                            self.assertTrue(all(v.startswith(b"vault:v2:") for v in batch))
                            self.assertEqual(await permitted.adecrypt_many(batch), [b"one", b"two"])
                        finally:
                            await aclose_vault_clients()

                    try:
                        old = permitted.encrypt(b"before")
                        self.assertTrue(old.startswith(b"vault:v1:"))
                        self.assertEqual(permitted.decrypt(old), b"before")
                        setup("transit/keys/invoices/rotate")
                        asyncio.run(current_version())
                        before = crypto_calls()
                        self.assertEqual(
                            before,
                            [
                                ("transit/encrypt/invoices", [1]),
                                ("transit/decrypt/invoices", []),
                                ("transit/encrypt/invoices", [2]),
                                ("transit/decrypt/invoices", []),
                                ("transit/encrypt/invoices", [2, 2]),
                                ("transit/decrypt/invoices", []),
                            ],
                        )
                        # CE has no authenticated historical-version algorithm endpoint, even with its read ACL.
                        with self.assertRaises(BackendUnavailableError):
                            permitted.decrypt(old)
                        with self.assertRaises(BackendUnavailableError):
                            permitted.rewrap(old, source_version=1, target_version=2)
                        with self.assertRaises(BackendUnavailableError):
                            refused.encrypt(b"never dispatch")
                        self.assertEqual(crypto_calls(), before)
                    finally:
                        close_vault_clients()
