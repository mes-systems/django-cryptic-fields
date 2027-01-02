"""One installed-wheel field witness through disposable, strict Vault TLS."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class DisposableVaultFieldsTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("DCF_TEST_VAULT_BINARY"), "requires a local Vault binary")
    def test_strict_transit_from_django_fields(self):
        # The child owns all Django settings, model registry and DB state.
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve())],
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def _exercise(case):
    import django
    from django import conf, db
    from django.db import models
    from django.test import override_settings

    from django_cryptic_fields import (
        BackendUnavailableError,
        BlindIndexKeyring,
        EncryptedTextField,
        EnvelopeBackend,
        EnvelopeSuite,
        KeyringSnapshot,
        RouteIdentity,
    )
    from django_cryptic_fields.blind_indexes import find_blind_matches
    from django_cryptic_fields.vault import (
        VaultProfile,
        VaultTransitBackend,
        close_vault_clients,
    )

    # Reuse the repository's verified TLS fixture without making the source tree
    # (or an ambient application) importable in this isolated wheel test.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_vault_pqc_live import _server

    binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="dcf-fields-vault-") as directory:
        work = Path(directory)
        with _server(binary, work) as (origin, setup):
            keys = {"approved": "aes256-gcm96", "refused": "aes128-gcm96"}
            setup("sys/mounts/transit", type="transit")
            for key, key_type in keys.items():
                setup(f"transit/keys/{key}", type=key_type)
            policy = "\n".join(
                f'path "transit/{path}/{key}" {{ capabilities=["{capability}"] }}'
                for key in keys
                for path, capability in (
                    ("keys", "read"),
                    ("encrypt", "update"),
                    ("decrypt", "update"),
                )
            )
            setup("sys/policies/acl/fields", policy=policy)
            token = setup("auth/token/create", policies=["fields"], no_default_policy=True).json()[
                "auth"
            ]["client_token"]
            audit = work / "audit.jsonl"
            setup("sys/audit/local", type="file", options={"file_path": str(audit)})

            def audited_paths() -> list[str]:
                # Observe only paths, not request payloads or authentication material.
                with audit.open(encoding="utf-8") as entries:
                    return [
                        item["request"]["path"]
                        for line in entries
                        if (item := json.loads(line))["type"] == "request"
                    ]

            envelopes: dict[str, EnvelopeBackend] = {}

            def resolve(policy_id: str, purpose: str) -> EnvelopeBackend:
                if policy_id != "vault-field":
                    raise KeyError(policy_id)
                return envelopes[purpose]

            conf.settings.configure(
                DATABASES={
                    "default": {
                        "ENGINE": "django.db.backends.sqlite3",
                        "NAME": str(work / "fields.sqlite3"),
                    },
                },
                INSTALLED_APPS=[],
                DEFAULT_AUTO_FIELD="django.db.models.AutoField",
                DCF_FORCE_NIST_PQC_GUIDANCE=True,
                DCF_FIELD_ENVELOPE_RESOLVER=resolve,
            )
            django.setup()

            table_name = "dcf_vault_fields_record"

            class Record(models.Model):
                objects = models.Manager()
                secret = EncryptedTextField(policy="vault-field", purpose="approved", null=True)
                rejected = EncryptedTextField(policy="vault-field", purpose="refused", null=True)
                indexed = EncryptedTextField(
                    policy="vault-field", purpose="blind", blind_index="ascii-ci", null=True
                )

                class Meta:
                    app_label = "dcf_vault_fields"
                    db_table = table_name

            profile = VaultProfile(address=origin, token=token, ca_bundle=str(work / "ca.pem"))
            for purpose, key in (
                ("approved", "approved"),
                ("refused", "refused"),
                ("blind", "approved"),
            ):
                route = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, key, 1)
                envelopes[purpose] = EnvelopeBackend(
                    policy_id="vault-field",
                    purpose=purpose,
                    keyring=KeyringSnapshot(active=route, routes={route: "vault"}),
                    backends={"vault": VaultTransitBackend(profile, key=key)},
                )

            try:
                with db.connection.schema_editor() as editor:
                    editor.create_model(Record)
                sample = "disposable-field-value"
                saved = Record.objects.create(secret=sample)
                Record.objects.create(secret="")
                Record.objects.create(secret=None)
                case.assertEqual(saved.secret, sample)
                case.assertEqual(
                    list(Record.objects.order_by("pk").values_list("secret", flat=True)),
                    [sample, "", None],
                )
                table = db.connection.ops.quote_name(table_name)
                with db.connection.cursor() as cursor:
                    cursor.execute(f"SELECT secret FROM {table} ORDER BY id")
                    written, empty, missing = [row[0] for row in cursor.fetchall()]
                case.assertTrue(isinstance(written, bytes) and isinstance(empty, bytes))
                case.assertTrue(b"vault:v1:" in written and b"vault:v1:" in empty)
                case.assertFalse(sample.encode() in written)
                case.assertIsNone(missing)

                before = audited_paths()
                operations = ("transit/encrypt/", "transit/decrypt/")
                case.assertEqual(
                    [path for path in before if path.startswith(operations)],
                    ["transit/encrypt/approved"] * 2 + ["transit/decrypt/approved"] * 2,
                )
                with case.assertRaises(BackendUnavailableError):
                    Record.objects.create(rejected="must-not-dispatch-or-persist")
                after = audited_paths()[len(before) :]
                case.assertIn("transit/keys/refused", after)
                case.assertFalse(any(path.startswith(operations) for path in after))
                case.assertEqual(Record.objects.count(), 3)
                case.assertEqual(Record.objects.filter(rejected__isnull=False).count(), 0)

                blind = BlindIndexKeyring(active_version=1, keys={1: bytes(range(32))})
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=lambda *_: blind):
                    first = Record.objects.create(indexed="Find Me")
                    second = Record.objects.create(indexed="Find Me")
                    matched = find_blind_matches(Record.objects.all(), "indexed", "FIND ME")
                    case.assertCountEqual([row.pk for row in matched], [first.pk, second.pk])
                with db.connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT indexed FROM {table} WHERE indexed IS NOT NULL ORDER BY id"
                    )
                    left, right = [row[0] for row in cursor.fetchall()]
                # The blind index is the documented 44-byte prefix. The tail
                # must still be a randomized native Vault Transit envelope.
                case.assertEqual(left[:44], right[:44])
                case.assertTrue(left[44:] != right[44:])
                case.assertTrue(b"vault:v1:" in left[44:] and b"vault:v1:" in right[44:])
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=None):
                    case.assertEqual(Record.objects.get(pk=first.pk).indexed, "Find Me")
            finally:
                close_vault_clients()
                db.connections.close_all()


if __name__ == "__main__":
    _exercise(unittest.TestCase())
