"""One combined PostgreSQL / strict Vault witness for logical-route migration."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch


class DisposableVaultMigrationTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("DCF_TEST_VAULT_BINARY") and os.environ.get("DCF_TEST_POSTGRES_PORT"),
        "requires disposable PostgreSQL and a local Vault binary",
    )
    def test_logical_route_migration_with_vault_and_concurrent_write(self):
        # The child owns all Django settings, model registry and Vault state.
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve())],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def _exercise(case):
    import django
    from django import conf, db
    from django.apps import AppConfig
    from django.db import models, transaction
    from django.test import override_settings

    from django_cryptic_fields import (
        AESGCMBackend,
        BlindIndexKeyring,
        EncryptedTextField,
        EnvelopeBackend,
        EnvelopeSuite,
        KeyringSnapshot,
        RouteIdentity,
    )
    from django_cryptic_fields._envelope_codec import split_envelope
    from django_cryptic_fields.blind_indexes import find_blind_matches
    from django_cryptic_fields.maintenance.row import RowMigration, RowOutcome, migrate_row
    from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_vault_pqc_live import _server

    port = os.environ["DCF_TEST_POSTGRES_PORT"]
    binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="dcf-migration-vault-") as directory:
        work = Path(directory)
        with _server(binary, work) as (origin, setup):
            setup("sys/mounts/transit", type="transit")
            setup("transit/keys/migration", type="aes256-gcm96")
            policy = "\n".join(
                f'path "transit/{path}/migration" {{ capabilities=["{capability}"] }}'
                for path, capability in (
                    ("keys", "read"),
                    ("encrypt", "update"),
                    ("decrypt", "update"),
                )
            )
            setup("sys/policies/acl/migration", policy=policy)
            token = setup(
                "auth/token/create", policies=["migration"], no_default_policy=True
            ).json()["auth"]["client_token"]
            audit = work / "audit.jsonl"
            setup("sys/audit/local", type="file", options={"file_path": str(audit)})

            def encryption_count() -> int:
                with audit.open(encoding="utf-8") as entries:
                    return sum(
                        item["type"] == "request"
                        and item["request"]["path"] == "transit/encrypt/migration"
                        for line in entries
                        if (item := json.loads(line))
                    )

            adapters = {}

            class ContractApp(AppConfig):
                name = "dcf_migration_vault_contract"
                path = directory

            conf.settings.configure(
                DATABASES={
                    "default": {
                        "ENGINE": "django.db.backends.postgresql",
                        "HOST": "127.0.0.1",
                        "PORT": port,
                        "NAME": "dcf_fields_ci",
                        "USER": "dcf_fields_ci",
                        "PASSWORD": "temporary-dcf-ci-only",
                        "OPTIONS": {"connect_timeout": 5},
                    },
                },
                INSTALLED_APPS=[
                    ContractApp("dcf_migration_vault_contract", sys.modules[__name__]),
                    "django_cryptic_fields.maintenance.apps.MaintenanceConfig",
                ],
                DEFAULT_AUTO_FIELD="django.db.models.AutoField",
                DCF_FORCE_NIST_PQC_GUIDANCE=True,
                DCF_FIELD_ENVELOPE_RESOLVER=lambda policy, purpose: adapters[(policy, purpose)],
            )
            django.setup()
            from django_cryptic_fields.maintenance.inventory import (
                InventoryLimits,
                InventoryScope,
                RouteCount,
                scan_inventory,
            )

            with db.connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                if cursor.fetchone() != ("dcf_fields_ci", "dcf_fields_ci", 5432):
                    raise RuntimeError("Not the disposable PostgreSQL fixture.")

            source = RouteIdentity(EnvelopeSuite.AES_256_GCM, "migration-local", 1)
            target = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "migration-vault", 1)
            profile = VaultProfile(address=origin, token=token, ca_bundle=str(work / "ca.pem"))
            local = AESGCMBackend(bytes(range(32)))
            vault = VaultTransitBackend(profile, key="migration")
            routes = {source: "local", target: "vault"}
            key = ("migration", "migration.secret")

            def envelope(active):
                return EnvelopeBackend(
                    policy_id=key[0],
                    purpose=key[1],
                    keyring=KeyringSnapshot(active=active, routes=routes),
                    backends={"local": local, "vault": vault},
                )

            class Record(models.Model):
                objects = models.Manager()
                secret = EncryptedTextField(
                    policy="migration", purpose="migration.secret", blind_index="exact", null=True
                )

                class Meta:
                    app_label = "dcf_migration_vault_contract"
                    db_table = "dcf_migration_vault_contract_record"

            def raw(pk):
                with db.connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT secret FROM dcf_migration_vault_contract_record WHERE id=%s", [pk]
                    )
                    value = cursor.fetchone()[0]
                    return bytes(value) if value is not None else None

            adapters[key] = envelope(source)
            blind = BlindIndexKeyring(active_version=1, keys={1: b"i" * 32})
            with db.connection.schema_editor() as editor:
                editor.create_model(Record)
            try:
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=lambda *_: blind):
                    clean = Record.objects.create(secret="synthetic field value")
                    racing = Record.objects.create(secret="synthetic race value")
                initial = raw(clean.pk)
                case.assertIsNotNone(initial)
                adapters[key] = envelope(target)
                spec = RowMigration(
                    model=Record, field_name="secret", using="default", source=source, target=target
                )

                # The blind secret is deliberately unavailable: the authenticated prefix is
                # preserved while the logical envelope route changes.
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=None):
                    before = encryption_count()
                    case.assertEqual(migrate_row(spec, clean.pk), RowOutcome.MIGRATED)
                    migrated = raw(clean.pk)
                    case.assertEqual(encryption_count(), before + 1)
                    case.assertTrue(migrated[:44] == initial[:44])
                    route, _ = split_envelope(migrated[44:], max_token_bytes=2 * 1024 * 1024)
                    case.assertEqual(route, target)
                    case.assertEqual(
                        Record.objects.get(pk=clean.pk).secret, "synthetic field value"
                    )
                    case.assertEqual(migrate_row(spec, clean.pk), RowOutcome.ALREADY_TARGET)
                    case.assertEqual(encryption_count(), before + 1)
                    case.assertTrue(raw(clean.pk) == migrated)
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=lambda *_: blind):
                    case.assertEqual(
                        [
                            m.pk
                            for m in find_blind_matches(
                                Record.objects.all(), "secret", "synthetic field value"
                            )
                        ],
                        [clean.pk],
                    )

                started, proceed = threading.Event(), threading.Event()
                owner = threading.get_ident()
                original_encrypt = VaultTransitBackend.encrypt

                def paused_encrypt(backend, plaintext):
                    if threading.get_ident() != owner:
                        case.assertFalse(db.connection.in_atomic_block)
                        case.assertTrue(db.connection.get_autocommit())
                        started.set()
                        if not proceed.wait(10):
                            raise RuntimeError("Migration test barrier timed out.")
                    return original_encrypt(backend, plaintext)

                def worker():
                    try:
                        return migrate_row(spec, racing.pk)
                    finally:
                        db.connections.close_all()

                with (
                    ThreadPoolExecutor(max_workers=1) as pool,
                    patch.object(VaultTransitBackend, "encrypt", paused_encrypt),
                ):
                    pending = pool.submit(worker)
                    try:
                        case.assertTrue(started.wait(5), "Worker did not enter Vault encryption")
                        # A real foreground PostgreSQL writer must be able to commit while
                        # the migration waits at the Vault boundary, before its row lock.
                        with transaction.atomic():
                            with db.connection.cursor() as cursor:
                                cursor.execute("SET LOCAL lock_timeout = '2s'")
                            case.assertEqual(
                                Record.objects.filter(pk=racing.pk).update(secret=None), 1
                            )
                    finally:
                        proceed.set()
                    case.assertEqual(pending.result(timeout=15), RowOutcome.CONFLICT)
                case.assertIsNone(Record.objects.get(pk=racing.pk).secret)
                case.assertIsNone(raw(racing.pk))

                scope = (InventoryScope("dcf_migration_vault_contract.Record", "secret"),)
                limits = InventoryLimits(batch_size=10, max_rows=10, rate_limit=100)
                with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=None):
                    # An authentic stored Vault envelope (including the old blind
                    # prefix) can be counted, independently of its logical route/version.
                    observed = scan_inventory("default", scope, limits=limits)
                    case.assertTrue(observed.complete)
                    case.assertEqual(observed.unreadable_rows, 0)
                    case.assertEqual(observed.scopes[0].null_rows, 1)
                    case.assertEqual(
                        observed.scopes[0].routes,
                        (RouteCount("vault_transit:migration-vault:1", 1, 1, 1),),
                    )
                    case.assertIsNone(observed.ledger)  # optional schema not installed
                    case.assertEqual(raw(clean.pk), migrated)

                    # This strict CE fixture cannot approve a historical version.
                    # Refusal must not masquerade as an empty inventory of v1.
                    setup("transit/keys/migration/rotate")
                    refused = scan_inventory("default", scope, limits=limits)
                    case.assertFalse(refused.complete)
                    case.assertEqual(refused.unreadable_rows, 1)
                    case.assertEqual(refused.scopes[0].unavailable_rows, 1)
                    case.assertEqual(refused.scopes[0].routes, ())
                    case.assertEqual(raw(clean.pk), migrated)
            finally:
                with db.connection.schema_editor() as editor:
                    editor.delete_model(Record)
                close_vault_clients()
                db.connections.close_all()


if __name__ == "__main__":
    _exercise(unittest.TestCase())
    print("Verified live PostgreSQL/Vault migration, concurrent-write refusal and inventory.")
