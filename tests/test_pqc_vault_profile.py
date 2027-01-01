"""Offline lifecycle witnesses. Transport/metadata correctness is tested separately."""

from __future__ import annotations

import json
import unittest
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from unittest.mock import AsyncMock, MagicMock, patch

from django_cryptic_fields import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
)
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)


@contextmanager
def policy(value, fallbacks=None):
    # Exercise the real resolver without initializing globally configured Django
    # settings or changing the configuration observed by other unittest modules.
    from django import conf

    saved = conf.settings
    conf.settings = conf.LazySettings()
    try:
        conf.settings.configure(
            DCF_FORCE_NIST_PQC_GUIDANCE=value,
            DCF_ACCEPTED_INSECURE_FALLBACKS=[] if fallbacks is None else fallbacks,
        )
        yield
    finally:
        conf.settings = saved


def profile():
    return VaultProfile(
        address="https://vault.example.invalid",
        approle=VaultAppRole(role_id="role-fixture", secret_id="secret-fixture"),
    )


CAPABILITY = "django_cryptic_fields._pqc_tls.require_strict_tls_support"
NEW = "django_cryptic_fields.vault._new_client"
OPEN = "django_cryptic_fields._vault_async._open"
NATIVE = b"vault:v2:YWJj"


class VaultPolicyProfileTests(unittest.TestCase):
    def tearDown(self):
        close_vault_clients()

    def test_hash_identity_includes_immutable_policy_but_not_in_constructor_or_repr(self):
        with patch(CAPABILITY) as probe:
            with policy(False):
                ordinary = profile()
                probe.assert_not_called()
            with policy(True):
                strict, equal = profile(), replace(ordinary)
                self.assertEqual(strict, equal)
                self.assertEqual(len({ordinary, strict, equal}), 2)
                self.assertTrue(strict._strict_pqc)
                self.assertEqual(probe.call_count, 2)
                with self.assertRaises((ValueError, TypeError)):
                    replace(ordinary, _strict_pqc=True)
                with self.assertRaises(FrozenInstanceError):
                    strict._strict_pqc = False
                self.assertNotIn("secret-fixture", repr(strict))
                self.assertNotIn("_strict_pqc", repr(strict))
            with policy(False):
                self.assertTrue(strict._strict_pqc)

    def test_capability_invalid_configuration_and_plain_http_fail_before_open_or_login(self):
        with patch(NEW) as make, patch(OPEN) as open_async, patch(CAPABILITY) as probe:
            with policy("false"), self.assertRaises(ConfigurationError):
                profile()
            with policy(True), self.assertRaisesRegex(ConfigurationError, "HTTPS"):
                VaultProfile(address="http://vault.example.invalid", token="fixture")
            probe.assert_not_called()
            probe.side_effect = ConfigurationError("No verifiable TLS support.")
            with policy(True), self.assertRaisesRegex(ConfigurationError, "TLS support"):
                profile()
            probe.assert_called_once_with(fallbacks=frozenset())
            make.assert_not_called()
            open_async.assert_not_called()

    def test_sync_old_pool_and_auth_lease_never_service_strict_profile(self):
        old_client, strict_client = MagicMock(), MagicMock()
        for client, token in ((old_client, "old-auth-fixture"), (strict_client, "strict-fixture")):
            client.login.return_value = (token, 3600)
            client.call.return_value = NATIVE.decode()
        with patch(CAPABILITY), patch(NEW, side_effect=[old_client, strict_client]) as make:
            with policy(False):
                old = profile()
                stale = VaultTransitBackend(old, key="key")
                self.assertEqual(stale.encrypt(b"a"), NATIVE)
            with policy(True):
                strict = profile()
                backend = VaultTransitBackend(strict, key="key")
                with self.assertRaises(ConfigurationError):
                    VaultTransitBackend(old, key="new")
                for name, run in (
                    ("encrypt", lambda: stale.encrypt(b"a")),
                    ("decrypt", lambda: stale.decrypt(NATIVE)),
                    ("encrypt_many", lambda: stale.encrypt_many([])),
                    ("decrypt_many", lambda: stale.decrypt_many([NATIVE])),
                ):
                    with self.subTest(call=name), self.assertRaises(ConfigurationError):
                        run()
                self.assertEqual(backend.encrypt(b"b"), NATIVE)
                close_vault_clients(old)
            with policy(False):
                self.assertEqual(backend.encrypt(b"c"), NATIVE)
        self.assertEqual([call.args[0] for call in make.call_args_list], [old, strict])
        old_client.call.assert_called_once()
        old_client.login.assert_called_once()
        old_client.close.assert_called_once()
        strict_client.login.assert_called_once()
        strict_client.close.assert_not_called()
        self.assertEqual(strict_client.call.call_count, 2)


class VaultPolicyAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def asyncTearDown(self):
        await aclose_vault_clients()
        close_vault_clients()

    async def test_old_loop_pool_refused_for_all_entrypoints_and_remains_closeable(self):
        old_client, strict_client = AsyncMock(), AsyncMock()
        for client, token in ((old_client, "old-auth-fixture"), (strict_client, "strict-fixture")):
            client.login.return_value = (token, 3600)
            client.call.return_value = NATIVE.decode()
        with patch(CAPABILITY), patch(OPEN, side_effect=[old_client, strict_client]) as make:
            with policy(False):
                old = profile()
                stale = VaultTransitBackend(old, key="key")
                self.assertEqual(await stale.aencrypt(b"a"), NATIVE)
            with policy(True):
                strict = profile()
                backend = VaultTransitBackend(strict, key="key")
                for name, run in (
                    ("encrypt", lambda: stale.aencrypt(b"a")),
                    ("decrypt", lambda: stale.adecrypt(NATIVE)),
                    ("encrypt_many", lambda: stale.aencrypt_many([])),
                    ("decrypt_many", lambda: stale.adecrypt_many([NATIVE])),
                ):
                    with self.subTest(call=name), self.assertRaises(ConfigurationError):
                        await run()
                self.assertEqual(await backend.aencrypt(b"b"), NATIVE)
                await aclose_vault_clients(old)
            with policy(False):
                self.assertEqual(await backend.aencrypt(b"c"), NATIVE)
        self.assertEqual([call.args[0] for call in make.call_args_list], [old, strict])
        old_client.call.assert_awaited_once()
        old_client.login.assert_awaited_once()
        old_client.aclose.assert_awaited_once()
        strict_client.login.assert_awaited_once()
        strict_client.aclose.assert_not_awaited()
        self.assertEqual(strict_client.call.await_count, 2)

    async def test_strict_batch_metadata_once_before_any_chunk_same_principal_sync_async(self):
        for async_mode in (False, True):
            with self.subTest(async_mode=async_mode):
                client = AsyncMock() if async_mode else MagicMock()
                observed = []

                def metadata(mount, key, *rest, observed=observed):
                    observed.append(("meta", *rest))
                    return 2

                def chunk(mount, key, batch, *rest, observed=observed):
                    rows = json.loads(batch.body)["batch_input"]
                    self.assertEqual(len(rows), 1)
                    observed.append(("post", rows[0].get("key_version"), *rest))
                    return [NATIVE] if batch.encrypt else [b"abc"]

                client.approved_key_version.side_effect = metadata
                client.batch.side_effect = chunk
                client.login.return_value = ("strict-lease", 3600)
                with (
                    policy(True),
                    patch(CAPABILITY),
                    patch(OPEN if async_mode else NEW, return_value=client) as opener,
                ):
                    backend = VaultTransitBackend(
                        replace(profile(), namespace=f"lane{int(async_mode)}"),
                        key="key",
                        max_batch_items=1,
                    )
                    for encrypt in (True, False):
                        with self.subTest(encrypt=encrypt):
                            observed.clear()
                            inputs = [b"a", b"b"] if encrypt else [NATIVE, b"vault:v1:YWJj"]
                            if async_mode:
                                method = backend.aencrypt_many if encrypt else backend.adecrypt_many
                                output = await method(inputs)
                            else:
                                method_s = backend.encrypt_many if encrypt else backend.decrypt_many
                                output = method_s(inputs)
                            expects = [NATIVE] * 2 if encrypt else [b"abc"] * 2
                            self.assertEqual(output, expects)
                            versions = frozenset() if encrypt else frozenset({1, 2})
                            auth = ("strict-lease",) if async_mode else ()
                            self.assertEqual(
                                observed,
                                [
                                    ("meta", *auth, versions),
                                    ("post", 2 if encrypt else None, *auth),
                                    ("post", 2 if encrypt else None, *auth),
                                ],
                            )
                    opener.assert_called_once()
                    client.login.assert_called_once()

    async def test_missing_late_decrypt_version_refuses_entire_batch_before_first_post(self):
        for async_mode in (False, True):
            client = AsyncMock() if async_mode else MagicMock()
            client.login.return_value = ("test-lease", 3600)
            client.approved_key_version.side_effect = BackendUnavailableError("Unapproved key.")
            with (
                self.subTest(async_mode=async_mode),
                policy(True),
                patch(CAPABILITY),
                patch(OPEN if async_mode else NEW, return_value=client),
            ):
                backend = VaultTransitBackend(
                    replace(profile(), namespace=f"lane{int(async_mode)}"),
                    key="key",
                    max_batch_items=1,
                )
                good, missing = b"vault:v1:YWJj", b"vault:v4:YWJj"
                with self.assertRaises(BatchOperationError) as err:
                    if async_mode:
                        await backend.adecrypt_many([good, missing])
                    else:
                        backend.decrypt_many([good, missing])
                self.assertIs(err.exception.reason, BatchFailureReason.BACKEND_UNAVAILABLE)
                self.assertEqual(err.exception.indices, ())
                self.assertEqual(client.approved_key_version.call_args.args[-1], frozenset({1, 4}))
                client.batch.assert_not_called()

    async def test_real_pinned_row_size_rejects_later_input_before_any_post(self):
        # A plain short row fits by itself but the longer row with key_version
        # doesn't. Chunk size one would otherwise have already sent item zero.
        from django_cryptic_fields._vault_batch import plan

        inputs = [b"", b"x" * 50]
        limit = len(list(plan(inputs, 1, 1024, True))[1].body)
        for async_mode in (False, True):
            client = AsyncMock() if async_mode else MagicMock()
            client.login.return_value = ("test-lease", 3600)
            client.approved_key_version.return_value = 18
            with (
                self.subTest(async_mode=async_mode),
                policy(True),
                patch(CAPABILITY),
                patch(OPEN if async_mode else NEW, return_value=client),
            ):
                backend = VaultTransitBackend(
                    profile(), key="key", max_batch_items=1, max_batch_bytes=limit
                )
                with self.assertRaises(BatchOperationError) as err:
                    if async_mode:
                        await backend.aencrypt_many(inputs)
                    else:
                        backend.encrypt_many(inputs)
                self.assertEqual(err.exception.indices, (1,))
                self.assertIs(err.exception.reason, BatchFailureReason.OPERATION_FAILED)
                client.batch.assert_not_called()


class InheritedVaultProfile(VaultProfile):
    def _require_current_policy(self):
        # A nonstrict subclass' override is not a trusted policy check.
        pass


class InheritedVaultBackend(VaultTransitBackend):
    def _require_current_policy(self):
        pass


class VaultStrictBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncTearDown(self):
        await aclose_vault_clients()
        close_vault_clients()

    async def test_old_subclasses_and_overridden_guards_rejected_before_operation(self):
        with patch(CAPABILITY), patch(NEW) as make, patch(OPEN) as open_async:
            with policy(False):
                ordinary = profile()
                inherited = InheritedVaultProfile(
                    address="https://vault.example.invalid", token="fixture"
                )
                inherited_profile_backend = VaultTransitBackend(inherited, key="key")
                inherited_backend = InheritedVaultBackend(ordinary, key="key")
            with policy(True):
                strict = profile()
                with self.assertRaises(ConfigurationError):
                    InheritedVaultProfile(address=ordinary.address, token="fixture")
                with self.assertRaises(ConfigurationError):
                    VaultTransitBackend(inherited, key="key")
                with self.assertRaises(ConfigurationError):
                    InheritedVaultBackend(strict, key="key")
                for backend in (inherited_profile_backend, inherited_backend):
                    with self.assertRaises(ConfigurationError):
                        backend.encrypt(b"x")
                    with self.assertRaises(ConfigurationError):
                        backend.decrypt(NATIVE)
                    with self.assertRaises(ConfigurationError):
                        backend.encrypt_many([])
                    with self.assertRaises(ConfigurationError):
                        backend.decrypt_many([NATIVE])
                    with self.assertRaises(ConfigurationError):
                        await backend.aencrypt(b"x")
                    with self.assertRaises(ConfigurationError):
                        await backend.adecrypt(NATIVE)
                    with self.assertRaises(ConfigurationError):
                        await backend.aencrypt_many([])
                    with self.assertRaises(ConfigurationError):
                        await backend.adecrypt_many([NATIVE])
            with policy(False), self.assertRaises(ConfigurationError):
                InheritedVaultBackend(strict, key="key")
            make.assert_not_called()
            open_async.assert_not_called()
            # Existing subclasses remain usable when the policy is disabled.
            make.return_value.login.return_value = ("ordinary-token", 3600)
            make.return_value.call.return_value = NATIVE.decode()
            with policy(False):
                self.assertEqual(inherited_backend.encrypt(b"x"), NATIVE)
                self.assertEqual(inherited_profile_backend.encrypt(b"x"), NATIVE)

    async def test_strict_out_of_range_versions_are_local_ciphertext_errors(self):
        from django_cryptic_fields import InvalidCiphertextError

        with policy(True), patch(CAPABILITY), patch(NEW) as make, patch(OPEN) as open_async:
            backend = VaultTransitBackend(profile(), key="key")
            for version in (b"2147483648", b"99999999999", b"9" * 10000):
                bad = b"vault:v" + version + b":YWJj"
                with self.subTest(length=len(version)):
                    with self.assertRaises(InvalidCiphertextError):
                        backend.decrypt(bad)
                    with self.assertRaises(InvalidCiphertextError):
                        await backend.adecrypt(bad)
                    with self.assertRaises(BatchOperationError) as err:
                        backend._preflight_envelope_batch((NATIVE, bad), encrypt=False)
                    self.assertEqual(err.exception.indices, (1,))
                    self.assertIs(err.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
            make.assert_not_called()
            open_async.assert_not_called()

    async def test_sync_and_async_reset_after_metadata_or_first_chunk_stop_later_dispatch(self):
        for async_mode in (True, False):
            for after_metadata in (True, False):
                with self.subTest(async_mode=async_mode, after_metadata=after_metadata):
                    client = AsyncMock() if async_mode else MagicMock()
                    with (
                        policy(True),
                        patch(CAPABILITY),
                        patch(OPEN if async_mode else NEW, return_value=client),
                    ):
                        prof = replace(profile(), namespace=f"lane{async_mode}_{after_metadata}")
                        backend = VaultTransitBackend(prof, key="key", max_batch_items=1)

                        def metadata(*args, after_metadata=after_metadata, prof=prof):
                            if after_metadata:
                                close_vault_clients(prof)
                            return 2

                        def batch(*args, prof=prof):
                            close_vault_clients(prof)
                            return [NATIVE]

                        client.login.return_value = ("lease", 3600)
                        client.approved_key_version.side_effect = metadata
                        client.batch.side_effect = batch
                        with self.assertRaises(BatchOperationError) as err:
                            if async_mode:
                                await backend.aencrypt_many([b"x", b"y"])
                            else:
                                backend.encrypt_many([b"x", b"y"])
                        self.assertEqual(err.exception.indices, ())
                        self.assertIs(err.exception.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
                        self.assertEqual(client.batch.call_count, 0 if after_metadata else 1)
                        if async_mode:
                            await aclose_vault_clients(prof)
                        else:
                            client.close.assert_called_once()


class VaultFallbackProfileTests(unittest.TestCase):
    def tearDown(self):
        close_vault_clients()

    def test_only_literal_loopback_can_bypass_tls_and_only_with_active_no_tls_acceptance(self):
        from django_cryptic_fields import InsecureFallbacks as Fallback

        with patch(CAPABILITY, side_effect=ConfigurationError("TLS unavailable.")) as probe:
            for strict, accepted in (
                (False, []),
                (False, [Fallback.NO_TLS_VAULT]),
                (True, []),
                (True, [Fallback.RSA_2048_CERTIFICATES]),
            ):
                with policy(strict, accepted), self.assertRaises(ConfigurationError):
                    VaultProfile(address="http://127.0.0.1:8123", token="fixture")
            self.assertEqual(probe.call_count, 0)
            with policy(True, [Fallback.NO_TLS_VAULT]):
                for address in ("http://127.0.0.1", "http://127.0.0.1:8200", "http://[::1]:8200"):
                    self.assertTrue(VaultProfile(address=address, token="fixture")._strict_pqc)
                for address in (
                    "http://localhost:8200",
                    "http://127.1:8200",
                    "http://0177.0.0.1:8200",
                    "http://2130706433:8200",
                    "http://127.0.0.2:8200",
                    "http://127.0.0.1.example.org:8200",
                    "http://192.168.1.1:8200",
                    "http://[::ffff:127.0.0.1]:8200",
                    "http://[0:0:0:0:0:0:0:1]:8200",
                    "http://fixture@127.0.0.1:8200",
                    "http://127.0.0.1:8200/",
                    "http://127.0.0.1:8200?vault=a",
                    "http://127.0.0.1:8200#x",
                    "http://127.0.0.1:0",
                    "http://127.0.0.1:99999",
                ):
                    with self.subTest(address=address), self.assertRaises(ConfigurationError):
                        VaultProfile(address=address, token="fixture")
                with self.assertRaisesRegex(ConfigurationError, "CA bundle requires HTTPS"):
                    VaultProfile(
                        address="http://127.0.0.1:8200", token="fixture", ca_bundle="/fake/root.pem"
                    )
                probe.assert_not_called()
                with self.assertRaisesRegex(ConfigurationError, "TLS unavailable"):
                    profile()  # HTTPS never downgrades merely because NO_TLS_VAULT is accepted.
                probe.assert_called_once_with(fallbacks=frozenset({Fallback.NO_TLS_VAULT}))

    def test_snapshot_identity_and_revocation_including_unused_route(self):
        from django_cryptic_fields import AESGCMBackend, BackendRegistry
        from django_cryptic_fields import InsecureFallbacks as Fallback

        with patch(CAPABILITY), patch(NEW) as make:
            with policy(True):
                strict = profile()
                unchanged = VaultTransitBackend(strict, key="key")
            with policy(True, [Fallback.NO_TLS_VAULT]):
                relaxed = profile()
                backend = VaultTransitBackend(relaxed, key="key")
                self.assertNotEqual(strict, relaxed)
                self.assertEqual(len({strict, relaxed}), 2)
                with self.assertRaises((ValueError, TypeError)):
                    replace(relaxed, _pqc_fallbacks=frozenset())
                with self.assertRaises(FrozenInstanceError):
                    relaxed._pqc_fallbacks = frozenset()
                with self.assertRaises(ConfigurationError):
                    unchanged.encrypt(b"fixture")
                registry = BackendRegistry(
                    {"local": AESGCMBackend(b"k" * 32), "vault": backend}, default="local"
                )
            for strict_value, accepted in (
                (True, []),
                (True, [Fallback.RSA_2048_CERTIFICATES]),
                (False, []),
                (False, [Fallback.NO_TLS_VAULT]),
            ):
                with policy(strict_value, accepted), self.assertRaises(ConfigurationError):
                    backend.encrypt_many([])
            with policy(True), self.assertRaises(ConfigurationError):
                registry.encrypt(b"fixture")  # unused Vault route is stale
            make.assert_not_called()
