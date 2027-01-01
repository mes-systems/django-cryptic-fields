import asyncio
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from enum import Enum
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import override_settings
from django.utils.functional import empty

from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    ConfigurationError,
    EnvelopeBackend,
    EnvelopeSuite,
    FernetBackend,
    InsecureFallbacks,
    KeyringSnapshot,
    RouteIdentity,
    XChaCha20Poly1305Backend,
)
from django_cryptic_fields._pqc_policy import force_nist_pqc_guidance, resolve_pqc_policy


class _Custom:
    def encrypt(self, plaintext: bytes) -> bytes:
        raise AssertionError("Unexpected provider dispatch")

    def decrypt(self, ciphertext: bytes) -> bytes:
        raise AssertionError("Unexpected provider dispatch")


class _AESSubclass(AESGCMBackend):
    pass


class _FernetSubclass(FernetBackend):
    pass


class _XChaChaSubclass(XChaCha20Poly1305Backend):
    pass


class _OtherEnum(Enum):
    FERNET = "fernet"


class _Imposter:
    touched = False

    def __repr__(self):
        self.touched = True
        raise AssertionError("Should not inspect invalid fallback")

    def __eq__(self, other):
        self.touched = True
        raise AssertionError("Should not compare invalid fallback")

    def __hash__(self):
        self.touched = True
        raise AssertionError("Should not hash invalid fallback")


class _FallbackList(list):
    touched = False

    def __iter__(self):
        self.touched = True
        raise AssertionError("Should not invoke application collection code")


def _envelope(cipher: AESGCMBackend, reader: FernetBackend | None = None) -> EnvelopeBackend:
    active = RouteIdentity(EnvelopeSuite.AES_256_GCM, "local", 2)
    ring = KeyringSnapshot(active=active, routes={active: "current"})
    if reader is not None:
        ring = ring.stage(RouteIdentity(EnvelopeSuite.FERNET, "local", 1), "old")
        return EnvelopeBackend(
            keyring=ring,
            backends={"current": cipher, "old": reader},
            policy_id="profile",
            purpose="notice",
        )
    return EnvelopeBackend(
        keyring=ring, backends={"current": cipher}, policy_id="profile", purpose="notice"
    )


class PolicyTests(unittest.TestCase):
    def _both_directions(self, backend, /, *args, **kwargs):
        value = b"secret"
        encrypted = backend.encrypt(value, *args, **kwargs)
        self.assertEqual(value, backend.decrypt(encrypted, *args, **kwargs))
        encrypted = asyncio.run(backend.aencrypt(value, *args, **kwargs))
        self.assertEqual(value, asyncio.run(backend.adecrypt(encrypted, *args, **kwargs)))

    def setUp(self):
        from django.conf import settings

        # Exercise real Django settings overrides without configuring other suites.
        restore = patch.object(settings, "_wrapped", empty)
        restore.start()
        self.addCleanup(restore.stop)
        settings.configure()

    def test_reads_real_booleans_only_and_never_renders_a_setting_value(self):
        self.assertIs(force_nist_pqc_guidance(), False)
        for value in (True, False):
            with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=value):
                self.assertIs(force_nist_pqc_guidance(), value)
        raw_aes = AESGCMBackend(bytes(32))
        for bad in (0, 1, None, "false", "secret-marker", {}, object()):
            with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=bad):
                with self.assertRaises(ConfigurationError) as error:
                    force_nist_pqc_guidance()
                self.assertNotIn("secret-marker", str(error.exception))
                with (
                    self.assertRaises(ConfigurationError),
                    patch("django_cryptic_fields.aead.urandom", side_effect=AssertionError),
                ):
                    raw_aes.encrypt(b"secret-marker")

    def test_registered_aes_and_all_aes_envelope_work_when_strict(self):
        with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
            raw = AESGCMBackend(bytes(32))
            pool = BackendRegistry({"raw": raw, "env": _envelope(raw)}, default="env")
            for name in ("raw", "env"):
                value = b"data"
                self.assertEqual(
                    value, pool.decrypt(pool.encrypt(value, backend=name), backend=name)
                )
                batch = [b"", b"two"]
                encrypted = pool.encrypt_many(batch, backend=name)
                self.assertEqual(batch, pool.decrypt_many(encrypted, backend=name))
                token = asyncio.run(pool.aencrypt(value, backend=name))
                self.assertEqual(value, asyncio.run(pool.adecrypt(token, backend=name)))
                many = asyncio.run(pool.aencrypt_many(batch, backend=name))
                self.assertEqual(batch, asyncio.run(pool.adecrypt_many(many, backend=name)))

    def test_refuses_construction_before_keys_or_optional_provider(self):
        with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
            with (
                self.assertRaisesRegex(ConfigurationError, "not permitted"),
                patch("django_cryptic_fields.fernet.Fernet", side_effect=AssertionError),
            ):
                FernetBackend(Fernet.generate_key())
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                XChaCha20Poly1305Backend(b"bad")
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                _AESSubclass(bytes(32))

    def test_rechecks_preexisting_excluded_local_backends_in_all_directions(self):
        fernet = FernetBackend(Fernet.generate_key())
        backends = [fernet, _AESSubclass(bytes(32))]
        if find_spec("nacl") is not None:
            backends.append(XChaCha20Poly1305Backend(bytes(32)))
        with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
            for backend in backends:
                for method in ("encrypt", "decrypt", "aencrypt", "adecrypt"):
                    with (
                        self.subTest(method=method, backend=type(backend).__name__),
                        self.assertRaisesRegex(ConfigurationError, "not permitted"),
                    ):
                        result = getattr(backend, method)(b"private")
                        if method.startswith("a"):
                            asyncio.run(result)
        self.assertEqual(fernet.decrypt(fernet.encrypt(b"ok")), b"ok")

    def test_rejects_all_configured_routes_including_unselected_custom_and_subclass(self):
        good = AESGCMBackend(bytes(32))
        for bad in (_Custom(), _AESSubclass(bytes(32))):
            routes = {"good": good, "other": bad}
            pool = BackendRegistry(routes, default="good")
            with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    BackendRegistry(routes, default="good")
                for name in ("good", "other"):
                    for method in (
                        "encrypt",
                        "decrypt",
                        "aencrypt",
                        "adecrypt",
                        "encrypt_many",
                        "decrypt_many",
                        "aencrypt_many",
                        "adecrypt_many",
                    ):
                        with (
                            self.subTest(method=method, route=name),
                            self.assertRaisesRegex(ConfigurationError, "not permitted"),
                        ):
                            arg = [] if method.endswith("_many") else b"private"
                            result = getattr(pool, method)(arg, backend=name)
                            if method.startswith("a"):
                                asyncio.run(result)

    def test_preexisting_envelope_staged_legacy_reader_blocks_entire_graph(self):
        aes = AESGCMBackend(bytes(32))
        fernet = FernetBackend(Fernet.generate_key())
        envelope = _envelope(aes, fernet)
        good_ciphertext = envelope.encrypt(b"ok")
        pool = BackendRegistry({"env": envelope, "raw": aes}, default="raw")
        with (
            override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True),
            patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError),
            patch.object(AESGCMBackend, "decrypt", side_effect=AssertionError),
        ):
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                _envelope(aes, fernet)
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                pool.encrypt(b"private")
            for method in (
                "encrypt",
                "decrypt",
                "aencrypt",
                "adecrypt",
                "encrypt_many",
                "decrypt_many",
                "aencrypt_many",
                "adecrypt_many",
            ):
                with (
                    self.subTest(method=method),
                    self.assertRaisesRegex(ConfigurationError, "not permitted"),
                ):
                    arg = [] if method.endswith("_many") else good_ciphertext
                    result = getattr(envelope, method)(arg)
                    if method.startswith("a"):
                        asyncio.run(result)

    def test_explicit_enum_members_and_exact_containers_only(self):
        self.assertEqual(
            {member.name for member in InsecureFallbacks},
            {
                "AES_128_GCM",
                "CHACHA20_POLY1305",
                "ECDSA_P256_CERTIFICATES",
                "RSA_2048_CERTIFICATES",
                "NO_TLS_VAULT",
                "XCHACHA20_POLY1305",
                "FERNET",
            },
        )
        self.assertIsInstance(InsecureFallbacks.FERNET, Enum)
        self.assertNotIsInstance(InsecureFallbacks.FERNET, str)
        with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True):
            self.assertEqual(resolve_pqc_policy(), (True, frozenset()))
            accepted = [InsecureFallbacks.FERNET, InsecureFallbacks.AES_128_GCM]
            for container in (tuple, list, set, frozenset):
                with override_settings(DCF_ACCEPTED_INSECURE_FALLBACKS=container(accepted)):
                    self.assertEqual(resolve_pqc_policy(), (True, frozenset(accepted)))
            imposter = _Imposter()
            custom = _FallbackList(accepted)
            for invalid in (
                None,
                "FERNET",
                "fernet",
                InsecureFallbacks.FERNET,
                {"FERNET": True},
                [None],
                ["Fernet"],
                [InsecureFallbacks.FERNET.value],
                [_OtherEnum.FERNET],
                [imposter],
                custom,
                [object.__new__(InsecureFallbacks)],
                iter(accepted),
            ):
                with (
                    override_settings(DCF_ACCEPTED_INSECURE_FALLBACKS=invalid),
                    self.assertRaisesRegex(
                        ConfigurationError, "DCF_ACCEPTED_INSECURE_FALLBACKS"
                    ) as error,
                ):
                    resolve_pqc_policy()
                self.assertIsNone(error.exception.__context__)
            self.assertFalse(imposter.touched)
            self.assertFalse(custom.touched)
            with override_settings(DCF_ACCEPTED_INSECURE_FALLBACKS=accepted):
                _, snapshot = resolve_pqc_policy()
                accepted.clear()
                self.assertEqual(len(snapshot), 2)
                self.assertEqual(resolve_pqc_policy(), (True, frozenset()))

    def test_dormant_malformed_or_plaintext_transport_waiver_does_not_change_default(self):
        from django_cryptic_fields.vault import VaultProfile

        for inactive in (None, [_Imposter()], [InsecureFallbacks.NO_TLS_VAULT]):
            with override_settings(
                DCF_FORCE_NIST_PQC_GUIDANCE=False, DCF_ACCEPTED_INSECURE_FALLBACKS=inactive
            ):
                self.assertEqual(resolve_pqc_policy(), (False, frozenset()))
                self._both_directions(FernetBackend(Fernet.generate_key()))
                with self.assertRaises(ConfigurationError):
                    VaultProfile(address="http://example.invalid", token="test")

    def test_fernet_waiver_is_independent_and_only_for_exact_builtin(self):
        existing = FernetBackend(Fernet.generate_key())
        subclass = _FernetSubclass(Fernet.generate_key())
        for wrong in InsecureFallbacks:
            if wrong is InsecureFallbacks.FERNET:
                continue
            with override_settings(
                DCF_FORCE_NIST_PQC_GUIDANCE=True, DCF_ACCEPTED_INSECURE_FALLBACKS=[wrong]
            ):
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    existing.encrypt(b"denied")
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    FernetBackend(Fernet.generate_key())
        with override_settings(
            DCF_FORCE_NIST_PQC_GUIDANCE=True,
            DCF_ACCEPTED_INSECURE_FALLBACKS=[InsecureFallbacks.FERNET],
        ):
            self._both_directions(FernetBackend(Fernet.generate_key()))
            self._both_directions(existing)
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                subclass.encrypt(b"denied")
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                _FernetSubclass(Fernet.generate_key())
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                XChaCha20Poly1305Backend(bytes(32))
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                BackendRegistry({"custom": _Custom()}, default="custom")
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                _AESSubclass(bytes(32))

    @unittest.skipUnless(find_spec("nacl"), "requires the xchacha extra")
    def test_xchacha_waiver_is_independent_and_only_for_exact_builtin(self):
        existing = XChaCha20Poly1305Backend(bytes(32))
        subclass = _XChaChaSubclass(bytes(32))
        for wrong in InsecureFallbacks:
            if wrong is InsecureFallbacks.XCHACHA20_POLY1305:
                continue
            with override_settings(
                DCF_FORCE_NIST_PQC_GUIDANCE=True, DCF_ACCEPTED_INSECURE_FALLBACKS=[wrong]
            ):
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    existing.encrypt(b"denied")
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    XChaCha20Poly1305Backend(bytes(32))
        with override_settings(
            DCF_FORCE_NIST_PQC_GUIDANCE=True,
            DCF_ACCEPTED_INSECURE_FALLBACKS=[InsecureFallbacks.XCHACHA20_POLY1305],
        ):
            self._both_directions(XChaCha20Poly1305Backend(bytes(32)))
            self._both_directions(existing)
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                subclass.encrypt(b"denied")
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                _XChaChaSubclass(bytes(32))
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                FernetBackend(Fernet.generate_key())
        with (
            override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=True),
            self.assertRaisesRegex(ConfigurationError, "not permitted"),
        ):
            existing.encrypt(b"denied")

    @unittest.skipUnless(find_spec("nacl"), "requires the xchacha extra")
    def test_simultaneous_explicit_waivers_can_be_withdrawn_one_at_a_time(self):
        first = RouteIdentity(EnvelopeSuite.FERNET, "local", 1)
        second = RouteIdentity(EnvelopeSuite.XCHACHA20_POLY1305, "local", 2)
        accepted = [InsecureFallbacks.FERNET, InsecureFallbacks.XCHACHA20_POLY1305]
        with override_settings(
            DCF_FORCE_NIST_PQC_GUIDANCE=True, DCF_ACCEPTED_INSECURE_FALLBACKS=accepted
        ):
            fernet = FernetBackend(Fernet.generate_key())
            xchacha = XChaCha20Poly1305Backend(bytes(32))
            routes = {first: "old", second: "current"}
            backends = {"old": fernet, "current": xchacha}
            envelope = EnvelopeBackend(
                keyring=KeyringSnapshot(active=second, routes=routes),
                backends=backends,
                policy_id="profile",
                purpose="notice",
            )
            previous_writer = EnvelopeBackend(
                keyring=KeyringSnapshot(active=first, routes=routes),
                backends=backends,
                policy_id="profile",
                purpose="notice",
            )
            self.assertEqual(envelope.decrypt(previous_writer.encrypt(b"old")), b"old")
            self._both_directions(envelope)
            token = envelope.encrypt(b"current")
            accepted.remove(InsecureFallbacks.FERNET)
            self._both_directions(xchacha)
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                envelope.decrypt(token)
            accepted.clear()
            accepted.append(InsecureFallbacks.FERNET)
            self._both_directions(fernet)
            with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                xchacha.encrypt(b"denied")

    def test_withdrawing_waiver_blocks_preexisting_inactive_envelope_route_and_registry(self):
        aes = AESGCMBackend(bytes(32))
        fernet = FernetBackend(Fernet.generate_key())
        accepted = [InsecureFallbacks.FERNET]
        with override_settings(
            DCF_FORCE_NIST_PQC_GUIDANCE=True, DCF_ACCEPTED_INSECURE_FALLBACKS=accepted
        ):
            active = RouteIdentity(EnvelopeSuite.FERNET, "local", 1)
            legacy_writer = EnvelopeBackend(
                keyring=KeyringSnapshot(active=active, routes={active: "old"}),
                backends={"old": fernet},
                policy_id="profile",
                purpose="notice",
            )
            old_token = legacy_writer.encrypt(b"preserved")
            envelope = _envelope(aes, fernet)
            pool = BackendRegistry({"env": envelope, "raw": aes, "fernet": fernet}, default="raw")
            self.assertEqual(envelope.decrypt(old_token), b"preserved")
            self._both_directions(pool, backend="env")
            self._both_directions(pool, backend="fernet")
            own_token = fernet.encrypt(b"direct")
            accepted.clear()
            for backend, kwargs, token in (
                (pool, {"backend": "raw"}, old_token),
                (envelope, {}, old_token),
                (fernet, {}, own_token),
            ):
                for method in (
                    "encrypt",
                    "decrypt",
                    "aencrypt",
                    "adecrypt",
                    "encrypt_many",
                    "decrypt_many",
                    "aencrypt_many",
                    "adecrypt_many",
                ):
                    if not hasattr(backend, method):
                        continue
                    arg = [] if method.endswith("_many") else token
                    with (
                        self.subTest(backend=type(backend).__name__, method=method),
                        self.assertRaisesRegex(ConfigurationError, "not permitted"),
                    ):
                        result = getattr(backend, method)(arg, **kwargs)
                        if method.startswith("a"):
                            asyncio.run(result)
        self.assertEqual(envelope.decrypt(old_token), b"preserved")
        self.assertEqual(fernet.decrypt(own_token), b"direct")


class LazySettingsTests(unittest.TestCase):
    def _child(self, source: str, module: str | None = None, extra: tuple[str, ...] = ()):
        env = os.environ.copy()
        env.pop("DJANGO_SETTINGS_MODULE", None)
        if module is not None:
            env["DJANGO_SETTINGS_MODULE"] = module
        subprocess.run(
            [sys.executable, "-I", "-c", textwrap.dedent(source), *extra], check=True, env=env
        )

    def test_standalone_import_and_default_getter_load_no_optional_integrations(self):
        self._child("""
            import sys
            from django_cryptic_fields import AESGCMBackend, BackendRegistry
            cipher = AESGCMBackend(bytes(32))
            pool = BackendRegistry({"x": cipher}, default="x")
            assert pool.decrypt(pool.encrypt(b"")) == b""
            assert not {"django", "nacl", "hvac", "django_cryptic_fields.vault"} & sys.modules.keys()
        """)

    def test_flag_is_loaded_lazily_from_real_django_settings_module(self):
        with tempfile.TemporaryDirectory() as work:
            Path(work, "example.py").write_text("DCF_FORCE_NIST_PQC_GUIDANCE = True\n")
            self._child(
                """
                import sys
                sys.path.insert(0, sys.argv[1])
                from django_cryptic_fields import ConfigurationError, XChaCha20Poly1305Backend
                assert "django" not in sys.modules
                try:
                    XChaCha20Poly1305Backend(bytes(32))
                except ConfigurationError as exc:
                    assert "not permitted" in str(exc)
                else:
                    raise AssertionError("Lazy flag bypassed")
                assert not {"nacl", "hvac"} & sys.modules.keys()
                """,
                "example",
                (work,),
            )

    def test_import_of_public_enum_inside_settings_is_safe_and_lazy(self):
        with tempfile.TemporaryDirectory() as work:
            Path(work, "example.py").write_text(
                "import django_cryptic_fields\n"
                "DCF_FORCE_NIST_PQC_GUIDANCE = True\n"
                "DCF_ACCEPTED_INSECURE_FALLBACKS = (django_cryptic_fields.InsecureFallbacks.FERNET,)\n"
            )
            self._child(
                """
                import sys
                sys.path.insert(0,sys.argv[1])
                from django_cryptic_fields import FernetBackend, InsecureFallbacks
                from django_cryptic_fields._pqc_policy import resolve_pqc_policy
                assert "django" not in sys.modules
                assert resolve_pqc_policy() == (True, frozenset({InsecureFallbacks.FERNET}))
                from cryptography.fernet import Fernet
                backend = FernetBackend(Fernet.generate_key())
                assert backend.decrypt(backend.encrypt(b"ok")) == b"ok"
                """,
                "example",
                (work,),
            )

    def test_preimported_settings_require_django_to_finish_initialization(self):
        self._child(
            """
            import sys
            from types import ModuleType
            module = ModuleType("preimported")
            sys.modules["preimported"] = module
            module.DCF_FORCE_NIST_PQC_GUIDANCE = True
            from django.conf import settings
            from django_cryptic_fields import ConfigurationError
            from django_cryptic_fields._pqc_policy import force_nist_pqc_guidance, resolve_pqc_policy
            assert not settings.configured
            try:
                force_nist_pqc_guidance()
            except ConfigurationError as exc:
                assert "after Django settings have loaded" in str(exc)
            else:
                raise AssertionError("Trusted a module without configured settings")
            assert not settings.configured
            assert settings.DCF_FORCE_NIST_PQC_GUIDANCE is True
            assert force_nist_pqc_guidance() is True
            """,
            "preimported",
        )

    def test_unreadable_or_partially_loaded_django_settings_do_not_disable_policy(self):
        with tempfile.TemporaryDirectory() as work:
            for body in (
                "raise AttributeError('secret-marker')",
                (
                    "from django_cryptic_fields import AESGCMBackend\n"
                    "backend = AESGCMBackend(bytes(32))\nDCF_FORCE_NIST_PQC_GUIDANCE = True\n"
                ),
            ):
                Path(work, "broken.py").write_text(body)
                self._child(
                    """
                    import sys
                    sys.path.insert(0, sys.argv[1])
                    from django_cryptic_fields import ConfigurationError, FernetBackend
                    try:
                        FernetBackend(b"no")
                    except ConfigurationError as exc:
                        assert "readable boolean" in str(exc)
                        assert exc.__context__ is None and exc.__cause__ is None
                    else:
                        raise AssertionError("Misconfiguration silently accepted")
                    """,
                    "broken",
                    (work,),
                )
