import subprocess
import sys
import unittest

from cryptography.fernet import Fernet

from django_cryptic_fields import BackendRegistry, ConfigurationError, InvalidCiphertextError


class SpyBackend:
    def __init__(self, cipher):
        self.cipher = cipher
        self.decryption_attempts = 0

    def encrypt(self, plaintext):
        return self.cipher.encrypt(plaintext)

    def decrypt(self, ciphertext):
        self.decryption_attempts += 1
        return self.cipher.decrypt(ciphertext)


def backend():
    return SpyBackend(Fernet(Fernet.generate_key()))


class BackendRegistryTests(unittest.TestCase):
    def test_explicit_and_default_routes_round_trip(self):
        main, independent = backend(), backend()
        registry = BackendRegistry({"main": main, "independent": independent}, default="main")
        for sample in (b"", b"\0\xff", b"fernet:looks-like-a-ciphertext"):
            self.assertEqual(registry.decrypt(registry.encrypt(sample)), sample)
            token = registry.encrypt(sample, backend="independent")
            self.assertEqual(registry.decrypt(token, backend="independent"), sample)
        self.assertEqual(main.decryption_attempts, 3)
        self.assertEqual(independent.decryption_attempts, 3)

    def test_registry_does_not_follow_later_mapping_mutations(self):
        original = backend()
        configs = {"main": original}
        registry = BackendRegistry(configs, default="main")
        configs["main"] = backend()
        self.assertEqual(original.decrypt(registry.encrypt(b"sample")), b"sample")

    def test_no_fallback_to_another_backend_after_rejected_ciphertext(self):
        from django_cryptic_fields import FernetBackend

        primary = SpyBackend(FernetBackend(Fernet.generate_key()))
        other = SpyBackend(FernetBackend(Fernet.generate_key()))
        registry = BackendRegistry({"primary": primary, "other": other}, default="primary")
        other_token = registry.encrypt(b"fixture", backend="other")
        with self.assertRaises(InvalidCiphertextError):
            registry.decrypt(other_token)
        self.assertEqual(primary.decryption_attempts, 1)
        self.assertEqual(other.decryption_attempts, 0)
        self.assertEqual(registry.decrypt(other_token, backend="other"), b"fixture")

    def test_bad_configuration_does_not_echo_values(self):
        with self.assertRaisesRegex(ConfigurationError, "^Invalid backend name"):
            BackendRegistry({"untrusted value": backend()}, default="untrusted value")
        with self.assertRaisesRegex(ConfigurationError, "^The default backend"):
            BackendRegistry({"primary": backend()}, default="missing")
        with self.assertRaisesRegex(ConfigurationError, "^Every backend"):
            BackendRegistry({"primary": object()}, default="primary")  # ty: ignore[invalid-argument-type]
        registry = BackendRegistry({"primary": backend()}, default="primary")
        with self.assertRaisesRegex(
            ConfigurationError, "^The requested backend is not configured.$"
        ):
            registry.decrypt(b"private-input", backend="not-configured")

    def test_only_bytes_are_accepted_by_core(self):
        registry = BackendRegistry({"primary": backend()}, default="primary")
        for value in (None, "sensitive-str", bytearray(b"secret"), memoryview(b"secret")):
            with self.subTest(type=type(value)), self.assertRaises(TypeError):
                registry.encrypt(value)  # ty: ignore[invalid-argument-type]
            with self.subTest(type=type(value)), self.assertRaises(TypeError):
                registry.decrypt(value)  # ty: ignore[invalid-argument-type]

    def test_plain_import_needs_no_optional_integration_or_django_settings(self):
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import sys; import django_cryptic_fields;"
                    "assert not set(('django', 'celery', 'hvac')).intersection(sys.modules)"
                ),
            ],
            check=True,
        )


if __name__ == "__main__":
    unittest.main()
