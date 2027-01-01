import base64
import unittest

from cryptography.fernet import Fernet

from django_cryptic_fields import ConfigurationError, FernetBackend, InvalidCiphertextError


class FernetBackendTests(unittest.TestCase):
    def setUp(self):
        self.key = Fernet.generate_key()
        self.adapter = FernetBackend(self.key)
        self.library = Fernet(self.key)

    def test_interoperates_with_standard_fernet_in_both_directions(self):
        message = b"\xff\0operator-fixture"
        self.assertEqual(self.library.decrypt(self.adapter.encrypt(message)), message)
        self.assertEqual(self.adapter.decrypt(self.library.encrypt(message)), message)
        cfg_text = FernetBackend(self.key.decode("ascii"))
        self.assertEqual(cfg_text.decrypt(self.adapter.encrypt(message)), message)

    def test_empty_plaintext_is_encrypted_and_not_a_sentinel(self):
        token = self.adapter.encrypt(b"")
        self.assertNotEqual(token, b"")
        self.assertEqual(self.adapter.decrypt(token), b"")

    def test_prefix_like_plaintext_is_never_passed_through(self):
        for message in (b"fernet:fake", b"vault:v9:fake"):
            token = self.adapter.encrypt(message)
            self.assertNotEqual(token, message)
            self.assertEqual(self.adapter.decrypt(token), message)

    def test_independent_encryptions_are_not_identical(self):
        self.assertNotEqual(self.adapter.encrypt(b"same"), self.adapter.encrypt(b"same"))

    def test_tampered_wrong_key_and_malformed_inputs_are_rejected(self):
        token = self.adapter.encrypt(b"fixture")
        changed = bytearray(base64.urlsafe_b64decode(token))
        changed[-1] ^= 1
        wrong_key_token = Fernet(Fernet.generate_key()).encrypt(b"fixture")
        for value in (
            base64.urlsafe_b64encode(changed),
            wrong_key_token,
            token[:5] + b"\n" + token[5:],
            b"fernet:private-input",
            b"",
        ):
            with self.subTest(size=len(value)):
                with self.assertRaisesRegex(
                    InvalidCiphertextError, r"^Invalid Fernet ciphertext\.$"
                ) as error:
                    self.adapter.decrypt(value)
                self.assertIsNone(error.exception.__context__)

    def test_bad_configuration_returns_fixed_error_without_key_material(self):
        for key in ("credential-like-fixture", "k" * 43 + "я", self.key + b"\n", b"", None):
            with self.subTest(type=type(key)):
                with self.assertRaisesRegex(
                    ConfigurationError, r"^Invalid Fernet key configuration\.$"
                ) as error:
                    FernetBackend(key)  # ty: ignore[invalid-argument-type]
                self.assertIsNone(error.exception.__context__)

    def test_only_actual_key_types_are_admitted_without_subclass_callbacks(self):
        class BytesKey(bytes):
            @property
            def __class__(self):
                raise AssertionError("Do not inspect a bytes subclass's __class__")

            def __len__(self):
                raise AssertionError("Do not invoke subclass length")

            def __bytes__(self):
                raise AssertionError("Do not invoke subclass conversion")

        class TextKey(str):
            @property
            def __class__(self):
                raise AssertionError("Do not inspect a str subclass's __class__")

            def __len__(self):
                raise AssertionError("Do not invoke subclass length")

            def encode(self, *args, **kwargs):
                raise AssertionError("Do not invoke subclass encoding")

        class InvalidKey:
            @property
            def __class__(self):
                raise AssertionError("Do not invoke proxy class access")

        for key in (BytesKey(self.key), TextKey(self.key.decode("ascii"))):
            with self.subTest(key_type=type(key)):
                backend = FernetBackend(key)
                self.assertEqual(backend.decrypt(self.library.encrypt(b"fixture")), b"fixture")
        with self.assertRaises(ConfigurationError) as failed:
            FernetBackend(InvalidKey())  # ty: ignore[invalid-argument-type]
        self.assertIsNone(failed.exception.__context__)

    def test_direct_adapter_api_rejects_text(self):
        with self.assertRaisesRegex(TypeError, "^Plaintext must be bytes.$"):
            self.adapter.encrypt("not-bytes")  # ty: ignore[invalid-argument-type]
        with self.assertRaisesRegex(TypeError, "^Ciphertext must be bytes.$"):
            self.adapter.decrypt("not-bytes")  # ty: ignore[invalid-argument-type]


if __name__ == "__main__":
    unittest.main()
