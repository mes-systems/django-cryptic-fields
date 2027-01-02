"""Authenticated codec and exception boundaries not covered by the ORM tests."""

import unittest
from unittest.mock import patch

from django import forms
from django.core.exceptions import ValidationError
from django.db.backends.sqlite3.base import DatabaseWrapper
from django.test import override_settings
from django.utils.functional import empty

from django_cryptic_fields import (
    AESGCMBackend,
    ConfigurationError,
    EncryptedCharField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeSuite,
    InvalidCiphertextError,
    KeyringSnapshot,
    RouteIdentity,
)


class EncryptedFieldBoundaryTests(unittest.TestCase):
    def setUp(self):
        from django.conf import settings

        # Like the policy suite, configure settings only for this test case.
        restore = patch.object(settings, "_wrapped", empty)
        restore.start()
        self.addCleanup(restore.stop)
        settings.configure(USE_I18N=False)
        self.connection = DatabaseWrapper({})
        self.field = EncryptedTextField(policy="sample", purpose="document")
        key = RouteIdentity(EnvelopeSuite.AES_256_GCM, "test", 1)
        self.envelope = EnvelopeBackend(
            policy_id="sample",
            purpose="document",
            keyring=KeyringSnapshot(active=key, routes={key: "writer"}),
            backends={"writer": AESGCMBackend(bytes(32))},
        )

    def test_authenticated_text_rejects_unknown_codec_and_invalid_utf8(self):
        # Build independent frames through the public envelope API. Auth
        # succeeds; only the field can check its frozen inner codec version.
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: self.envelope):
            valid = self.envelope.encrypt(b"DCF-field:text\x01" + "Привет".encode())
            self.assertEqual(self.field.from_db_value(valid, None, self.connection), "Привет")
            for malformed in (b"DCF-field:text\x02value", b"DCF-field:text\x01secret\xff"):
                ciphertext = self.envelope.encrypt(malformed)
                with self.assertRaises(InvalidCiphertextError) as error:
                    self.field.from_db_value(ciphertext, None, self.connection)
                self.assertIsNone(error.exception.__context__)
                self.assertIsNone(error.exception.__cause__)
                self.assertNotIn("secret", str(error.exception))

    def test_resolver_error_is_sanitized_without_hiding_configuration_failure(self):
        ciphertext = self.envelope.encrypt(b"DCF-field:text\x01safe")

        def unavailable(*_):
            raise RuntimeError("sensitive resolver context")

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=unavailable),
            self.assertRaises(ConfigurationError) as error,
        ):
            self.field.from_db_value(ciphertext, None, self.connection)
        self.assertIsNone(error.exception.__context__)
        self.assertIsNone(error.exception.__cause__)
        self.assertNotIn("sensitive resolver context", str(error.exception))

    def test_default_form_validation_does_not_retain_rejected_plaintext(self):
        for field_class, widget in (
            (EncryptedCharField, forms.TextInput),
            (EncryptedTextField, forms.Textarea),
        ):
            with self.subTest(field=field_class.__name__):
                form = field_class(
                    policy="sample", purpose="document", max_length=8, verbose_name="Secret"
                ).formfield(min_length=2)
                self.assertIsInstance(form.widget, widget)
                self.assertEqual(form.clean(" 🌍 "), " 🌍 ")
                assert isinstance(form.widget, forms.Widget)
                self.assertEqual(form.widget.attrs["maxlength"], "8")
                for rejected, code, lengths in (
                    ("synthetic-secret", "max_length", (8, 16)),
                    ("🌍", "min_length", (2, 1)),
                    ("abc\x00xyz", "null_characters_not_allowed", None),
                ):
                    # Exception.params, .args and nested errors are consumed by
                    # error reporters, even when Django's rendered message is safe.
                    with self.subTest(code=code):
                        with self.assertRaises(ValidationError) as caught:
                            form.clean(rejected)
                        error = caught.exception
                        self.assertIsNone(error.__context__)
                        self.assertIsNone(error.__cause__)
                        self.assertEqual(len(error.error_list), 1)
                        inner = error.error_list[0]
                        self.assertEqual(inner.code, code)
                        params = inner.params or {}
                        self.assertNotEqual(params.get("value"), rejected)
                        self.assertNotIn(repr(rejected), repr(inner.args))
                        self.assertIsNone(inner.__context__)
                        self.assertIsNone(inner.__cause__)
                        if lengths:
                            self.assertEqual((params["limit_value"], params["show_value"]), lengths)
                        self.assertNotIn(rejected, str(error))
