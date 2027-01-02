"""Compiler seam contracts with real DCF codecs and no PostgreSQL dependency."""

from __future__ import annotations

import unittest
from array import array
from base64 import urlsafe_b64encode
from contextlib import ExitStack
from unittest.mock import patch

from django import conf
from django.db.backends.sqlite3.base import DatabaseWrapper
from django.db.models import JSONField
from django.db.models.expressions import Col
from django.test import override_settings
from django.utils.functional import empty

from django_cryptic_fields import (
    AESGCMBackend,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    EncryptedJSONField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    InvalidCiphertextError,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
)
from django_cryptic_fields.db.backends.postgresql.compiler import (
    SQLCompiler,
    _read_chunks,
)
from django_cryptic_fields.fields import _FieldWrite


class OrmBatchBoundaries(unittest.TestCase):
    def setUp(self):
        restore = patch.object(conf.settings, "_wrapped", empty)
        restore.start()
        self.addCleanup(restore.stop)
        conf.settings.configure(USE_I18N=False)
        # Exercise the native protocol on the exact approved AES class, but
        # run real scalar crypto inside the test-only pair. Production AES
        # does not advertise native batches and must keep the fast path.
        self.native_pair = ExitStack()
        self.addCleanup(self.native_pair.close)
        self.native_pair.enter_context(
            patch.object(
                AESGCMBackend,
                "encrypt_many",
                lambda backend, values: [backend.encrypt(value) for value in values],
                create=True,
            )
        )
        self.native_pair.enter_context(
            patch.object(
                AESGCMBackend,
                "decrypt_many",
                lambda backend, values: [backend.decrypt(value) for value in values],
                create=True,
            )
        )
        self.connection = DatabaseWrapper({})
        self.field = EncryptedTextField(policy="test", purpose="document")
        self.col = Col("table", self.field)
        self.reader = SQLCompiler(None, self.connection, "fixture")
        self.reader.select = [(self.col, None, None)]
        self.reader.col_count = 1

    def envelope(self, *, limits=None):
        route = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
        return EnvelopeBackend(
            policy_id="test",
            purpose="document",
            keyring=KeyringSnapshot(active=route, routes={route: "default"}),
            backends={"default": AESGCMBackend(bytes(32))},
            limits=EnvelopeLimits() if limits is None else limits,
        )

    def stored(self, envelope, value):
        return envelope.encrypt(b"DCF-field:text\x01" + value)

    def test_no_native_pair_skips_batch_planning_and_stays_scalar(self):
        self.native_pair.close()
        envelope = self.envelope()
        token = self.stored(envelope, b"secret")
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "_batch_item_cost", side_effect=AssertionError("plan")),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=AssertionError("batch")),
        ):
            results = self.reader.results_iter([[(token,), (memoryview(token),)]])
            self.assertEqual(list(results), [["secret"], ["secret"]])

    def test_native_group_failure_releases_no_rows_and_never_replays_scalar(self):
        envelope = self.envelope()
        tokens = [self.stored(envelope, value) for value in (b"first", b"second")]
        error = BatchOperationError((1,), reason=BatchFailureReason.RETRYABLE_TRANSPORT)
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=error) as many,
            patch.object(EnvelopeBackend, "decrypt", side_effect=AssertionError("scalar replay")),
        ):
            stream = self.reader.results_iter([[(token,) for token in tokens]])
            with self.assertRaises(RetryableTransportError) as caught:
                next(stream)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        many.assert_called_once()

    def test_primary_batch_error_survives_cursor_close_failure(self):
        envelope = self.envelope()
        token = self.stored(envelope, b"secret")
        closed = []

        def cursor():
            try:
                yield [(token,), (token,)]
            finally:
                closed.append(True)
                raise OSError("synthetic private cursor diagnostics")

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(
                EnvelopeBackend,
                "decrypt_many",
                side_effect=BatchOperationError(
                    (1,), reason=BatchFailureReason.RETRYABLE_TRANSPORT
                ),
            ) as many,
            patch.object(EnvelopeBackend, "decrypt", side_effect=AssertionError("scalar replay")),
        ):
            stream = self.reader.results_iter(cursor())
            with self.assertRaises(RetryableTransportError) as caught:
                next(stream)
        self.assertEqual(closed, [True])
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("private cursor", str(caught.exception))
        many.assert_called_once()

    def test_cursor_close_failure_without_primary_is_not_silenced(self):
        envelope = self.envelope()
        token = self.stored(envelope, b"secret")
        closed = []

        def cursor():
            try:
                yield [(token,), (token,)]
            finally:
                closed.append(True)
                raise OSError("fixture cursor close failure")

        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope):
            for early in (True, False):
                with self.subTest(early=early):
                    closed.clear()
                    stream = self.reader.results_iter(cursor())
                    self.assertEqual(next(stream), ["secret"])
                    with self.assertRaises(OSError):
                        if early:
                            stream.close()
                        else:
                            list(stream)
                    self.assertEqual(closed, [True])

    def test_invalid_authenticated_data_keeps_field_error(self):
        envelope = self.envelope()
        first = self.stored(envelope, b"good")
        invalid = first[:-1] + bytes([first[-1] ^ 1])
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope):
            stream = self.reader.results_iter([[(first,), (invalid,)]])
            with self.assertRaises(InvalidCiphertextError):
                next(stream)

    def test_strict_policy_refuses_inactive_noncompliant_route_before_batch(self):
        aes = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
        fernet = RouteIdentity(EnvelopeSuite.FERNET, "retired", 1)
        envelope = EnvelopeBackend(
            policy_id="test",
            purpose="document",
            keyring=KeyringSnapshot(active=aes, routes={aes: "new", fernet: "old"}),
            backends={
                "new": AESGCMBackend(bytes(32)),
                "old": FernetBackend(urlsafe_b64encode(b"f" * 32)),
            },
        )
        with (
            override_settings(
                DCF_FORCE_NIST_PQC_GUIDANCE=True,
                DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope,
            ),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=AssertionError("batch")),
            patch.object(EnvelopeBackend, "decrypt", side_effect=AssertionError("scalar")),
        ):
            stream = self.reader.results_iter([[(b"malformed",), (b"other-malformed",)]])
            with self.assertRaises(ConfigurationError):
                next(stream)

    def test_resolves_once_for_direct_group_with_uncached_equivalent_resolver(self):
        token = self.stored(self.envelope(), b"payload")
        calls = []

        def resolver(policy, purpose):
            calls.append((policy, purpose))
            return self.envelope()

        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=resolver):
            rows = self.reader.results_iter([[(token,), (token,)]])
            self.assertEqual(list(rows), [["payload"], ["payload"]])
        self.assertEqual(calls, [("test", "document")])

    def test_precomputed_fetch_boundary_without_pulling_second_row(self):
        envelope = self.envelope()
        cipher = self.stored(envelope, b"x")
        events = []

        def upstream():
            try:
                for n in range(3):
                    events.append(n)
                    yield [(cipher,)]
            finally:
                events.append("closed")

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=AssertionError("batch")),
            patch.object(self.reader, "get_converters", wraps=self.reader.get_converters) as plan,
        ):
            # ModelIterable passes fetchmany's one-row batches, but omits
            # chunk_size when handing them to results_iter.
            stream = self.reader.results_iter(upstream())
            self.assertEqual(next(stream), ["x"])
            self.assertEqual(events, [0])
            stream.close()
        self.assertEqual(events, [0, "closed"])
        plan.assert_called_once()

    def test_read_budget_uses_memoryview_nbytes_not_element_count(self):
        data = memoryview(array("I", [1, 2]))
        assert data.nbytes > len(data)
        with patch("django_cryptic_fields.db.backends.postgresql.compiler._MAX_BYTES", data.nbytes):
            chunks = list(_read_chunks([(b"a",), (data,), (b"b",)], {0: self.field}, 10))
        self.assertEqual(chunks, [[[b"a"]], [[data]], [[b"b"]]])

    def test_scalar_valid_token_larger_than_aggregate_limit_stays_readable(self):
        envelope = self.envelope(limits=EnvelopeLimits(max_batch_bytes=1))
        token = self.stored(envelope, b"payload")
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=AssertionError("batch")),
        ):
            rows = self.reader.results_iter([[(memoryview(token),), (token,)]])
            self.assertEqual(list(rows), [["payload"], ["payload"]])

    def test_small_aggregate_budget_splits_on_real_token_size(self):
        envelope = self.envelope()
        token = self.stored(envelope, b"small")
        envelope = self.envelope(limits=EnvelopeLimits(max_batch_bytes=2 * len(token)))
        batch_sizes = []
        original = EnvelopeBackend.decrypt_many

        def traced(adapter, values):
            batch_sizes.append(len(values))
            return original(adapter, values)

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "decrypt_many", traced),
        ):
            results = self.reader.results_iter([[(memoryview(token),)] * 5])
            self.assertEqual(list(results), [["small"]] * 5)
        self.assertEqual(batch_sizes, [2, 2])

    def test_unknown_converter_keeps_original_row_wise_order(self):
        envelope = self.envelope()
        token = self.stored(envelope, b"secret")
        events = []

        def foreign(value, expression, connection):
            events.append(value)
            return value

        expected = EnvelopeBackend.decrypt

        def decrypt(adapter, ciphertext):
            events.append("decrypt")
            return expected(adapter, ciphertext)

        converters = {0: ([self.field.from_db_value], self.col), 1: ([foreign], object())}
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope),
            patch.object(EnvelopeBackend, "decrypt", decrypt),
            patch.object(EnvelopeBackend, "decrypt_many", side_effect=AssertionError("batch")),
            patch.object(self.reader, "get_converters", return_value=converters),
        ):
            data = self.reader.results_iter([[(token, "first"), (token, "second")]])
            self.assertEqual(list(data), [["secret", "first"], ["secret", "second"]])
        self.assertEqual(events, ["decrypt", "first", "decrypt", "second"])

    def test_duplicate_json_positions_are_separate_values_in_stock_mixed_projection(self):
        field = EncryptedJSONField(policy="test", purpose="document")
        ordinary = JSONField()
        expression = Col("table", field)
        plain_col = Col("table", ordinary)
        envelope = self.envelope()
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda *_: envelope):
            token = field.get_db_prep_save(_FieldWrite(field, {"list": [1]}), self.connection)
            self.reader.select = [
                (column, None, None) for column in (expression, plain_col, expression)
            ]
            self.reader.col_count = 3
            calls = []
            original = EnvelopeBackend.decrypt_many

            def traced(adapter, values):
                calls.append(len(values))
                return original(adapter, values)

            with patch.object(EnvelopeBackend, "decrypt_many", traced):
                rows = list(self.reader.results_iter([[(token, '{"a": 2}', token)] * 2]))
        self.assertEqual(calls, [4])
        self.assertEqual(rows[1], [{"list": [1]}, {"a": 2}, {"list": [1]}])
        rows[0][0]["list"].append(3)
        self.assertEqual(rows[0][2], {"list": [1]})
        self.assertEqual(rows[1][0], {"list": [1]})
