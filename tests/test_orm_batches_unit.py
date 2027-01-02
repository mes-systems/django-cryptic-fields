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
    BackendUnavailableError,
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
from django_cryptic_fields.db._field_batches import insert_target, prepare_insert_value
from django_cryptic_fields.db.backends.postgresql.compiler import (
    SQLCompiler,
    SQLInsertCompiler,
    _DeferredWrite,
    _read_chunks,
    _WriteBinding,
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

    def envelope(
        self, *, limits=None, purpose="document", backend=None, route=None, alias="default"
    ):
        route = route or RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
        return EnvelopeBackend(
            policy_id="test",
            purpose=purpose,
            keyring=KeyringSnapshot(active=route, routes={route: alias}),
            backends={alias: backend if backend is not None else AESGCMBackend(bytes(32))},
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

    def cross_fields(self, *, other_backend=None, other_route=None, other_limits=None):
        provider = AESGCMBackend(bytes(32))
        other = EncryptedTextField(policy="test", purpose="other", null=True)
        adapters = {
            "document": self.envelope(backend=provider),
            "other": self.envelope(
                backend=provider if other_backend is None else other_backend,
                route=other_route,
                limits=other_limits,
                purpose="other",
                alias="different",
            ),
        }
        self.reader.select = [(column, None, None) for column in (self.col, Col("table", other))]
        self.reader.col_count = 2
        return other, adapters

    def test_one_row_shares_provider_with_distinct_alias_and_purpose(self):
        _, adapters = self.cross_fields()
        first = self.stored(adapters["document"], b"first")
        second = self.stored(adapters["other"], b"second")
        events = []

        def fetches():
            for i in range(2):
                events.append(("fetch", i))
                yield [(first, second)]

        def decrypt(provider, values):
            events.append(("native", len(values)))
            return [provider.decrypt(value) for value in values]

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(AESGCMBackend, "decrypt_many", decrypt),
        ):
            rows = self.reader.results_iter(fetches(), chunk_size=1)
            self.assertEqual(next(rows), ["first", "second"])
            self.assertEqual(events, [("fetch", 0), ("native", 2)])
            self.assertEqual(list(rows), [["first", "second"]])
            self.assertEqual(events, [("fetch", 0), ("native", 2), ("fetch", 1), ("native", 2)])

    def test_distinct_routes_or_backend_instances_do_not_share_dispatch(self):
        for options in (
            {"other_backend": AESGCMBackend(bytes(32))},
            {"other_route": RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)},
        ):
            with self.subTest(options=tuple(options)):
                _, adapters = self.cross_fields(**options)
                data = [tuple(self.stored(adapter, b"value") for adapter in adapters.values())]
                with (
                    override_settings(
                        DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose, choices=adapters: choices[
                            purpose
                        ]
                    ),
                    patch.object(
                        AESGCMBackend, "decrypt_many", side_effect=AssertionError("batch")
                    ),
                ):
                    self.assertEqual(list(self.reader.results_iter([data])), [["value", "value"]])

    def test_cross_field_malformed_input_is_refused_before_any_native_dispatch(self):
        _, adapters = self.cross_fields()
        token = self.stored(adapters["document"], b"first")
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(
                AESGCMBackend, "decrypt_many", side_effect=AssertionError("batch")
            ) as many,
            patch.object(AESGCMBackend, "decrypt", side_effect=AssertionError("scalar")),
        ):
            with self.assertRaises(InvalidCiphertextError):
                next(self.reader.results_iter([[(token, b"invalid")]]))
            many.assert_not_called()

    def test_cross_field_swapped_native_plaintexts_or_short_results_fail_closed(self):
        _, adapters = self.cross_fields()
        tokens = [tuple(self.stored(adapter, b"value") for adapter in adapters.values())]
        original = AESGCMBackend.decrypt
        for length, error in ((2, InvalidCiphertextError), (1, BackendUnavailableError)):
            count = 0

            def bad_result(provider, values, n=length):
                nonlocal count
                count += 1
                return [original(provider, value) for value in reversed(values)][:n]

            with (
                self.subTest(length=length),
                override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
                patch.object(AESGCMBackend, "decrypt_many", bad_result),
                patch.object(AESGCMBackend, "decrypt", side_effect=AssertionError("retry")),
            ):
                with self.assertRaises(error):
                    next(self.reader.results_iter([tokens]))
                self.assertEqual(count, 1)

    def test_tighter_sibling_budgets_leave_the_other_field_batch_intact(self):
        for limits, expected_native, expected_scalar in (
            (EnvelopeLimits(max_batch_items=1), [4], 4),
            (EnvelopeLimits(max_batch_bytes=1), [4], 4),
            (EnvelopeLimits(max_batch_items=2), [4, 2, 2], 0),
        ):
            with self.subTest(limits=limits):
                _, adapters = self.cross_fields(other_limits=limits)
                row = tuple(self.stored(adapter, b"one") for adapter in adapters.values())
                calls = []
                scalar = []
                original = AESGCMBackend.decrypt

                def decrypt(provider, token, observed=scalar, actual=original):
                    observed.append(1)
                    return actual(provider, token)

                def decrypt_many(provider, tokens, observed=calls, actual=original):
                    observed.append(len(tokens))
                    return [actual(provider, token) for token in tokens]

                with (
                    override_settings(
                        DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose, choices=adapters: choices[
                            purpose
                        ]
                    ),
                    patch.object(AESGCMBackend, "decrypt", decrypt),
                    patch.object(AESGCMBackend, "decrypt_many", decrypt_many),
                ):
                    self.assertEqual(
                        list(self.reader.results_iter([[row] * 4])), [["one", "one"]] * 4
                    )
                self.assertEqual(calls, expected_native)
                self.assertEqual(len(scalar), expected_scalar)

    def test_scalar_valid_oversized_sibling_does_not_fragment_another_batch(self):
        provider = AESGCMBackend(bytes(32))
        limits = EnvelopeLimits(max_batch_bytes=1024)
        other = EncryptedTextField(policy="test", purpose="other")
        adapters = {
            "document": self.envelope(backend=provider, limits=limits),
            "other": self.envelope(backend=provider, limits=limits, purpose="other"),
        }
        assert self.reader.select is not None
        self.reader.select.append((Col("table", other), None, None))
        self.reader.col_count = 2
        large, small = b"x" * 1200, b"y"
        row = (self.stored(adapters["document"], large), self.stored(adapters["other"], small))
        original = AESGCMBackend.decrypt
        calls = []
        scalar = []

        def decrypt(provider, token):
            scalar.append(1)
            return original(provider, token)

        def decrypt_many(provider, tokens):
            calls.append(len(tokens))
            return [original(provider, token) for token in tokens]

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(AESGCMBackend, "decrypt", decrypt),
            patch.object(AESGCMBackend, "decrypt_many", decrypt_many),
        ):
            self.assertEqual(
                list(self.reader.results_iter([[row] * 8])), [[large.decode(), small.decode()]] * 8
            )
        self.assertEqual(calls, [8])
        self.assertEqual(len(scalar), 8)

    def test_insert_cross_group_does_not_span_field_binding_boundaries(self):
        other, adapters = self.cross_fields()
        first = adapters["document"]
        target = insert_target(first)
        assert target is not None
        newer = _WriteBinding(first, target)
        older = _WriteBinding(first, target)
        side = _WriteBinding(adapters["other"], target)

        def marker(field, binding, value):
            prepared = prepare_insert_value(
                field, value, _FieldWrite(field, value), binding.envelope
            )
            return _DeferredWrite(field, binding, prepared)

        rows = [
            [marker(self.field, older, "snapshot-A-only"), marker(other, side, "old side")],
            [marker(self.field, newer, "snapshot-B-only"), marker(other, side, "new side")],
        ]
        calls = []

        def encrypt(provider, values):
            calls.append(tuple(values))
            return [provider.encrypt(value) for value in values]

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(AESGCMBackend, "encrypt_many", encrypt),
        ):
            SQLInsertCompiler(None, self.connection, "fixture")._coalesce_writes(
                [self.field, other], rows
            )
            self.assertEqual(
                [
                    [
                        field.from_db_value(value, None, self.connection)
                        for field, value in zip((self.field, other), row, strict=True)
                    ]
                    for row in rows
                ],
                [["snapshot-A-only", "old side"], ["snapshot-B-only", "new side"]],
            )
        self.assertTrue(calls)
        for native_values in calls:
            self.assertFalse(
                any(value.endswith(b"snapshot-A-only") for value in native_values)
                and any(value.endswith(b"snapshot-B-only") for value in native_values)
            )
        self.assertTrue(
            any(
                any(value.endswith(b"side") for value in group)
                and any(value.endswith(b"only") for value in group)
                for group in calls
            )
        )

    def test_sparse_insert_cells_can_share_across_the_statement_not_physical_row_windows(self):
        other, adapters = self.cross_fields()
        first = adapters["document"]
        target = insert_target(first)
        assert target is not None
        binding = _WriteBinding(first, target)
        side = _WriteBinding(adapters["other"], target)

        def marker(field, snapshot, value):
            prepared = prepare_insert_value(
                field, value, _FieldWrite(field, value), snapshot.envelope
            )
            return _DeferredWrite(field, snapshot, prepared)

        rows = [
            [marker(self.field, binding, "one"), marker(other, side, "two")]
            if i % 128 == 0
            else [None, None]
            for i in range(385)
        ]
        calls = []

        def encrypt(provider, values):
            calls.append(len(values))
            return [provider.encrypt(value) for value in values]

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(AESGCMBackend, "encrypt_many", encrypt),
        ):
            SQLInsertCompiler(None, self.connection, "fixture")._coalesce_writes(
                [self.field, other], rows
            )
            self.assertEqual(
                [
                    [
                        field.from_db_value(value, None, self.connection)
                        for field, value in zip((self.field, other), row, strict=True)
                    ]
                    for row in rows
                ],
                [["one", "two"] if i % 128 == 0 else [None, None] for i in range(385)],
            )
        self.assertEqual(calls, [8])

    def test_vault_group_wire_admission_matches_serialized_request_at_reference_boundaries(self):
        from django_cryptic_fields._vault_batch import fits_group, plan

        lengths = tuple((index % 7) + 1 for index in range(101))
        values = tuple(b"x" * length for length in lengths)
        for pinned in (None, 2**31 - 1):
            with self.subTest(pinned=pinned):
                (whole,) = list(plan(values, 128, 1024 * 1024, True, key_version=pinned))
                exact = len(whole.body)
                self.assertTrue(fits_group(lengths, 128, exact, "encrypt", pinned))
                self.assertFalse(fits_group(lengths, 128, exact - 1, "encrypt", pinned))
                self.assertFalse(fits_group(lengths, 100, exact, "encrypt", pinned))
                self.assertGreater(
                    len(list(plan(values, 128, exact - 1, True, key_version=pinned))), 1
                )

    def test_mixed_or_overbudget_cell_keeps_original_provider_batch_boundaries(self):
        shared_backend = AESGCMBackend(bytes(32))
        old_backend = FernetBackend(urlsafe_b64encode(b"f" * 32))
        new = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
        old = RouteIdentity(EnvelopeSuite.FERNET, "fixture", 1)
        limits = EnvelopeLimits(max_batch_items=4, max_batch_bytes=1024)

        def binding(purpose, active):
            return EnvelopeBackend(
                policy_id="test",
                purpose=purpose,
                keyring=KeyringSnapshot(active=active, routes={new: "new", old: "old"}),
                backends={"new": shared_backend, "old": old_backend},
                limits=limits,
            )

        other = EncryptedTextField(policy="test", purpose="other")
        assert self.reader.select is not None
        self.reader.select.append((Col("table", other), None, None))
        self.reader.col_count = 2
        adapters = {purpose: binding(purpose, new) for purpose in ("document", "other")}
        local = {purpose: binding(purpose, old) for purpose in adapters}
        original = AESGCMBackend.decrypt
        for oversized in (False, True):
            with self.subTest(oversized=oversized):
                values = [
                    ("x" * 2000 if oversized and i == 3 else f"a {i}", f"b {i}") for i in range(7)
                ]
                rows = [
                    (
                        self.stored(
                            local["document"] if i == 3 and not oversized else adapters["document"],
                            a.encode(),
                        ),
                        self.stored(local["other"], b.encode()),
                    )
                    for i, (a, b) in enumerate(values)
                ]
                calls = []

                def decrypt(provider, token, observed=calls):
                    observed.append(1)
                    return original(provider, token)

                def decrypt_many(provider, tokens, observed=calls):
                    # Model a provider with its own tighter native limit, as
                    # exercised with a real Vault audit in the PG fixture.
                    result = []
                    for offset in range(0, len(tokens), 3):
                        chunk = tokens[offset : offset + 3]
                        observed.append(len(chunk))
                        result.extend(original(provider, token) for token in chunk)
                    return result

                with (
                    override_settings(
                        DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]
                    ),
                    patch.object(AESGCMBackend, "decrypt", decrypt),
                    patch.object(AESGCMBackend, "decrypt_many", decrypt_many),
                ):
                    self.assertEqual(
                        list(self.reader.results_iter([rows])), [list(row) for row in values]
                    )
                self.assertEqual(calls, [3, 1, 3] if oversized else [3, 3])

    def test_mixed_route_field_does_not_disable_sharing_between_unaffected_fields(self):
        shared_backend = AESGCMBackend(bytes(32))
        old_backend = FernetBackend(urlsafe_b64encode(b"f" * 32))
        new = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
        old = RouteIdentity(EnvelopeSuite.FERNET, "fixture", 1)

        def binding(purpose, active):
            return EnvelopeBackend(
                policy_id="test",
                purpose=purpose,
                keyring=KeyringSnapshot(active=active, routes={new: "new", old: "old"}),
                backends={"new": shared_backend, "old": old_backend},
            )

        others = [EncryptedTextField(policy="test", purpose=name) for name in ("two", "three")]
        assert self.reader.select is not None
        self.reader.select.extend((Col("table", field), None, None) for field in others)
        self.reader.col_count = 3
        adapters = {purpose: binding(purpose, new) for purpose in ("document", "two", "three")}
        legacy = binding("document", old)
        tokens = [
            tuple(
                self.stored(adapter, f"one {column}".encode())
                for column, adapter in enumerate(adapters.values())
            ),
            (
                self.stored(legacy, b"old"),
                self.stored(adapters["two"], b"second"),
                self.stored(adapters["three"], b"third"),
            ),
        ]
        calls = []

        def decrypt_many(provider, values):
            calls.append(len(values))
            return [provider.decrypt(value) for value in values]

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=lambda _, purpose: adapters[purpose]),
            patch.object(AESGCMBackend, "decrypt_many", decrypt_many),
        ):
            self.assertEqual(
                list(self.reader.results_iter([tokens])),
                [["one 0", "one 1", "one 2"], ["old", "second", "third"]],
            )
        self.assertEqual(calls, [1, 4])
