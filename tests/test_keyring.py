import unittest
from collections.abc import Iterator, Mapping
from dataclasses import FrozenInstanceError
from typing import Any

from django_cryptic_fields._envelope_codec import (
    EnvelopeSuite,
    RouteIdentity,
    encode_header,
    split_envelope,
)
from django_cryptic_fields._keyring import KeyringSnapshot
from django_cryptic_fields.errors import ConfigurationError, InvalidCiphertextError

OLD = RouteIdentity(EnvelopeSuite.FERNET, "orders", 1)
NEW = RouteIdentity(EnvelopeSuite.AES_256_GCM, "orders", 2)
THIRD = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "orders", 3)


class KeyringTests(unittest.TestCase):
    def test_stage_then_activate_keeps_readers_and_never_mutates_prior_writers(self):
        initial = KeyringSnapshot(active=OLD, routes={OLD: "backend.old"})
        staged = initial.stage(NEW, "backend.new")
        rotated = staged.activate(NEW)
        self.assertEqual((initial.active, staged.active, rotated.active), (OLD, OLD, NEW))
        self.assertEqual(
            (initial.active_alias, staged.active_alias, rotated.active_alias),
            ("backend.old", "backend.old", "backend.new"),
        )
        self.assertEqual(staged.resolve(NEW), "backend.new")
        self.assertEqual(rotated.resolve(NEW), "backend.new")
        self.assertEqual(rotated.resolve(OLD), "backend.old")
        with self.assertRaises(InvalidCiphertextError):
            initial.resolve(NEW)
        self.assertEqual(dict(rotated.routes), {OLD: "backend.old", NEW: "backend.new"})

    def test_caller_cannot_change_snapshot_by_mutating_source_or_snapshot(self):
        source = {OLD: "first"}
        snapshot = KeyringSnapshot(active=OLD, routes=source)
        source[OLD] = "second"
        source[NEW] = "third"
        self.assertEqual(snapshot.active_alias, "first")
        self.assertEqual(dict(snapshot.routes), {OLD: "first"})
        with self.assertRaises(TypeError):
            snapshot.routes[OLD] = "other"  # ty: ignore[invalid-assignment]
        with self.assertRaises(FrozenInstanceError):
            snapshot.active = NEW  # ty: ignore[invalid-assignment]
        with self.assertRaises(FrozenInstanceError):
            snapshot.routes = source  # ty: ignore[invalid-assignment]

    def test_no_alias_guessing_default_or_partial_identity_match(self):
        snapshot = KeyringSnapshot(active=OLD, routes={OLD: "looks-like-key-id"})
        for route in (
            RouteIdentity(OLD.suite, "looks-like-key-id", OLD.version),
            RouteIdentity(OLD.suite, OLD.key_id, OLD.version + 1),
            RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, OLD.key_id, OLD.version),
        ):
            with self.subTest(route=route), self.assertRaises(InvalidCiphertextError) as caught:
                snapshot.resolve(route)
            self.assertEqual(str(caught.exception), "Invalid DCF envelope.")
            self.assertIsNone(caught.exception.__context__)

    def test_parsed_route_selects_only_its_registered_alias(self):
        snapshot = KeyringSnapshot(active=OLD, routes={OLD: "writer", NEW: "reader"})
        known, body = split_envelope(encode_header(NEW) + b"opaque", max_token_bytes=128)
        self.assertEqual((snapshot.resolve(known), body), ("reader", b"opaque"))
        unlisted, _ = split_envelope(encode_header(THIRD) + b"opaque", max_token_bytes=128)
        with self.assertRaises(InvalidCiphertextError):
            snapshot.resolve(unlisted)

    def test_wrong_inputs_do_not_become_configuration_or_read_routes(self):
        snapshot = KeyringSnapshot(active=OLD, routes={OLD: "main"})
        bad_routes: tuple[Any, ...] = ("main", (3, "orders", 1), (OLD.suite, OLD.key_id, 1), [])
        for bad in bad_routes:
            with self.subTest(route_type=type(bad)):
                with self.assertRaises(InvalidCiphertextError):
                    snapshot.resolve(bad)
                with self.assertRaises(ConfigurationError):
                    snapshot.stage(bad, "unused")
                with self.assertRaises(ConfigurationError):
                    snapshot.activate(bad)
        for suite in (
            3,
            5,
            6,
            7,
            8,
        ):  # Reserved, known and unknown wire numbers are not enum members.
            with self.subTest(suite=suite), self.assertRaises(ConfigurationError):
                RouteIdentity(suite, "sensitive-id", 1)  # ty: ignore[invalid-argument-type]

    def test_unconfigured_active_and_non_mapping_are_rejected(self):
        for configs in ({}, {NEW: "separate"}):
            with self.assertRaises(ConfigurationError):
                KeyringSnapshot(active=OLD, routes=configs)
        with self.assertRaises(ConfigurationError):
            KeyringSnapshot(active=OLD, routes=[(OLD, "one")])  # ty: ignore[invalid-argument-type]
        with self.assertRaises(ConfigurationError):
            KeyringSnapshot(active=NEW, routes={("x",): "x"})  # ty: ignore[invalid-argument-type]

    def test_activation_rejects_unstaged_route_without_changing_original(self):
        snapshot = KeyringSnapshot(active=OLD, routes={OLD: "old"}).stage(NEW, "new")
        with self.assertRaises(ConfigurationError):
            snapshot.activate(THIRD)
        self.assertEqual(snapshot.active, OLD)
        self.assertEqual(snapshot.resolve(NEW), "new")

    def test_cannot_rebind_existing_route_or_share_alias_across_versions_or_suites(self):
        snapshot = KeyringSnapshot(active=OLD, routes={OLD: "old"})
        another_version = RouteIdentity(OLD.suite, OLD.key_id, 2)
        for route, alias in ((OLD, "old"), (OLD, "rebind"), (another_version, "old"), (NEW, "old")):
            with self.subTest(route=route, alias=alias), self.assertRaises(ConfigurationError):
                snapshot.stage(route, alias)
        with self.assertRaises(ConfigurationError):
            KeyringSnapshot(active=OLD, routes={OLD: "old", NEW: "old"})
        self.assertEqual(dict(snapshot.routes), {OLD: "old"})

    def test_constructor_does_not_silently_overwrite_repeated_input_key(self):
        class Duplicate(Mapping[RouteIdentity, str]):
            def __iter__(self) -> Iterator[RouteIdentity]:
                return iter((OLD, OLD))

            def __len__(self) -> int:
                return 2

            def __getitem__(self, key: RouteIdentity) -> str:
                return "same"

        with self.assertRaisesRegex(ConfigurationError, "repeated keyring route"):
            KeyringSnapshot(active=OLD, routes=Duplicate())

    def test_aliases_are_exact_registry_names_and_errors_contain_no_input(self):
        aliases: tuple[Any, ...] = (None, b"private", "", "1bad", "Μ", "ends\n", "A" * 64, "a/b")
        for alias in aliases:
            with self.subTest(alias=alias), self.assertRaises(ConfigurationError) as caught:
                KeyringSnapshot(active=OLD, routes={OLD: alias})
            self.assertEqual(str(caught.exception), "Invalid or repeated keyring backend alias.")
        for alias in ("A", "mix.UP_9-", "A" * 63):
            self.assertEqual(KeyringSnapshot(active=OLD, routes={OLD: alias}).active_alias, alias)

    def test_maximum_routes_includes_active_and_cannot_be_exceeded_by_staging(self):
        def route(i: int) -> RouteIdentity:
            return RouteIdentity(OLD.suite, OLD.key_id, i)

        full = {route(i): f"Alias{i}" for i in range(1, 65)}
        snapshot = KeyringSnapshot(active=route(1), routes=full)
        self.assertEqual(snapshot.activate(route(64)).active_alias, "Alias64")
        with self.assertRaisesRegex(ConfigurationError, "Too many"):
            snapshot.stage(route(65), "Alias65")
        full[route(65)] = "Alias65"
        with self.assertRaisesRegex(ConfigurationError, "Too many"):
            KeyringSnapshot(active=route(65), routes=full)
        self.assertEqual(len(snapshot.routes), 64)
