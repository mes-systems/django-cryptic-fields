"""Index keyring configuration is an immutable, independently provisioned snapshot."""

import unittest
from collections.abc import Iterator, Mapping

from django_cryptic_fields import BlindIndexKeyring, ConfigurationError


class _FailingSecrets(Mapping[int, bytes]):
    def __iter__(self) -> Iterator[int]:
        yield 1

    def __len__(self) -> int:
        return 1

    def __getitem__(self, _version: int) -> bytes:
        raise ValueError("unredacted secret service failure")


class BlindIndexKeyringTests(unittest.TestCase):
    def test_refuses_missing_reused_weak_unbounded_or_unavailable_key_configuration(self):
        fixture = b"test-blind-key-material-padding!".ljust(32, b"!")
        invalid = (
            (1, {}),
            (2, {1: fixture}),
            (True, {1: fixture}),
            (1, {1: fixture, 2: fixture}),
            (1, {1: b"too short"}),
            (1, {1: fixture, 0x100000000: bytes(32)}),
            (1, {i: bytes([i]) * 32 for i in range(1, 10)}),
            (1, _FailingSecrets()),
        )
        for active, keys in invalid:
            with self.assertRaises(ConfigurationError) as raised:
                BlindIndexKeyring(active_version=active, keys=keys)
            self.assertNotIn("unredacted", str(raised.exception))
            self.assertNotIn("material", str(raised.exception))
            self.assertIsNone(raised.exception.__context__)

    def test_copies_mapping_without_representing_key_material(self):
        secret = b"arbitrary-fixture-key-not-a-key!".ljust(32, b"!")
        source = {7: secret}
        keyring = BlindIndexKeyring(active_version=7, keys=source)
        source.clear()
        self.assertEqual(keyring.active_version, 7)
        self.assertNotIn("arbitrary-fixture", repr(keyring))
        self.assertEqual(len(keyring._candidates(b"scope", "exact", b"message")), 1)
