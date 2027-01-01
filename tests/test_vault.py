import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib.util import find_spec
from threading import Barrier, Event
from unittest.mock import patch

from django_cryptic_fields import (
    BackendRegistry,
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
    vault,
)
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

PROFILE = VaultProfile(address="https://vault.example.invalid:8200", token="disposable-test-only")


class ProfileTests(unittest.TestCase):
    def test_import_and_configuration_are_lazy(self):
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                """
import sys
from django_cryptic_fields.vault import *
p = VaultProfile(address='https://example.invalid', token='fixture')
VaultTransitBackend(p, key='test')
assert 'hvac' not in sys.modules and 'requests' not in sys.modules
""",
            ],
            check=True,
        )

    @unittest.skipIf(find_spec("hvac"), "requires a base-only installation")
    def test_optional_dependency_error_is_lazy_and_actionable(self):
        backend = VaultTransitBackend(PROFILE, key="apps")
        with self.assertRaisesRegex(ConfigurationError, r"django-cryptic-fields\[vault\]"):
            backend.encrypt(b"example")

    def test_invalid_configuration(self):
        for addr in (
            "http://example.org",
            "https://a@b",
            "https://a/#fragment",
            "https://a:0",
            "https://a:99999",
            "https://a?",
            "https://a/b",
            "https://a\\b",
        ):
            with self.subTest(addr=addr), self.assertRaises(ConfigurationError):
                replace(PROFILE, address=addr)
        for opts in (
            {"token": ""},
            {"token": "foo\nbar"},
            {"namespace": "a/../b"},
            {"ca_bundle": ""},
            {"ca_bundle": False},
            {"timeout": float("nan")},
            {"timeout": float("inf")},
            {"timeout": 0},
        ):
            with self.subTest(opts=opts), self.assertRaises(ConfigurationError):
                replace(PROFILE, **opts)
        self.assertNotIn(PROFILE.token, repr(PROFILE))
        for value in (".", "..", "foo/bar", "%2e", "trailing?"):
            with self.assertRaises(ConfigurationError):
                VaultTransitBackend(PROFILE, key=value)

    def test_malformed_ciphertext_never_opens_client(self):
        backend = VaultTransitBackend(PROFILE, key="applications")
        for broken in (
            b"bad",
            b"vault:v1:A",
            b"vault:v1:ABC=",
            b"vault:v1:YWJj=",
            b"vault:v1:AA__",
        ):
            with self.subTest(broken=broken), self.assertRaises(InvalidCiphertextError):
                backend.decrypt(broken)
        with self.assertRaises(TypeError):
            BackendRegistry({"v": backend}, default="v").encrypt(None)  # ty: ignore[invalid-argument-type]


@unittest.skipUnless(find_spec("hvac"), "requires the vault extra")
class PoolTests(unittest.TestCase):
    def tearDown(self):
        close_vault_clients()

    def test_reuses_separate_keys_but_never_shares_profiles(self):
        other = replace(PROFILE, namespace="team/sub")
        with patch("django_cryptic_fields._vault_http.VaultHTTP", autospec=True) as make:
            make.return_value.call.return_value = "vault:v1:YWJj"
            for profile, key in [(PROFILE, "one"), (replace(PROFILE), "two"), (other, "one")]:
                VaultTransitBackend(profile, key=key).encrypt(b"a")
            self.assertEqual(make.call_count, 2)
            close_vault_clients(PROFILE)
            self.assertEqual(make.return_value.close.call_count, 1)
            VaultTransitBackend(other, key="two").encrypt(b"a")
            self.assertEqual(make.call_count, 2)
            VaultTransitBackend(PROFILE, key="one").encrypt(b"a")
            self.assertEqual(make.call_count, 3)

    def test_reset_drains_other_profiles_and_quarantines_only_the_failed_close(self):
        from unittest.mock import MagicMock

        from django_cryptic_fields import BackendUnavailableError

        failed, healthy = MagicMock(), MagicMock()
        for wire in failed, healthy:
            wire.call.return_value = "vault:v1:YWJj"
        failed.close.side_effect = OSError("private disposal detail")
        other = replace(PROFILE, namespace="other")
        stale = VaultTransitBackend(PROFILE, key="key")
        neighbor = VaultTransitBackend(other, key="key")
        with (
            patch.object(vault, "_clients", vault._Clients()),
            patch.object(vault, "_MAX_CLIENTS", 1),
            patch.object(vault, "_new_client", side_effect=[failed, healthy, healthy]) as open_,
        ):
            self.assertEqual(stale.encrypt(b"a"), b"vault:v1:YWJj")
            self.assertEqual(neighbor.encrypt(b"b"), b"vault:v1:YWJj")
            for _ in range(2):
                with self.assertRaises(BackendUnavailableError) as failure:
                    close_vault_clients()
                self.assertIs(type(failure.exception), BackendUnavailableError)
                self.assertIsNone(failure.exception.__context__)
            failed.close.assert_called_once_with()
            healthy.close.assert_called_once_with()
            with self.assertRaises(BackendUnavailableError) as exhausted:
                stale.encrypt(b"no replacement")
            self.assertIs(type(exhausted.exception), BackendUnavailableError)
            self.assertEqual(open_.call_count, 2)
            self.assertEqual(neighbor.encrypt(b"c"), b"vault:v1:YWJj")
            close_vault_clients(other)
            self.assertEqual(healthy.close.call_count, 2)

    def test_concurrent_leases_and_close_while_running(self):
        ready, resume = Barrier(3, timeout=5), Event()

        def run():
            with vault._borrow(PROFILE) as client:
                ready.wait()
                self.assertTrue(resume.wait(5))
                return client

        with ThreadPoolExecutor(2) as threads:
            futures = [threads.submit(run) for _ in range(2)]
            ready.wait()
            close_vault_clients(PROFILE)
            with vault._borrow(PROFILE) as fresh:
                resume.set()
                first, second = [f.result(timeout=5) for f in futures]
                self.assertIsNot(first, second)
                self.assertNotIn(fresh, [first, second])
            with vault._borrow(PROFILE) as idle:
                self.assertIs(idle, fresh)

    def test_outage_and_pool_reset_do_not_amplify_connection_attempts(self):
        from requests.exceptions import Timeout

        ready = Barrier(vault._MAX_CLIENTS + 1, timeout=5)
        finish = Event()
        clients = []

        def timeout_at_transport(session, _request, **_kwargs):
            clients.append(session)
            ready.wait()
            self.assertTrue(finish.wait(5))
            raise Timeout("disposable failure")

        def encrypt(profile=PROFILE):
            return VaultTransitBackend(profile, key="key").encrypt(b"test")

        with (
            patch(
                "requests.sessions.Session.send", autospec=True, side_effect=timeout_at_transport
            ) as send,
            ThreadPoolExecutor(vault._MAX_CLIENTS + 4) as threads,
        ):
            accepted = [threads.submit(encrypt) for _ in range(vault._MAX_CLIENTS)]
            try:
                ready.wait()
                close_vault_clients(PROFILE)
                close_vault_clients()
                rejected = [threads.submit(encrypt) for _ in range(12)]
                for future in rejected:
                    with self.assertRaisesRegex(RetryableTransportError, "pool is busy"):
                        future.result(timeout=3)
                self.assertEqual(len(set(clients)), vault._MAX_CLIENTS)
                self.assertEqual(send.call_count, vault._MAX_CLIENTS)
                # Pool bookkeeping doesn't block a different profile during the outage.
                with vault._borrow(replace(PROFILE, namespace="unrelated")):
                    pass
            finally:
                finish.set()
            for future in accepted:
                with self.assertRaisesRegex(RetryableTransportError, "temporarily unavailable"):
                    future.result(timeout=5)
        with vault._borrow(PROFILE) as fresh:
            self.assertNotIn(fresh.adapter.session, clients)

    def test_profile_budget_and_failed_creation_release(self):
        second = replace(PROFILE, namespace="second")
        with patch.object(vault, "_MAX_PROFILES", 1):
            with (
                patch.object(vault, "_new_client", side_effect=ConfigurationError("fixture")),
                self.assertRaisesRegex(ConfigurationError, "fixture"),
                vault._borrow(PROFILE),
            ):
                self.fail("unexpected Vault client")
            with (
                vault._borrow(second),
                self.assertRaisesRegex(ConfigurationError, "Too many"),
                vault._borrow(PROFILE),
            ):
                self.fail("accepted excess profile")
            close_vault_clients(second)
            with vault._borrow(PROFILE):
                pass

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_child_does_not_inherit_held_lock_or_session(self):
        import signal

        with vault._borrow(PROFILE) as parent:
            pass
        with vault._clients.lock:
            pid = os.fork()
            if pid == 0:
                signal.alarm(3)
                ok = False
                try:
                    with vault._borrow(PROFILE) as child:
                        ok = child is not parent
                finally:
                    os._exit(0 if ok else 1)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
