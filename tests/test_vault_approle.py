from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib.util import find_spec
from threading import Barrier, Event, Lock
from typing import TYPE_CHECKING
from unittest.mock import patch
from urllib.parse import urlsplit

from django_cryptic_fields import (
    BackendUnavailableError,
    ConfigurationError,
    RetryableTransportError,
)
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    close_vault_clients,
)

if TYPE_CHECKING:
    from requests import PreparedRequest, Response, Session

ROLE = VaultAppRole(role_id="role-fixture", secret_id="secret-fixture", mount="client-role")
PROFILE = VaultProfile(
    address="https://vault.example.invalid:8200",
    namespace="org/team",
    ca_bundle="/fixture.pem",
    approle=ROLE,
)
CIPHERTEXT = b"vault:v2:YWJj"
LOGIN = "/v1/auth/client-role/login"
ENCRYPT = "/v1/transit/encrypt/app"
MAX_WAIT = 10


def response(payload: object, status: int = 200) -> Response:
    from requests import Response

    reply = Response()
    reply.status_code = status
    reply._content_consumed = True
    reply._content = json.dumps(payload).encode()
    return reply


def login_response(token: str = "token-old", lease: int = 120) -> Response:
    return response({"auth": {"client_token": token, "lease_duration": lease, "renewable": False}})


def transit_response() -> Response:
    return response({"data": {"ciphertext": CIPHERTEXT.decode()}})


def request_body(request: PreparedRequest) -> dict[str, str]:
    body = request.body
    assert isinstance(body, (str, bytes))
    return json.loads(body)


class AppRoleConfigurationTests(unittest.TestCase):
    def test_approle_configuration_does_not_import_optional_clients(self):
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                """
import sys
from django_cryptic_fields.vault import VaultAppRole, VaultProfile, VaultTransitBackend
p = VaultProfile(address="https://vault.example.invalid", approle=VaultAppRole(role_id="r", secret_id="s"))
VaultTransitBackend(p, key="test")
assert "hvac" not in sys.modules and "requests" not in sys.modules
""",
            ],
            check=True,
        )

    def test_auth_modes_are_exclusive_and_credentials_do_not_appear_in_repr(self):
        with self.assertRaises(ConfigurationError):
            VaultProfile(address=PROFILE.address)
        with self.assertRaises(ConfigurationError):
            VaultProfile(address=PROFILE.address, token="token-fixture", approle=ROLE)
        self.assertNotIn(ROLE.role_id, repr(ROLE) + repr(PROFILE))
        self.assertNotIn(ROLE.secret_id, repr(ROLE) + repr(PROFILE))
        for args in (
            {"role_id": "", "secret_id": "fixture"},
            {"role_id": "fixture", "secret_id": "in\nvalid"},
            {"role_id": "fixture", "secret_id": "fixture", "mount": "../forbidden"},
        ):
            with self.subTest(mount=args.get("mount")), self.assertRaises(ConfigurationError):
                VaultAppRole(**args)


@unittest.skipUnless(find_spec("hvac"), "requires the vault extra")
class AppRoleHTTPTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_000.0
        self.clock = patch("django_cryptic_fields.vault.monotonic", new=lambda: self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.addCleanup(close_vault_clients)

    def test_lazy_login_uses_profile_transport_and_reuses_auth_across_keys(self):
        def send(session: Session, request: PreparedRequest, **options):
            self.assertTrue((request.url or "").startswith(PROFILE.address + "/v1/"))
            self.assertFalse(session.trust_env)
            self.assertFalse(options["allow_redirects"])
            self.assertEqual(options["verify"], PROFILE.ca_bundle)
            self.assertEqual(options["timeout"], PROFILE.timeout)
            self.assertEqual(request.headers["X-Vault-Namespace"], PROFILE.namespace)
            self.assertEqual(request.method, "POST")
            if urlsplit(request.url or "").path == LOGIN:
                self.assertNotIn("X-Vault-Token", request.headers)
                self.assertEqual(
                    request_body(request), {"role_id": ROLE.role_id, "secret_id": ROLE.secret_id}
                )
                return login_response()
            self.assertEqual(request.headers["X-Vault-Token"], "token-old")
            self.assertEqual(request_body(request), {"plaintext": "YWJj"})
            return transit_response()

        with patch("requests.sessions.Session.send", autospec=True, side_effect=send) as wire:
            first = VaultTransitBackend(PROFILE, key="app")
            second = VaultTransitBackend(replace(PROFILE, approle=replace(ROLE)), key="other")
            wire.assert_not_called()
            self.assertEqual(first.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(second.encrypt(b"abc"), CIPHERTEXT)
        self.assertEqual(
            [urlsplit(call.args[1].url).path for call in wire.call_args_list],
            [LOGIN, ENCRYPT, "/v1/transit/encrypt/other"],
        )

    def test_profiles_with_different_auth_or_namespace_do_not_share_a_token(self):
        def send(_session: Session, request: PreparedRequest, **_options):
            namespace = request.headers["X-Vault-Namespace"]
            if urlsplit(request.url or "").path == LOGIN:
                identity = request_body(request)["role_id"]
                return login_response(f"{namespace}/{identity}")
            return response({"data": {"plaintext": "YWJj"}})

        other_role = replace(ROLE, role_id="role-other")
        profiles = [
            PROFILE,
            replace(PROFILE, approle=other_role),
            replace(PROFILE, namespace="alt"),
        ]
        with patch("requests.sessions.Session.send", autospec=True, side_effect=send) as wire:
            for profile in profiles:
                self.assertEqual(
                    VaultTransitBackend(profile, key="app").decrypt(CIPHERTEXT), b"abc"
                )
        self.assertEqual(
            [
                call.args[1].headers.get("X-Vault-Token")
                for call in wire.call_args_list
                if urlsplit(call.args[1].url).path != LOGIN
            ],
            ["org/team/role-fixture", "org/team/role-other", "alt/role-fixture"],
        )

    def test_first_login_is_single_flight_under_100_concurrent_callers(self):
        start = Barrier(101, timeout=MAX_WAIT)
        release_login = Event()
        rejected = Event()
        failures_lock = Lock()
        busy = 0

        def send(_session: Session, request: PreparedRequest, **_options):
            if urlsplit(request.url or "").path == LOGIN:
                self.assertTrue(release_login.wait(MAX_WAIT))
                return login_response()
            self.assertEqual(request.headers["X-Vault-Token"], "token-old")
            return transit_response()

        backend = VaultTransitBackend(PROFILE, key="app")

        def encrypt():
            nonlocal busy
            start.wait()
            try:
                self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
                return True
            except RetryableTransportError as exc:
                self.assertIn("pool is busy", str(exc))
                with failures_lock:
                    busy += 1
                    if busy == 92:
                        rejected.set()
                return False

        with (
            patch("requests.sessions.Session.send", autospec=True, side_effect=send) as wire,
            ThreadPoolExecutor(max_workers=100) as workers,
        ):
            futures = [workers.submit(encrypt) for _ in range(100)]
            try:
                start.wait()
                self.assertTrue(rejected.wait(MAX_WAIT), "pool failed to bound login contention")
            finally:
                release_login.set()
            self.assertEqual(sum(future.result(timeout=MAX_WAIT) for future in futures), 8)
        paths = [urlsplit(call.args[1].url).path for call in wire.call_args_list]
        self.assertEqual(paths.count(LOGIN), 1)
        self.assertEqual(paths.count(ENCRYPT), 8)

    def test_early_refresh_is_single_flight_and_preserves_a_request_in_flight(self):
        old_started, release_old = Event(), Event()
        refresh_started, release_refresh = Event(), Event()
        start = Barrier(7, timeout=MAX_WAIT)
        count_lock = Lock()
        logins = 0

        def send(_session: Session, request: PreparedRequest, **_options):
            nonlocal logins
            if urlsplit(request.url or "").path == LOGIN:
                with count_lock:
                    logins += 1
                    first_login = logins == 1
                if first_login:
                    return login_response()
                refresh_started.set()
                self.assertTrue(release_refresh.wait(MAX_WAIT))
                self.assertNotIn("X-Vault-Token", request.headers)
                return login_response("token-new")
            plaintext = request_body(request)["plaintext"]
            if plaintext == "aG9sZA==":
                old_started.set()
                self.assertTrue(release_old.wait(MAX_WAIT))
            expected = "token-old" if plaintext in {"b2xk", "aG9sZA=="} else "token-new"
            self.assertEqual(request.headers["X-Vault-Token"], expected)
            return transit_response()

        backend = VaultTransitBackend(PROFILE, key="app")

        def refresh():
            start.wait()
            return backend.encrypt(b"new")

        with (
            patch("requests.sessions.Session.send", autospec=True, side_effect=send),
            ThreadPoolExecutor(max_workers=7) as workers,
        ):
            self.assertEqual(backend.encrypt(b"old"), CIPHERTEXT)
            held = workers.submit(backend.encrypt, b"hold")
            try:
                self.assertTrue(old_started.wait(MAX_WAIT))
                self.now = 1_089.0
                self.assertEqual(backend.encrypt(b"old"), CIPHERTEXT)
                self.assertEqual(logins, 1)
                self.now = 1_090.0
                futures = [workers.submit(refresh) for _ in range(6)]
                start.wait()
                self.assertTrue(refresh_started.wait(MAX_WAIT))
                release_refresh.set()
                for future in futures:
                    self.assertEqual(future.result(timeout=MAX_WAIT), CIPHERTEXT)
            finally:
                release_refresh.set()
                release_old.set()
            self.assertEqual(held.result(timeout=MAX_WAIT), CIPHERTEXT)
            self.assertEqual(backend.encrypt(b"new"), CIPHERTEXT)
        self.assertEqual(logins, 2)

    def test_short_lease_refreshes_at_half_lifetime_and_close_discards_auth(self):
        logins = 0

        def send(_session: Session, request: PreparedRequest, **_options):
            nonlocal logins
            if urlsplit(request.url or "").path == LOGIN:
                logins += 1
                return login_response(f"short-{logins}", lease=10)
            self.assertEqual(request.headers["X-Vault-Token"], f"short-{logins}")
            return transit_response()

        backend = VaultTransitBackend(PROFILE, key="app")
        with patch("requests.sessions.Session.send", autospec=True, side_effect=send):
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(logins, 1)
            self.now = 1_004.0
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(logins, 1)
            self.now = 1_005.0
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(logins, 2)
            close_vault_clients(PROFILE)
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(logins, 3)

    def test_transient_login_failure_has_bounded_backoff_and_no_stale_transit(self):
        def send(_session: Session, request: PreparedRequest, **_options):
            if urlsplit(request.url or "").path != LOGIN:
                return transit_response()
            if self.now == 1_000.0:
                return login_response()
            if self.now < 1_181.0:
                return response({"errors": ["redacted-not-emitted"]}, status=503)
            return login_response("token-new")

        backend = VaultTransitBackend(PROFILE, key="app")
        with patch("requests.sessions.Session.send", autospec=True, side_effect=send) as wire:
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            for index, (instant, interval) in enumerate(
                zip((1_090, 1_091, 1_093, 1_097, 1_105, 1_121, 1_151), (1, 2, 4, 8, 16, 30, 30))
            ):
                for t in (instant, instant + interval - 0.1):
                    with self.subTest(instant=t):
                        self.now = t
                        with self.assertRaises(RetryableTransportError) as error:
                            backend.encrypt(b"abc")
                        self.assertNotIn("redacted-not-emitted", str(error.exception))
                        self.assertIsNone(error.exception.__context__)
                        self.assertEqual(wire.call_count, index + 3)
            self.now = 1_181.0
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
        self.assertEqual(
            [urlsplit(call.args[1].url).path for call in wire.call_args_list],
            [LOGIN, ENCRYPT] + [LOGIN] * 8 + [ENCRYPT],
        )
        self.assertEqual(wire.call_args.args[1].headers["X-Vault-Token"], "token-new")

    def test_close_rejects_an_in_flight_login_result(self):
        login_started, release_login = Event(), Event()
        logins = 0

        def send(_session: Session, request: PreparedRequest, **_options):
            nonlocal logins
            if urlsplit(request.url or "").path == LOGIN:
                logins += 1
                if logins == 1:
                    login_started.set()
                    self.assertTrue(release_login.wait(MAX_WAIT))
                    return login_response()
                return login_response("token-new")
            self.assertEqual(request.headers["X-Vault-Token"], "token-new")
            return transit_response()

        backend = VaultTransitBackend(PROFILE, key="app")
        with (
            patch("requests.sessions.Session.send", autospec=True, side_effect=send) as wire,
            ThreadPoolExecutor(max_workers=1) as worker,
        ):
            pending = worker.submit(backend.encrypt, b"abc")
            try:
                self.assertTrue(login_started.wait(MAX_WAIT))
                close_vault_clients(PROFILE)
            finally:
                release_login.set()
            with self.assertRaises(RetryableTransportError):
                pending.result(timeout=MAX_WAIT)
            self.assertEqual(wire.call_count, 1)
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            self.assertEqual(wire.call_count, 3)
        self.assertEqual(logins, 2)

    def test_invalid_login_never_reaches_transit_or_reveals_remote_data(self):
        fixtures = (
            (403, {"errors": ["fixture-remote-secret"]}),
            (307, {"auth": {"client_token": "fixture-remote-secret", "lease_duration": 120}}),
            (200, {"auth": {"client_token": "fixture-remote-secret", "lease_duration": True}}),
            (200, {"auth": {"client_token": "fixture-remote-secret", "lease_duration": 0}}),
            (200, {"auth": {"client_token": "", "lease_duration": 120}}),
            (200, {"auth": {"client_token": "line\nbreak", "lease_duration": 120}}),
        )
        for status, body in fixtures:
            with self.subTest(status=status):
                close_vault_clients(PROFILE)
                reply = response(body, status)
                reply.headers["Location"] = (
                    "https://redirect.example.invalid/v1/auth/client-role/login"
                )
                with patch(
                    "requests.sessions.Session.send", autospec=True, return_value=reply
                ) as wire:
                    with self.assertRaises(BackendUnavailableError) as error:
                        VaultTransitBackend(PROFILE, key="app").encrypt(b"abc")
                    self.assertIs(type(error.exception), BackendUnavailableError)
                    self.assertIsNone(error.exception.__context__)
                    for secret in (ROLE.role_id, ROLE.secret_id, "fixture-remote-secret"):
                        self.assertNotIn(secret, str(error.exception))
                    self.assertEqual(wire.call_count, 1)
                    self.assertEqual(urlsplit(wire.call_args.args[1].url).path, LOGIN)

    def test_transit_denial_does_not_repeat_or_reauthenticate(self):
        denied = response({"errors": ["fixture-remote-secret"]}, status=403)
        backend = VaultTransitBackend(PROFILE, key="app")
        with patch(
            "requests.sessions.Session.send",
            autospec=True,
            side_effect=[login_response(), denied, transit_response()],
        ) as wire:
            with self.assertRaises(BackendUnavailableError) as error:
                backend.encrypt(b"abc")
            self.assertIs(type(error.exception), BackendUnavailableError)
            self.assertEqual(wire.call_count, 2)
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
        self.assertEqual(
            [urlsplit(call.args[1].url).path for call in wire.call_args_list],
            [LOGIN, ENCRYPT, ENCRYPT],
        )

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_fork_child_logs_in_and_parent_keeps_its_own_token(self):
        parent = os.getpid()
        parent_logins = 0

        def send(_session: Session, request: PreparedRequest, **_options):
            nonlocal parent_logins
            token = f"pid-{os.getpid()}"
            if urlsplit(request.url or "").path == LOGIN:
                if os.getpid() == parent:
                    parent_logins += 1
                return login_response(token)
            self.assertEqual(request.headers["X-Vault-Token"], token)
            return transit_response()

        backend = VaultTransitBackend(PROFILE, key="app")
        with patch("requests.sessions.Session.send", autospec=True, side_effect=send):
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
            pid = os.fork()
            if pid == 0:
                signal.alarm(3)
                ok = False
                try:
                    ok = backend.encrypt(b"abc") == CIPHERTEXT
                finally:
                    os._exit(0 if ok else 1)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(backend.encrypt(b"abc"), CIPHERTEXT)
        self.assertEqual(parent_logins, 1)
