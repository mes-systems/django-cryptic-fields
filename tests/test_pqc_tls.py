"""Client and server use the platform TLS stack; no Vault, network or credentials."""

import datetime as dt
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from django_cryptic_fields import ConfigurationError
from django_cryptic_fields._pqc_policy import InsecureFallbacks
from django_cryptic_fields._pqc_tls import require_strict_tls_support, strict_tls_context

_RUNTIME = sys.version_info >= (3, 15) and ssl.OPENSSL_VERSION_INFO >= (3, 5)
_CIPHER = "TLS_AES_256_GCM_SHA384"
_GROUP = "X25519MLKEM768"
_TLS_FALLBACKS = frozenset(
    {
        InsecureFallbacks.AES_128_GCM,
        InsecureFallbacks.CHACHA20_POLY1305,
        InsecureFallbacks.ECDSA_P256_CERTIFICATES,
        InsecureFallbacks.RSA_2048_CERTIFICATES,
    }
)


def _identity(directory, name, key, *, issuer=None, signature_padding=None):
    """Issue a synthetic root or DNS leaf with the extensions required by strict PKIX."""
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    ca_name, ca_key = issuer or (subject, key)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=not issuer,
                crl_sign=not issuer,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
    )
    if issuer:
        cert = cert.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
    cert = cert.sign(ca_key, hashes.SHA384(), rsa_padding=signature_padding)
    path = directory / (name + ".pem")
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keypath = directory / (name + ".key")
    keypath.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return (subject, key), (str(path), str(keypath))


def _bio_pair(client_context, server_context, hostname="localhost"):
    cin, cout, sin, sout = (ssl.MemoryBIO() for _ in range(4))
    client = client_context.wrap_bio(cin, cout, server_hostname=hostname)
    server = server_context.wrap_bio(sin, sout, server_side=True)

    def transfer():
        if cout.pending:
            sin.write(cout.read())
        if sout.pending:
            cin.write(sout.read())

    def handshake():
        complete = set()
        for _ in range(32):
            for peer in (client, server):
                if peer in complete:
                    continue
                try:
                    peer.do_handshake()
                    complete.add(peer)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                finally:
                    transfer()
            if len(complete) == 2:
                return
        raise AssertionError("TLS peer did not complete handshake")

    return client, server, transfer, handshake


class StrictTLSUnavailableTests(unittest.TestCase):
    def test_unsupported_runtime_cannot_build_a_classical_context(self):
        with patch("ssl.OPENSSL_VERSION_INFO", (3, 4, 0, 0, 0)):
            with self.assertRaises(ConfigurationError):
                require_strict_tls_support()
            with self.assertRaises(ConfigurationError):
                strict_tls_context(None)
            with self.assertRaises(ConfigurationError):
                require_strict_tls_support(fallbacks=_TLS_FALLBACKS)
            with self.assertRaises(ConfigurationError):
                strict_tls_context(None, fallbacks=_TLS_FALLBACKS)


@unittest.skipUnless(_RUNTIME, "real hybrid TLS requires CPython 3.15+ and OpenSSL 3.5+")
class StrictTLSHandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.dir = Path(temp.name)
        ca, (cls.ca, _) = _identity(cls.dir, "test-ca", ec.generate_private_key(ec.SECP384R1()))
        weak_ca, (cls.weak_ca, _) = _identity(
            cls.dir, "weak-ca", rsa.generate_private_key(65537, 2048)
        )
        _, cls.leaf = _identity(
            cls.dir, "server", ec.generate_private_key(ec.SECP384R1()), issuer=ca
        )
        _, cls.weak_chain = _identity(
            cls.dir, "weak-chain", ec.generate_private_key(ec.SECP384R1()), issuer=weak_ca
        )
        _, cls.weak_rsa = _identity(
            cls.dir, "weak-rsa", rsa.generate_private_key(65537, 2048), issuer=ca
        )
        _, cls.weak_ec = _identity(
            cls.dir, "wrong-curve", ec.generate_private_key(ec.SECP256R1()), issuer=ca
        )
        _, cls.rsa = _identity(
            cls.dir, "server-rsa", rsa.generate_private_key(65537, 3072), issuer=ca
        )

    def _server(self, cert_key=None, group=_GROUP, cipher=_CIPHER, old_tls=False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = (
            ssl.TLSVersion.TLSv1_2 if old_tls else ssl.TLSVersion.TLSv1_3
        )
        if sys.version_info < (3, 15):
            self.fail("real handshake fixture requires Python 3.15")
        ctx.set_groups(group)
        ctx.set_ciphersuites(cipher)
        ctx.load_cert_chain(*(cert_key or self.leaf))
        return ctx

    def test_hybrid_groups_and_transitional_certificate_auth_send_application_bytes(self):
        for group in (_GROUP, "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
            for pair in (self.leaf, self.rsa):
                with self.subTest(group=group, cert=Path(pair[0]).stem):
                    client, server, transfer, handshake = _bio_pair(
                        strict_tls_context(self.ca), self._server(pair, group)
                    )
                    handshake()
                    self.assertEqual(
                        (client.version(), client.group(), client.cipher()[0]),
                        ("TLSv1.3", group, _CIPHER),
                    )
                    self.assertIn(
                        client.server_sigalg(),
                        (
                            "ecdsa_secp384r1_sha384",
                            "rsa_pss_rsae_sha256",
                            "rsa_pss_rsae_sha384",
                            "rsa_pss_rsae_sha512",
                        ),
                    )
                    self.assertEqual(len(client.get_verified_chain()), 2)
                    client.write(b"unit-request")
                    transfer()
                    self.assertEqual(server.read(), b"unit-request")

    def test_each_tls_exception_is_exact_and_independent(self):
        cases = (
            (InsecureFallbacks.AES_128_GCM, {"cipher": "TLS_AES_128_GCM_SHA256"}),
            (InsecureFallbacks.CHACHA20_POLY1305, {"cipher": "TLS_CHACHA20_POLY1305_SHA256"}),
            (InsecureFallbacks.RSA_2048_CERTIFICATES, {"cert_key": self.weak_rsa}),
            (InsecureFallbacks.ECDSA_P256_CERTIFICATES, {"cert_key": self.weak_ec}),
        )
        for required, options in cases:
            # Build the strict client before any permissive instance and use
            # it after: exceptions must be bound to the exact context.
            strict = strict_tls_context(self.ca)
            for fallback in (*_TLS_FALLBACKS, InsecureFallbacks.NO_TLS_VAULT, None):
                with self.subTest(required=required, fallback=fallback):
                    client_ctx = (
                        strict
                        if fallback is None
                        else strict_tls_context(self.ca, fallbacks=frozenset({fallback}))
                    )
                    client, server, transfer, handshake = _bio_pair(
                        client_ctx, self._server(**options)
                    )
                    if fallback == required:
                        handshake()
                        self.assertEqual(client.group(), _GROUP)
                        self.assertEqual(client.version(), "TLSv1.3")
                        self.assertEqual(client.cipher()[0], options.get("cipher", _CIPHER))
                        if fallback == InsecureFallbacks.ECDSA_P256_CERTIFICATES:
                            self.assertEqual(client.server_sigalg(), "ecdsa_secp256r1_sha256")
                        client.write(b"unit-request")
                        transfer()
                        self.assertEqual(server.read(), b"unit-request")
                    else:
                        with self.assertRaises(ssl.SSLError):
                            handshake()
                        with self.assertRaises(ssl.SSLError):
                            client.write(b"must-not-be-sent")

    def test_exceptions_combine_but_do_not_weaken_unrelated_checks(self):
        all_fallbacks = _TLS_FALLBACKS | frozenset({InsecureFallbacks.NO_TLS_VAULT})
        require_strict_tls_support(fallbacks=all_fallbacks)
        client_ctx = strict_tls_context(self.ca, fallbacks=all_fallbacks)
        pair = self._server(self.weak_ec, cipher="TLS_CHACHA20_POLY1305_SHA256")
        client, server, transfer, handshake = _bio_pair(client_ctx, pair)
        handshake()
        self.assertEqual(client.group(), _GROUP)
        self.assertEqual(client.cipher()[0], "TLS_CHACHA20_POLY1305_SHA256")
        self.assertEqual(client.server_sigalg(), "ecdsa_secp256r1_sha256")
        client.write(b"unit-request")
        transfer()
        self.assertEqual(server.read(), b"unit-request")

        for options, host in (
            ({"group": "X25519"}, "localhost"),
            ({"group": "MLKEM768"}, "localhost"),
            ({"old_tls": True, "group": "X25519"}, "localhost"),
            ({}, "wrong.invalid"),
            ({"cert_key": self.weak_chain}, "localhost"),
        ):
            with self.subTest(options=options, host=host):
                client, _, _, handshake = _bio_pair(client_ctx, self._server(**options), host)
                with self.assertRaises(ssl.SSLError):
                    handshake()
                with self.assertRaises(ssl.SSLError):
                    client.write(b"must-not-be-sent")

    def test_certificate_exceptions_apply_to_entire_verified_chain_but_no_other_keys(self):
        for name, key, required in (
            (
                "ca-rsa2048",
                rsa.generate_private_key(65537, 2048),
                InsecureFallbacks.RSA_2048_CERTIFICATES,
            ),
            (
                "ca-p256",
                ec.generate_private_key(ec.SECP256R1()),
                InsecureFallbacks.ECDSA_P256_CERTIFICATES,
            ),
            ("ca-rsa1024", rsa.generate_private_key(65537, 1024), None),
            ("ca-k1", ec.generate_private_key(ec.SECP256K1()), None),
        ):
            with self.subTest(case=name):
                root, (ca_path, _) = _identity(self.dir, name, key)
                _, leaf = _identity(
                    self.dir, name + "-leaf", ec.generate_private_key(ec.SECP384R1()), issuer=root
                )
                for fallback_set in (frozenset(), _TLS_FALLBACKS):
                    client, server, transfer, handshake = _bio_pair(
                        strict_tls_context(ca_path, fallbacks=fallback_set), self._server(leaf)
                    )
                    if required is not None and required in fallback_set:
                        handshake()
                        client.write(b"unit-request")
                        transfer()
                        self.assertEqual(server.read(), b"unit-request")
                    else:
                        with self.assertRaises(ssl.SSLError):
                            handshake()
                        with self.assertRaises(ssl.SSLError):
                            client.write(b"must-not-be-sent")

    def test_refused_handshakes_do_not_permit_any_app_write(self):
        for name, options, cafile, host in (
            ("classical", {"group": "X25519"}, self.ca, "localhost"),
            ("nonhybrid-MLKEM", {"group": "MLKEM768"}, self.ca, "localhost"),
            ("cipher", {"cipher": "TLS_AES_128_GCM_SHA256"}, self.ca, "localhost"),
            ("TLS12", {"old_tls": True, "group": "X25519"}, self.ca, "localhost"),
            ("RSA2048", {"cert_key": self.weak_rsa}, self.ca, "localhost"),
            ("P256", {"cert_key": self.weak_ec}, self.ca, "localhost"),
            ("weak-root", {"cert_key": self.weak_chain}, self.weak_ca, "localhost"),
            ("unknown-root", {}, self.weak_ca, "localhost"),
            ("hostname", {}, self.ca, "wrong.invalid"),
        ):
            with self.subTest(case=name):
                client, _, _, handshake = _bio_pair(
                    strict_tls_context(cafile), self._server(**options), host
                )
                with self.assertRaises(ssl.SSLError):
                    handshake()
                with self.assertRaises(ssl.SSLError):
                    client.write(b"must-not-be-sent")

    def test_missing_peer_evidence_or_session_resumption_is_not_approval(self):
        for fallback_set in (frozenset(), _TLS_FALLBACKS):
            for attr, replacement in (
                ("group", lambda self: None),
                ("server_sigalg", lambda self: None),
                ("get_verified_chain", lambda self: []),
                ("session_reused", property(lambda self: True)),
            ):
                with (
                    self.subTest(attr=attr, fallbacks=fallback_set),
                    patch.object(ssl.SSLObject, attr, replacement),
                ):
                    client, _, _, handshake = _bio_pair(
                        strict_tls_context(self.ca, fallbacks=fallback_set), self._server()
                    )
                    with self.assertRaises(ssl.SSLError):
                        handshake()
                    with self.assertRaises(ssl.SSLError):
                        client.write(b"must-not-be-sent")

    def test_pss_certificate_parameters_must_match_strong_signature_profile(self):
        # Trust anchors are part of the verified chain even when OpenSSL need
        # not examine their self-signature. The DCF policy still checks them.
        for name, mgf_hash, salt_length, accepted in (
            ("strong-pss", hashes.SHA384(), 48, True),
            ("weak-mgf", hashes.SHA224(), 48, False),
            ("short-salt", hashes.SHA384(), 16, False),
            ("other-hash", hashes.SHA256(), 48, False),
        ):
            with self.subTest(case=name):
                root, (ca_path, _) = _identity(
                    self.dir,
                    name,
                    rsa.generate_private_key(65537, 3072),
                    signature_padding=padding.PSS(padding.MGF1(mgf_hash), salt_length),
                )
                _, leaf = _identity(
                    self.dir,
                    name + "-leaf",
                    ec.generate_private_key(ec.SECP384R1()),
                    issuer=root,
                )
                client, server, transfer, handshake = _bio_pair(
                    strict_tls_context(ca_path, fallbacks=_TLS_FALLBACKS), self._server(leaf)
                )
                if accepted:
                    handshake()
                    client.write(b"unit-request")
                    transfer()
                    self.assertEqual(server.read(), b"unit-request")
                else:
                    with self.assertRaises(ssl.SSLError):
                        handshake()
                    with self.assertRaises(ssl.SSLError):
                        client.write(b"must-not-be-sent")

    def test_unknown_certificate_parse_failure_is_bounded_and_blocks_writes(self):
        with patch(
            "django_cryptic_fields._pqc_tls.x509.load_der_x509_certificate",
            side_effect=RuntimeError("untrusted detail"),
        ):
            client, _, _, handshake = _bio_pair(strict_tls_context(self.ca), self._server())
            with self.assertRaises(ssl.SSLError) as error:
                handshake()
            self.assertNotIn("untrusted detail", str(error.exception))
            self.assertIsNone(error.exception.__context__)
            with self.assertRaises(ssl.SSLError):
                client.write(b"must-not-be-sent")

    def test_socket_checks_actual_chain_before_first_http_write(self):
        for pair, fallback_set, approved in (
            (self.leaf, frozenset(), True),
            (self.weak_rsa, frozenset(), False),
            (self.weak_rsa, frozenset({InsecureFallbacks.RSA_2048_CERTIFICATES}), True),
            (self.weak_rsa, frozenset({InsecureFallbacks.ECDSA_P256_CERTIFICATES}), False),
        ):
            with self.subTest(approved=approved, fallbacks=fallback_set), ExitStack() as stack:
                a, b = socket.socketpair()
                stack.callback(a.close)
                stack.callback(b.close)
                a.settimeout(3)
                b.settimeout(3)
                server = stack.enter_context(
                    self._server(pair).wrap_socket(
                        b, server_side=True, do_handshake_on_connect=False
                    )
                )
                client = stack.enter_context(
                    strict_tls_context(self.ca, fallbacks=fallback_set).wrap_socket(
                        a, server_hostname="localhost", do_handshake_on_connect=False
                    )
                )
                observed = []

                def serve(peer, received):
                    try:
                        peer.do_handshake()
                        received.append(peer.recv(1024))
                    except OSError:
                        pass

                worker = threading.Thread(target=serve, args=(server, observed))
                worker.start()
                try:
                    with self.assertRaises(ssl.SSLError):
                        client.sendall(b"before-handshake")
                    if approved:
                        client.do_handshake()
                        client.sendall(b"after-verification")
                    else:
                        with self.assertRaises(ssl.SSLError):
                            client.do_handshake()
                        with self.assertRaises(ssl.SSLError):
                            client.sendall(b"must-not-be-sent")
                finally:
                    client.close()
                    worker.join(4)
                self.assertFalse(worker.is_alive())
                if approved:
                    self.assertEqual(observed, [b"after-verification"])
                else:
                    self.assertFalse(any(observed))

    def test_context_does_not_log_keys_or_trust_environment(self):
        keylog = self.dir / "must-not-exist"
        with patch.dict(
            os.environ, SSLKEYLOGFILE=str(keylog), SSL_CERT_FILE=str(self.dir / "absent.pem")
        ):
            for fallback_set in (frozenset(), _TLS_FALLBACKS):
                ctx = strict_tls_context(self.ca, fallbacks=fallback_set)
                self.assertTrue(ctx.check_hostname)
                self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
                self.assertIsNone(ctx.keylog_filename)
                self.assertFalse(keylog.exists())
                with self.assertRaises(ConfigurationError):
                    strict_tls_context(str(self.dir / "unknown.pem"), fallbacks=fallback_set)
