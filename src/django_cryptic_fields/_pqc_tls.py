"""Use provider-supported hybrid key exchange for strict Vault TLS; no custom handshake."""

from __future__ import annotations

import ssl
import sys
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import SignatureAlgorithmOID as SigOID

from ._pqc_policy import InsecureFallbacks
from .errors import ConfigurationError

_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
_CIPHER = "TLS_AES_256_GCM_SHA384"
_SERVER_SIGNATURES = (
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
)
# These additional signatures are permitted on X.509 certificates, not as the
# TLS 1.3 CertificateVerify handshake signature.
_RSA_CERT_SIGNATURES = ("rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512")
_CERT_OIDS = frozenset(
    (
        SigOID.ECDSA_WITH_SHA256,
        SigOID.ECDSA_WITH_SHA384,
        SigOID.ECDSA_WITH_SHA512,
        SigOID.RSA_WITH_SHA256,
        SigOID.RSA_WITH_SHA384,
        SigOID.RSA_WITH_SHA512,
        SigOID.RSASSA_PSS,
    )
)
_UNSUPPORTED = "Strict Vault TLS requires a runtime with enforceable hybrid ML-KEM TLS 1.3."
_PEER_ERROR = "Vault TLS peer does not satisfy the strict transport policy."


@dataclass(frozen=True, slots=True)
class _TLSRules:
    ciphers: tuple[str, ...]
    signatures: tuple[str, ...]
    minimum_rsa_bits: int
    curves: tuple[type[ec.EllipticCurve], ...]


def _tls_rules(fallbacks: frozenset[InsecureFallbacks]) -> _TLSRules:
    if type(fallbacks) is not frozenset or any(
        type(item) is not InsecureFallbacks for item in fallbacks
    ):
        raise ConfigurationError("Invalid strict Vault TLS fallback policy.")
    ciphers = (_CIPHER,)
    signatures = _SERVER_SIGNATURES
    curves: tuple[type[ec.EllipticCurve], ...] = (ec.SECP384R1, ec.SECP521R1)
    if InsecureFallbacks.AES_128_GCM in fallbacks:
        ciphers += ("TLS_AES_128_GCM_SHA256",)
    if InsecureFallbacks.CHACHA20_POLY1305 in fallbacks:
        ciphers += ("TLS_CHACHA20_POLY1305_SHA256",)
    if InsecureFallbacks.ECDSA_P256_CERTIFICATES in fallbacks:
        signatures += ("ecdsa_secp256r1_sha256",)
        curves += (ec.SECP256R1,)
    return _TLSRules(
        ciphers=ciphers,
        signatures=signatures,
        minimum_rsa_bits=2048 if InsecureFallbacks.RSA_2048_CERTIFICATES in fallbacks else 3072,
        curves=curves,
    )


def _acceptable_cert(der: bytes, rules: _TLSRules) -> bool:
    # Verification of the PKIX chain and the hostname is OpenSSL's job. Check
    # the additional profile against *that chain*, not the peer's advertised one.
    cert = x509.load_der_x509_certificate(der)
    algorithm = cert.signature_hash_algorithm
    if cert.signature_algorithm_oid not in _CERT_OIDS or not isinstance(
        algorithm, (hashes.SHA256, hashes.SHA384, hashes.SHA512)
    ):
        return False
    if cert.signature_algorithm_oid == SigOID.RSASSA_PSS:
        # Checking the message hash alone does not establish MGF1 or salt
        # strength. Use the public padding equality API (cryptography >=51)
        # to require the same SHA-2 digest and a salt of exactly digest size.
        expected = padding.PSS(padding.MGF1(algorithm), algorithm.digest_size)
        if cert.signature_algorithm_parameters != expected:
            return False
    key = cert.public_key()
    return (isinstance(key, rsa.RSAPublicKey) and key.key_size >= rules.minimum_rsa_bits) or (
        isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, rules.curves)
    )


def _before_handshake(tls: ssl.SSLObject | ssl.SSLSocket) -> None:
    ctx = tls.context
    if (
        ctx.verify_mode != ssl.CERT_REQUIRED
        or not ctx.check_hostname
        or ctx.hostname_checks_common_name
        or not tls.server_hostname
        or getattr(ctx, "keylog_filename", None) is not None
    ):
        raise ssl.SSLError(_PEER_ERROR)


def _peer_accepted(tls: ssl.SSLObject | ssl.SSLSocket, rules: _TLSRules) -> bool:
    if sys.version_info >= (3, 15):
        try:
            cipher = tls.cipher()
            if (
                tls.version() == "TLSv1.3"
                and cipher
                and cipher[0] in rules.ciphers
                and tls.group() in _GROUPS
                and tls.server_sigalg() in rules.signatures
                and tls.session_reused is False
            ):
                chain = tls.get_verified_chain()
                return bool(chain) and all(_acceptable_cert(der, rules) for der in chain)
        except Exception:  # noqa: BLE001 - certificate/provider diagnostics are untrusted
            return False
    return False


def _check_peer(tls: ssl.SSLObject | ssl.SSLSocket, rules: _TLSRules) -> None:
    if not _peer_accepted(tls, rules):
        raise ssl.SSLError(_PEER_ERROR)


def _bound_tls_classes(
    rules: _TLSRules,
) -> tuple[type[ssl.SSLSocket], type[ssl.SSLObject]]:
    # Bind the same immutable rules used for negotiation to both connection
    # types. No later settings resolution or mutable global exception list can
    # change how a connection verifies its peer.
    class _Socket(ssl.SSLSocket):
        _approved = False

        def do_handshake(self, block: bool = False) -> None:
            self._approved = False
            _before_handshake(self)
            super().do_handshake(block)
            _check_peer(self, rules)
            self._approved = True

        def _may_write(self) -> None:
            if not self._approved or self.version() != "TLSv1.3":
                raise ssl.SSLError(_PEER_ERROR)

        def send(self, data: Any, flags: int = 0) -> int:
            self._may_write()
            return super().send(data, flags)

        def sendall(self, data: Any, flags: int = 0) -> None:
            self._may_write()
            super().sendall(data, flags)

        def write(self, data: Any) -> int:
            self._may_write()
            return self.send(data)

        def sendfile(self, file: Any, offset: int = 0, count: int | None = None) -> int:
            self._may_write()
            return super().sendfile(file, offset, count)

    class _BIO(ssl.SSLObject):
        _approved = False

        def do_handshake(self) -> None:
            self._approved = False
            _before_handshake(self)
            super().do_handshake()
            _check_peer(self, rules)
            self._approved = True

        def write(self, data: Any) -> int:
            if not self._approved:
                raise ssl.SSLError(_PEER_ERROR)
            return super().write(data)

    return _Socket, _BIO


def _new_context(fallbacks: frozenset[InsecureFallbacks]) -> ssl.SSLContext:
    rules = _tls_rules(fallbacks)
    if (
        sys.version_info >= (3, 15)
        and ssl.OPENSSL_VERSION_INFO >= (3, 5)
        and all(
            callable(getattr(cls, method, None))
            for cls in (ssl.SSLSocket, ssl.SSLObject)
            for method in ("group", "server_sigalg", "get_verified_chain")
        )
    ):
        try:
            # Unlike create_default_context(), this does not honor SSLKEYLOGFILE.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            available = set(ctx.get_groups())
            enabled = [group for group in _GROUPS if group in available]
            if not enabled:
                raise ConfigurationError(_UNSUPPORTED)
            ctx.set_groups(":".join(enabled))
            ctx.set_ciphersuites(":".join(rules.ciphers))
            if {c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.3"} != set(
                rules.ciphers
            ):
                raise ConfigurationError(_UNSUPPORTED)
            ctx.set_server_sigalgs(":".join(rules.signatures + _RSA_CERT_SIGNATURES))
            ctx.options |= ssl.OP_NO_TICKET
            ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            ctx.hostname_checks_common_name = False
            ctx.sslsocket_class, ctx.sslobject_class = _bound_tls_classes(rules)
            return ctx
        except (AttributeError, NotImplementedError, ValueError, OSError):
            pass
    raise ConfigurationError(_UNSUPPORTED)


def require_strict_tls_support(fallbacks: frozenset[InsecureFallbacks] = frozenset()) -> None:
    """Verify required local TLS capabilities before connecting or loading trust material."""
    _new_context(fallbacks)


def strict_tls_context(
    ca_bundle: str | None, fallbacks: frozenset[InsecureFallbacks] = frozenset()
) -> ssl.SSLContext:
    """Build the strict context using the configured CA bundle or certifi, not ambient trust or keys."""
    ctx = _new_context(fallbacks)
    try:
        if ca_bundle is None:
            import certifi  # dependency of the Vault extra

            ca_bundle = certifi.where()
        ctx.load_verify_locations(cafile=ca_bundle)
        return ctx
    except (ImportError, ValueError, OSError):
        pass
    raise ConfigurationError("Could not load the strict Vault TLS trust bundle.")
