"""Resolve and enforce the opt-in DCF application policy, not cryptographic certification."""

import os
import sys
from collections.abc import Iterable
from enum import Enum

from .errors import ConfigurationError


class InsecureFallbacks(Enum):
    """Explicit exceptions to individual checks in the opt-in application policy.

    Configure enum members, not strings. An exception relaxes only its named
    check; a TLS exception does not authorize local encryption backends.
    """

    AES_128_GCM = "aes_128_gcm"
    CHACHA20_POLY1305 = "chacha20_poly1305"
    ECDSA_P256_CERTIFICATES = "ecdsa_p256_certificates"
    RSA_2048_CERTIFICATES = "rsa_2048_certificates"
    NO_TLS_VAULT = "no_tls_vault"
    XCHACHA20_POLY1305 = "xchacha20_poly1305"
    FERNET = "fernet"


def resolve_pqc_policy() -> tuple[bool, frozenset[InsecureFallbacks]]:
    """Resolve the current Django policy on use, without requiring Django in standalone mode.

    Return the enabled flag and the exact accepted exceptions. Refuse unreadable
    or malformed active settings rather than treating them as disabled.
    """
    module = os.environ.get("DJANGO_SETTINGS_MODULE")
    if module is None and "django.conf" not in sys.modules:
        return False, frozenset()

    from django.conf import settings

    if module is None and not settings.configured:
        return False, frozenset()
    if not settings.configured and module in sys.modules:
        # A module in sys.modules is not proof its body finished executing.
        # Let Django establish the settings first; do not reenter its import.
        raise ConfigurationError("Use DCF backends after Django settings have loaded.")
    try:
        # Force lazy initialization separately. An AttributeError raised *by*
        # settings initialization must not be interpreted as a missing opt-in.
        if not settings.configured:
            _ = settings.INSTALLED_APPS
        value = getattr(settings, "DCF_FORCE_NIST_PQC_GUIDANCE", False)
    except Exception:  # noqa: BLE001 - module code may raise with sensitive values
        value = None
    if type(value) is not bool:
        raise ConfigurationError("DCF_FORCE_NIST_PQC_GUIDANCE requires a readable boolean setting.")
    if not value:
        # A dormant fallback setting doesn't alter the ordinary policy, including
        # its existing HTTPS requirement, and need not be inspected.
        return False, frozenset()
    try:
        fallback_setting = getattr(settings, "DCF_ACCEPTED_INSECURE_FALLBACKS", ())
        kind = type(fallback_setting)
        if kind is tuple or kind is list or kind is set or kind is frozenset:
            # Snapshot before checking members; never hash, compare, iterate or
            # render application objects or custom collection subclasses.
            fallbacks = tuple(fallback_setting)
            if all(
                type(item) is InsecureFallbacks
                and any(item is member for member in InsecureFallbacks)
                for item in fallbacks
            ):
                return True, frozenset(fallbacks)
    except Exception:  # noqa: BLE001, S110 - malformed or unreadable settings
        pass
    raise ConfigurationError(
        "DCF_ACCEPTED_INSECURE_FALLBACKS must be a collection of InsecureFallbacks members."
    )


def force_nist_pqc_guidance() -> bool:
    return resolve_pqc_policy()[0]


def _forbidden() -> ConfigurationError:
    return ConfigurationError("Encryption backend is not permitted by DCF_FORCE_NIST_PQC_GUIDANCE.")


def check_direct_backend(
    backend: object,
    permitted_type: type,
    fallback: InsecureFallbacks | None = None,
) -> None:
    strict, fallbacks = resolve_pqc_policy()
    if strict and (
        type(backend) is not permitted_type or fallback is not None and fallback not in fallbacks
    ):
        raise _forbidden()


def check_strict_routes(backends: Iterable[object]) -> None:
    """Check all trusted routes, including inactive readers, without contacting providers."""
    from ._envelope import EnvelopeBackend
    from .aead import AESGCMBackend
    from .fernet import FernetBackend
    from .hpke import MLKEM1024HPKEBackend
    from .xchacha import XChaCha20Poly1305Backend

    _, fallbacks = resolve_pqc_policy()
    for backend in backends:
        if type(backend) is AESGCMBackend or type(backend) is MLKEM1024HPKEBackend:
            continue
        if type(backend) is FernetBackend and InsecureFallbacks.FERNET in fallbacks:
            continue
        if (
            type(backend) is XChaCha20Poly1305Backend
            and InsecureFallbacks.XCHACHA20_POLY1305 in fallbacks
        ):
            continue
        if type(backend) is EnvelopeBackend:
            backend._registry._check_strict_routes()
            continue
        if "django_cryptic_fields.vault" in sys.modules:
            # A real Vault instance implies its defining module was loaded.
            # Do not import its integration to classify a local extension.
            from .vault import VaultTransitBackend

            if type(backend) is VaultTransitBackend:
                backend._require_strict_profile()
                continue
        raise _forbidden()
