from typing import assert_type

from django_cryptic_fields import (
    AESGCMBackend,
    AsyncBatchCryptoBackend,
    AsyncCryptoBackend,
    BackendRegistry,
    BatchCryptoBackend,
    CryptoBackend,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    InsecureFallbacks,
    KeyringSnapshot,
    RouteIdentity,
    XChaCha20Poly1305Backend,
)
from django_cryptic_fields.vault import VaultTransitBackend


def batch_capabilities(
    backend: VaultTransitBackend,
) -> tuple[BatchCryptoBackend, AsyncBatchCryptoBackend]:
    return backend, backend


def aes_registry(raw_key: bytes) -> BackendRegistry:
    backend: AsyncCryptoBackend = AESGCMBackend(key=raw_key)
    return BackendRegistry({"aes": backend}, default="aes")


def xchacha_backends(raw_key: bytes) -> tuple[CryptoBackend, AsyncCryptoBackend, EnvelopeBackend]:
    backend = XChaCha20Poly1305Backend(key=raw_key)
    route = RouteIdentity(EnvelopeSuite.XCHACHA20_POLY1305, "invoices", 1)
    envelope = EnvelopeBackend(
        keyring=KeyringSnapshot(active=route, routes={route: "local"}),
        backends={"local": backend},
        policy_id="billing",
        purpose="invoices",
    )
    return backend, backend, envelope


def envelope_backend(raw_key: bytes) -> EnvelopeBackend:
    route = RouteIdentity(EnvelopeSuite.AES_256_GCM, "invoices", 1)
    return EnvelopeBackend(
        keyring=KeyringSnapshot(active=route, routes={route: "local"}),
        backends={"local": AESGCMBackend(raw_key)},
        policy_id="billing",
        purpose="invoices",
        limits=EnvelopeLimits(),
    )


def envelope_capabilities(
    backend: EnvelopeBackend,
) -> tuple[CryptoBackend, AsyncCryptoBackend, BatchCryptoBackend, AsyncBatchCryptoBackend]:
    return backend, backend, backend, backend


def use_registry(key: bytes, plaintext: bytes) -> None:
    local: CryptoBackend = FernetBackend(key)
    registry = BackendRegistry({"local": local}, default="local")
    encrypted = assert_type(registry.encrypt(plaintext, backend="local"), bytes)
    assert_type(registry.decrypt(encrypted), bytes)
    batch = assert_type(registry.encrypt_many([plaintext], backend="local"), list[bytes])
    assert_type(registry.decrypt_many(batch), list[bytes])


async def use_registry_async(key: bytes, plaintext: bytes) -> None:
    local: AsyncCryptoBackend = FernetBackend(key)
    registry = BackendRegistry({"local": local}, default="local")
    encrypted = assert_type(await registry.aencrypt(plaintext, backend="local"), bytes)
    assert_type(await registry.adecrypt(encrypted), bytes)
    batch = assert_type(await registry.aencrypt_many([plaintext], backend="local"), list[bytes])
    assert_type(await registry.adecrypt_many(batch), list[bytes])


def accepted_fallbacks() -> tuple[InsecureFallbacks, ...]:
    return (
        InsecureFallbacks.AES_128_GCM,
        InsecureFallbacks.NO_TLS_VAULT,
    )
