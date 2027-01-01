from typing import assert_type

from django_cryptic_fields import (
    AESGCMBackend,
    AsyncBatchCryptoBackend,
    AsyncCryptoBackend,
    BackendRegistry,
    BatchCryptoBackend,
    CryptoBackend,
    FernetBackend,
)
from django_cryptic_fields.vault import VaultTransitBackend


def batch_capabilities(
    backend: VaultTransitBackend,
) -> tuple[BatchCryptoBackend, AsyncBatchCryptoBackend]:
    return backend, backend


def aes_registry(raw_key: bytes) -> BackendRegistry:
    backend: AsyncCryptoBackend = AESGCMBackend(key=raw_key)
    return BackendRegistry({"aes": backend}, default="aes")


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
