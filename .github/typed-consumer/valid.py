from typing import assert_type

from django_cryptic_fields import AsyncCryptoBackend, BackendRegistry, CryptoBackend, FernetBackend


def use_registry(key: bytes, plaintext: bytes) -> None:
    local: CryptoBackend = FernetBackend(key)
    registry = BackendRegistry({"local": local}, default="local")
    encrypted = assert_type(registry.encrypt(plaintext, backend="local"), bytes)
    assert_type(registry.decrypt(encrypted), bytes)


async def use_registry_async(key: bytes, plaintext: bytes) -> None:
    local: AsyncCryptoBackend = FernetBackend(key)
    registry = BackendRegistry({"local": local}, default="local")
    encrypted = assert_type(await registry.aencrypt(plaintext, backend="local"), bytes)
    assert_type(await registry.adecrypt(encrypted), bytes)
