from decimal import Decimal
from typing import assert_type

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from django.db.models import Model, QuerySet

from django_cryptic_fields import (
    AESGCMBackend,
    AsyncBatchCryptoBackend,
    AsyncCryptoBackend,
    BackendRegistry,
    BatchCryptoBackend,
    BlindIndexKeyring,
    BlindIndexNormalization,
    CryptoBackend,
    EncryptedBigIntegerField,
    EncryptedBinaryField,
    EncryptedCharField,
    EncryptedDecimalField,
    EncryptedEmailField,
    EncryptedFloatField,
    EncryptedIntegerField,
    EncryptedJSONField,
    EncryptedSmallIntegerField,
    EncryptedTextField,
    EncryptedURLField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    InsecureFallbacks,
    KeyringSnapshot,
    MLKEM1024HPKEBackend,
    MLKEM1024HPKEEncryptor,
    RouteIdentity,
    RSAOAEP256AESGCMBackend,
    RSAOAEP256AESGCMEncryptor,
    RSAOAEPBackend,
    RSAOAEPEncryptor,
    XChaCha20Poly1305Backend,
    abulk_update_encrypted,
    bulk_update_encrypted,
)
from django_cryptic_fields.blind_indexes import BlindIndexMatch, find_blind_matches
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


async def asymmetric_contract(rsa_key: RSAPrivateKey, pq_key: MLKEM1024PrivateKey) -> None:
    raw_rsa: AsyncCryptoBackend = RSAOAEPBackend(rsa_key)
    hybrid_rsa: AsyncCryptoBackend = RSAOAEP256AESGCMBackend(rsa_key)
    hpke: AsyncCryptoBackend = MLKEM1024HPKEBackend(pq_key)
    registry = BackendRegistry({"raw": raw_rsa, "rsa": hybrid_rsa, "pq": hpke}, default="pq")
    assert_type(await registry.aencrypt(b"data"), bytes)
    assert_type(await registry.adecrypt(b"data"), bytes)
    short_writer = RSAOAEPEncryptor(rsa_key.public_key())
    jwe_writer = RSAOAEP256AESGCMEncryptor(rsa_key.public_key())
    hpke_writer = MLKEM1024HPKEEncryptor(pq_key.public_key())
    assert_type(short_writer.encrypt(b"data"), bytes)
    assert_type(await jwe_writer.aencrypt(b"data"), bytes)
    assert_type(await hpke_writer.aencrypt(b"data"), bytes)


def field_contract() -> None:
    assert_type(
        EncryptedTextField(policy="billing", purpose="invoice.memo", null=True),
        EncryptedTextField,
    )
    assert_type(
        EncryptedCharField(policy="billing", purpose="invoice.reference", max_length=80),
        EncryptedCharField,
    )


def additional_field_contracts() -> None:
    assert_type(
        EncryptedBinaryField(policy="billing", purpose="invoice.raw", max_length=80),
        EncryptedBinaryField,
    )
    assert_type(EncryptedEmailField(policy="billing", purpose="invoice.email"), EncryptedEmailField)
    assert_type(EncryptedURLField(policy="billing", purpose="invoice.url"), EncryptedURLField)
    assert_type(
        EncryptedJSONField(policy="billing", purpose="invoice.metadata", null=True),
        EncryptedJSONField,
    )
    assert_type(
        EncryptedSmallIntegerField(policy="billing", purpose="invoice.small"),
        EncryptedSmallIntegerField,
    )
    assert_type(
        EncryptedIntegerField(policy="billing", purpose="invoice.number"), EncryptedIntegerField
    )
    assert_type(
        EncryptedBigIntegerField(policy="billing", purpose="invoice.big"), EncryptedBigIntegerField
    )
    assert_type(EncryptedFloatField(policy="billing", purpose="invoice.ratio"), EncryptedFloatField)
    assert_type(
        EncryptedDecimalField(
            policy="billing", purpose="invoice.amount", max_digits=18, decimal_places=4
        ),
        EncryptedDecimalField,
    )


def field_conversion_contracts() -> None:
    assert_type(
        EncryptedBinaryField(policy="billing", purpose="invoice.raw").to_python(b"value"),
        bytes | None,
    )
    assert_type(
        EncryptedEmailField(policy="billing", purpose="invoice.email").to_python(
            "test@example.invalid"
        ),
        str | None,
    )
    assert_type(
        EncryptedURLField(policy="billing", purpose="invoice.url").to_python(
            "https://example.invalid"
        ),
        str | None,
    )
    assert_type(
        EncryptedSmallIntegerField(policy="billing", purpose="invoice.small").to_python(1),
        int | None,
    )
    assert_type(
        EncryptedIntegerField(policy="billing", purpose="invoice.number").to_python(1), int | None
    )
    assert_type(
        EncryptedBigIntegerField(policy="billing", purpose="invoice.big").to_python(1), int | None
    )
    assert_type(
        EncryptedFloatField(policy="billing", purpose="invoice.ratio").to_python(1.0), float | None
    )
    assert_type(
        EncryptedDecimalField(
            policy="billing", purpose="invoice.amount", max_digits=18, decimal_places=4
        ).to_python(Decimal("1.2300")),
        Decimal | None,
    )


def blind_index_contract(queryset: QuerySet, provisioned_key: bytes) -> None:
    policy: BlindIndexNormalization = "exact"
    assert_type(BlindIndexKeyring(active_version=1, keys={1: provisioned_key}), BlindIndexKeyring)
    assert_type(
        EncryptedTextField(policy="billing", purpose="invoice.search", blind_index=policy),
        EncryptedTextField,
    )
    for match in assert_type(
        find_blind_matches(queryset, "reference", "test"), list[BlindIndexMatch]
    ):
        assert_type(match.pk, object)
        assert_type(match.value, str)


async def encrypted_bulk_update_contract(queryset: QuerySet, rows: list[Model]) -> None:
    assert_type(bulk_update_encrypted(queryset, rows, ["memo"], batch_size=25), int)
    assert_type(await abulk_update_encrypted(queryset, rows, ["memo"]), int)
