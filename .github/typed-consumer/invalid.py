from django_cryptic_fields import (
    BackendRegistry,
    BlindIndexKeyring,
    EncryptedBinaryField,
    EncryptedCharField,
    EncryptedDecimalField,
    EncryptedTextField,
    MLKEM1024HPKEEncryptor,
    RSAOAEPEncryptor,
)


def reject_text(registry: BackendRegistry) -> None:
    registry.encrypt("not bytes")


def reject_public_hpke(writer: MLKEM1024HPKEEncryptor) -> None:
    BackendRegistry({"writer": writer}, default="writer")


def reject_public_rsa(writer: RSAOAEPEncryptor) -> None:
    BackendRegistry({"writer": writer}, default="writer")


def reject_field_identity() -> None:
    EncryptedTextField(policy=123, purpose="billing.memo")


def reject_char_length() -> None:
    EncryptedCharField(policy="billing", purpose="billing.ref", max_length="80")


def reject_binary_length() -> None:
    EncryptedBinaryField(policy="billing", purpose="invoice.raw", max_length="80")


def reject_decimal_scale() -> None:
    EncryptedDecimalField(
        policy="billing", purpose="invoice.amount", max_digits=18, decimal_places="4"
    )


def reject_index_key() -> None:
    BlindIndexKeyring(active_version=1, keys={1: "not bytes"})


def reject_index_normalization() -> None:
    EncryptedTextField(policy="billing", purpose="invoice.search", blind_index="unsupported")


def reject_bulk_update_input() -> None:
    from django_cryptic_fields import bulk_update_encrypted

    bulk_update_encrypted(None, (), ["memo"])
