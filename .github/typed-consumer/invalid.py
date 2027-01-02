from django_cryptic_fields import (
    BackendRegistry,
    EncryptedCharField,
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
