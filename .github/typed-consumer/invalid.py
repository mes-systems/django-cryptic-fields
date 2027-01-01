from django_cryptic_fields import BackendRegistry, MLKEM1024HPKEEncryptor, RSAOAEPEncryptor


def reject_text(registry: BackendRegistry) -> None:
    registry.encrypt("not bytes")


def reject_public_hpke(writer: MLKEM1024HPKEEncryptor) -> None:
    BackendRegistry({"writer": writer}, default="writer")


def reject_public_rsa(writer: RSAOAEPEncryptor) -> None:
    BackendRegistry({"writer": writer}, default="writer")
