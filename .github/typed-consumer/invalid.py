from django_cryptic_fields import BackendRegistry


def reject_text(registry: BackendRegistry) -> None:
    registry.encrypt("not bytes")
