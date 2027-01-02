"""Nonsecret delivery types shared by the optional migration executors."""

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    reserved: int
    published: int
    publication_uncertain: int


def canonical_uuid(value: object) -> UUID | None:
    if type(value) is not str or len(value) != 36:
        return None
    try:
        identifier = UUID(value)
    except ValueError:
        return None
    return identifier if str(identifier) == value else None
