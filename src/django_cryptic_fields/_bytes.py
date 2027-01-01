"""Shared admission rule at the public bytes boundary."""

from typing import TypeGuard


def is_bytes(value: object) -> TypeGuard[bytes]:
    # Accept real subclasses without consulting a proxy's __class__ property.
    return issubclass(type(value), bytes)


def base_bytes(value: bytes) -> bytes:
    """Read an admitted byte buffer without invoking subclass overrides."""
    return value if type(value) is bytes else bytes.__getitem__(value, slice(None))
