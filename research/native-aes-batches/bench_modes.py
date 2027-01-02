"""Isolated comparison adapters, never production integration.

Only a short-lived benchmark/test interpreter patches the installed exact built-in
AES backend class. This exercises the real registry/keyring/envelope pathways
without adding an import, backend, or dependency to the production package.
"""

from __future__ import annotations

from asyncio import to_thread
from collections.abc import Sequence
from contextlib import ExitStack, contextmanager
from itertools import islice
from os import urandom
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from django_cryptic_fields import AESGCMBackend, BatchFailureReason, BatchOperationError
from django_cryptic_fields._bytes import base_bytes, is_bytes
from django_cryptic_fields._pqc_policy import check_direct_backend
from django_cryptic_fields.aead import _AAD

MAX_ITEMS = 1024
MAX_ITEM_BYTES = 16 * 1024 * 1024 + 512
MAX_BATCH_BYTES = 64 * 1024 * 1024
OVERHEAD = 28
NONCE_BYTES = 12


def admit(values: Sequence[bytes], *, encrypt: bool) -> tuple[bytes, ...]:
    """Check actual byte buffers and both aggregate bounds before native work."""
    if not isinstance(values, Sequence) or isinstance(values, (bytes, str, bytearray, memoryview)):
        raise TypeError("Research batch input must be a sequence of bytes.")
    input_size = output_size = 0
    items = []
    for index, item in enumerate(islice(values, MAX_ITEMS + 1)):
        if index == MAX_ITEMS:
            raise BatchOperationError(())
        if not is_bytes(item):
            raise TypeError("Research batch item must be bytes.")
        size = bytes.__len__(item)
        if size > MAX_ITEM_BYTES + (0 if encrypt else OVERHEAD):
            raise BatchOperationError((index,))
        input_size += size
        output_size += size + OVERHEAD if encrypt else max(0, size - OVERHEAD)
        if max(input_size, output_size) > MAX_BATCH_BYTES:
            raise BatchOperationError(())
        items.append(base_bytes(item))
    return tuple(items)


def python_kernel(cipher, items: tuple[bytes, ...], *, encrypt: bool) -> list[bytes]:
    """Optimized Python baseline: one OS RNG draw, one existing AESGCM object.

    This is still PyCA's native AES implementation, not a pure Python cipher.
    No policy, input or output cap is removed from the comparison adapter.
    """
    result = []
    if encrypt:
        try:
            nonces = urandom(len(items) * NONCE_BYTES)
        except OSError:
            failure = BatchOperationError((), reason=BatchFailureReason.BACKEND_UNAVAILABLE)
            raise failure from None
        for index, item in enumerate(items):
            nonce = nonces[index * NONCE_BYTES : (index + 1) * NONCE_BYTES]
            try:
                result.append(nonce + cipher.encrypt(nonce, item, _AAD))
            except Exception:
                failure = BatchOperationError((index,))
                raise failure from None
    else:
        for index, item in enumerate(items):
            try:
                if len(item) < OVERHEAD:
                    raise InvalidTag()
                result.append(cipher.decrypt(item[:NONCE_BYTES], item[NONCE_BYTES:], _AAD))
            except InvalidTag:
                failure = BatchOperationError(
                    (index,), reason=BatchFailureReason.INVALID_CIPHERTEXT
                )
                raise failure from None
            except Exception:
                failure = BatchOperationError((index,))
                raise failure from None
    return result


def native_kernel(cipher, items: tuple[bytes, ...], *, encrypt: bool) -> list[bytes]:
    from dcf_native_aes_research import NativeBatchError

    try:
        result = cipher.encrypt_many(items) if encrypt else cipher.decrypt_many(items)
    except NativeBatchError as error:
        # Never pass unchecked native diagnostics to DCF. Unknown failure has no
        # attributable item, and must not retry or fall back to Python.
        fields = error.args
        if (
            len(fields) == 2
            and (fields[0] is None or type(fields[0]) is int and 0 <= fields[0] < len(items))
            and type(fields[1]) is str
            and fields[1] in {"operation_failed", "backend_unavailable", "invalid_ciphertext"}
        ):
            indices = () if fields[0] is None else (fields[0],)
            failure = BatchOperationError(indices, reason=BatchFailureReason(fields[1]))
        else:
            failure = BatchOperationError((), reason=BatchFailureReason.INVALID_RESULT)
    except Exception:
        failure = BatchOperationError((), reason=BatchFailureReason.BACKEND_UNAVAILABLE)
    else:
        # The registry also verifies count/type. Validate the integrated output
        # against AES's exact expansion/contraction contract for every item.
        if type(result) is not list or len(result) != len(items):
            raise BatchOperationError(
                tuple(range(len(items))), reason=BatchFailureReason.INVALID_RESULT
            )
        for i, (source, output) in enumerate(zip(items, result, strict=True)):
            expected = len(source) + OVERHEAD if encrypt else len(source) - OVERHEAD
            if type(output) is not bytes or len(output) != expected:
                raise BatchOperationError((i,), reason=BatchFailureReason.INVALID_RESULT)
        return result
    raise failure from None


class _NativeComparisonCipher:
    """Preserve the exact scalar path while experimenting with native batches."""

    def __init__(self, scalar, key: bytes) -> None:
        from dcf_native_aes_research import NativeAes

        self.scalar = scalar
        self.native = NativeAes(key)

    def encrypt(self, nonce, plaintext, aad):
        return self.scalar.encrypt(nonce, plaintext, aad)

    def decrypt(self, nonce, ciphertext, aad):
        return self.scalar.decrypt(nonce, ciphertext, aad)


def _batch(self, values: Sequence[bytes], *, encrypt: bool, mode: str) -> list[bytes]:
    # The actual resolver/registry/adapter enforces all trusted routes too.
    # The research assumes fixed process-lifetime security configuration,
    # checks before and after each batch, and never modifies scalar policy.
    check_direct_backend(self, AESGCMBackend)
    items = admit(values, encrypt=encrypt)
    if mode == "native":
        if not isinstance(self._cipher, _NativeComparisonCipher):
            raise BatchOperationError((), reason=BatchFailureReason.BACKEND_UNAVAILABLE)
        result = native_kernel(self._cipher.native, items, encrypt=encrypt)
    else:
        result = python_kernel(self._cipher, items, encrypt=encrypt)
        for i, (source, output) in enumerate(zip(items, result, strict=True)):
            expected = len(source) + OVERHEAD if encrypt else len(source) - OVERHEAD
            if type(output) is not bytes or len(output) != expected:
                raise BatchOperationError((i,), reason=BatchFailureReason.INVALID_RESULT)
    check_direct_backend(self, AESGCMBackend)
    return result


@contextmanager
def comparison_mode(mode: str):
    """Only a process running this research harness enters this context.

    Do not copy this monkey patch into application startup or a deployed worker.
    The production class is restored on exit; each measured case runs in a fresh
    interpreter. Native load failures are fatal rather than silently selecting
    a different implementation.
    """
    if mode == "current":
        yield
        return
    if mode not in {"python", "native"}:
        raise ValueError("Unknown comparison mode.")

    def encrypt_many(self, values):
        return _batch(self, values, encrypt=True, mode=mode)

    def decrypt_many(self, values):
        return _batch(self, values, encrypt=False, mode=mode)

    async def aencrypt_many(self, values):
        return await to_thread(encrypt_many, self, values)

    async def adecrypt_many(self, values):
        return await to_thread(decrypt_many, self, values)

    with ExitStack() as stack:
        if mode == "native":
            from dcf_native_aes_research import NativeAes  # noqa: F401 - fail before dispatch

            original_init = AESGCMBackend.__init__

            def native_init(self, key):
                original_init(self, key)
                self._cipher = _NativeComparisonCipher(self._cipher, key)

            stack.enter_context(patch.object(AESGCMBackend, "__init__", native_init))
        for name, method in (
            ("encrypt_many", encrypt_many),
            ("decrypt_many", decrypt_many),
            ("aencrypt_many", aencrypt_many),
            ("adecrypt_many", adecrypt_many),
        ):
            stack.enter_context(patch.object(AESGCMBackend, name, method, create=True))
        yield
