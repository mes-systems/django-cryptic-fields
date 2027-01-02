"""Authenticate DCF envelope metadata and payloads using explicitly configured native backends."""

from asyncio import to_thread
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from types import MappingProxyType
from typing import Protocol

from ._bytes import base_bytes, is_bytes
from ._envelope_codec import (
    EnvelopeSuite,
    RouteIdentity,
    _authenticated_payload_offset,
    encode_header,
    encode_inner,
    split_envelope,
)
from ._keyring import KeyringSnapshot
from ._pqc_policy import check_direct_backend, force_nist_pqc_guidance
from .aead import AESGCMBackend
from .core import BackendRegistry, CryptoBackend
from .errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    InvalidCiphertextError,
)
from .fernet import FernetBackend
from .hpke import MLKEM1024HPKEBackend
from .rsa import RSAOAEP256AESGCMBackend

_MIB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class EnvelopeLimits:
    """Bound per-value plaintext bytes, complete ciphertext tokens, and batch sizes.

    max_batch_bytes limits aggregate input and output separately. These are
    application admission limits, not remote request-buffer limits. Individual
    backends may enforce smaller wire limits.
    """

    max_plaintext_bytes: int = _MIB
    max_token_bytes: int = 2 * _MIB
    max_batch_items: int = 256
    max_batch_bytes: int = 8 * _MIB

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.max_plaintext_bytes, 16 * _MIB),
            (self.max_token_bytes, 32 * _MIB),
            (self.max_batch_items, 1024),
            (self.max_batch_bytes, 64 * _MIB),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ConfigurationError("Invalid DCF envelope limits.")


class _BatchPreflight(Protocol):
    def __call__(self, values: tuple[bytes, ...], *, encrypt: bool) -> None: ...


class _BatchItemBound(Protocol):
    def __call__(self, length: int, index: int, *, encrypt: bool) -> int | None: ...


class _BatchGroupFits(Protocol):
    def __call__(self, lengths: tuple[int, ...], *, encrypt: bool) -> bool: ...


@dataclass(frozen=True, slots=True, repr=False)
class _Binding:
    route: RouteIdentity
    alias: str
    header: bytes
    inner_prefix_size: int
    check_ciphertext: Callable[[bytes], None]
    ciphertext_size: Callable[[int], int] | None = None
    check_batch: _BatchPreflight | None = None
    batch_item_bound: _BatchItemBound | None = None
    batch_group_fits: _BatchGroupFits | None = None


def _bind(
    route: RouteIdentity, alias: str, backend: CryptoBackend, policy_id: str, purpose: str
) -> _Binding:
    header = encode_header(route)
    prefix_size = len(
        encode_inner(b"", route, policy_id=policy_id, purpose=purpose, max_plaintext_bytes=0)
    )
    if route.suite is EnvelopeSuite.FERNET and type(backend) is FernetBackend:
        return _Binding(
            route,
            alias,
            header,
            prefix_size,
            backend._preflight_envelope_ciphertext,
            backend._envelope_ciphertext_bound,
        )
    if route.suite is EnvelopeSuite.AES_256_GCM and type(backend) is AESGCMBackend:
        return _Binding(
            route,
            alias,
            header,
            prefix_size,
            backend._preflight_envelope_ciphertext,
            backend._envelope_ciphertext_bound,
        )
    if route.suite is EnvelopeSuite.VAULT_TRANSIT:
        # Keep the optional provider out of the local-only import path.
        from .vault import VaultTransitBackend

        if type(backend) is VaultTransitBackend:
            return _Binding(
                route,
                alias,
                header,
                prefix_size,
                backend._preflight_envelope_ciphertext,
                check_batch=backend._preflight_envelope_batch,
                batch_item_bound=backend._envelope_batch_item_bound,
                batch_group_fits=backend._envelope_batch_group_fits,
            )
    if route.suite is EnvelopeSuite.XCHACHA20_POLY1305:
        from .xchacha import XChaCha20Poly1305Backend

        if type(backend) is XChaCha20Poly1305Backend:
            return _Binding(
                route,
                alias,
                header,
                prefix_size,
                backend._preflight_envelope_ciphertext,
                backend._envelope_ciphertext_bound,
            )
    if (
        route.suite is EnvelopeSuite.RSA_OAEP_256_AES_256_GCM
        and type(backend) is RSAOAEP256AESGCMBackend
    ):
        return _Binding(
            route,
            alias,
            header,
            prefix_size,
            backend._preflight_envelope_ciphertext,
            backend._envelope_ciphertext_bound,
        )
    if (
        route.suite is EnvelopeSuite.MLKEM1024_HPKE_AES_256_GCM
        and type(backend) is MLKEM1024HPKEBackend
    ):
        return _Binding(
            route,
            alias,
            header,
            prefix_size,
            backend._preflight_envelope_ciphertext,
            backend._envelope_ciphertext_bound,
        )
    raise ConfigurationError("Invalid DCF envelope backend binding.")


@dataclass(frozen=True, slots=True, repr=False)
class _Item:
    binding: _Binding
    value: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _Group:
    binding: _Binding
    positions: tuple[int, ...]
    values: tuple[bytes, ...]


class _InvalidResult(BackendUnavailableError):
    """The selected backend returned bytes that cannot be admitted."""


class _BatchBudgetError(ValueError):
    pass


def _budget_error(indices: tuple[int, ...] = ()) -> BatchOperationError:
    return BatchOperationError(indices, reason=BatchFailureReason.OPERATION_FAILED)


def _remap(error: BatchOperationError, positions: tuple[int, ...]) -> BatchOperationError:
    # Preserve unknown positions. Earlier groups may already have run; omitted
    # indices are not proof that any individual operation succeeded.
    if any(index >= len(positions) for index in error.indices):
        return BatchOperationError((), reason=BatchFailureReason.INVALID_RESULT)
    return BatchOperationError(
        tuple(positions[index] for index in error.indices), reason=error.reason
    )


@dataclass(frozen=True, slots=True, repr=False, eq=False, init=False)
class EnvelopeBackend:
    """Encrypt and decrypt DCF v1 envelopes with one active write route.

    The trusted keyring maps each route to one supported, built-in backend. Bind
    policy_id and purpose to the application domain; decryption checks the
    selected route and both identifiers inside the authenticated native ciphertext.
    The outer route header is not trusted before authentication. No fallback is
    attempted, and an envelope is not inherently bound to a row or sender.

    Provision separate key material for distinct routes and enforce each key's
    usage and nonce budget. Distinct Python objects do not prove distinct keys.
    Stage and activate routes by constructing a new adapter for later operations.

    Batch operations preserve input order, including duplicates. An error returns
    no partial results; it does not prove that earlier provider work did not occur.
    """

    _keyring: KeyringSnapshot
    _registry: BackendRegistry
    _bindings: Mapping[str, _Binding]
    _policy_id: str
    _purpose: str
    _limits: EnvelopeLimits

    def __init__(
        self,
        *,
        keyring: KeyringSnapshot,
        backends: Mapping[str, CryptoBackend],
        policy_id: str,
        purpose: str,
        limits: EnvelopeLimits = EnvelopeLimits(),
    ) -> None:
        check_direct_backend(self, EnvelopeBackend)
        if type(keyring) is not KeyringSnapshot or type(limits) is not EnvelopeLimits:
            raise ConfigurationError("Invalid DCF envelope configuration.")
        if not isinstance(backends, Mapping):
            raise ConfigurationError("Invalid DCF envelope backend mapping.")

        aliases = set(keyring.routes.values())
        copied: dict[str, CryptoBackend] = {}
        identities: set[int] = set()
        for alias, backend in backends.items():
            if (
                type(alias) is not str
                or alias not in aliases
                or alias in copied
                or id(backend) in identities
            ):
                raise ConfigurationError("Invalid DCF envelope backend binding.")
            copied[alias] = backend
            identities.add(id(backend))
        if copied.keys() != aliases:
            raise ConfigurationError("Invalid DCF envelope backend mapping.")
        bindings = {
            alias: _bind(route, alias, copied[alias], policy_id, purpose)
            for route, alias in keyring.routes.items()
        }

        object.__setattr__(self, "_keyring", keyring)
        object.__setattr__(self, "_registry", BackendRegistry(copied, default=keyring.active_alias))
        object.__setattr__(self, "_bindings", MappingProxyType(bindings))
        object.__setattr__(self, "_policy_id", policy_id)
        object.__setattr__(self, "_purpose", purpose)
        object.__setattr__(self, "_limits", limits)

    def _check_policy(self) -> None:
        if force_nist_pqc_guidance():
            if type(self) is not EnvelopeBackend:
                raise ConfigurationError("Envelope subclass is not permitted by the DCF policy.")
            self._registry._check_strict_routes()

    def _encryption_size(self, binding: _Binding, value: bytes) -> int | None:
        plaintext_size = bytes.__len__(value)
        if plaintext_size > self._limits.max_plaintext_bytes:
            raise ValueError("Plaintext exceeds DCF byte limit.")
        output_size = None
        if binding.ciphertext_size is not None:
            output_size = len(binding.header) + binding.ciphertext_size(
                binding.inner_prefix_size + plaintext_size
            )
        if (
            len(binding.header) >= self._limits.max_token_bytes
            or output_size is not None
            and output_size > self._limits.max_token_bytes
        ):
            raise ValueError("Envelope exceeds DCF token limit.")
        return output_size

    def _encode(self, binding: _Binding, value: bytes) -> bytes:
        return encode_inner(
            base_bytes(value),
            binding.route,
            policy_id=self._policy_id,
            purpose=self._purpose,
            max_plaintext_bytes=self._limits.max_plaintext_bytes,
        )

    def _prepare(self, value: bytes, *, encrypt: bool, batch: bool = False) -> _Item:
        if not is_bytes(value):
            raise TypeError("DCF envelope input must be bytes.")
        if encrypt:
            binding = self._bindings[self._keyring.active_alias]
            self._encryption_size(binding, value)
            return _Item(binding, self._encode(binding, value))

        if bytes.__len__(value) > self._limits.max_token_bytes:
            raise InvalidCiphertextError("Invalid DCF envelope.")
        route, body = split_envelope(
            base_bytes(value), max_token_bytes=self._limits.max_token_bytes
        )
        binding = self._bindings[self._keyring.resolve(route)]
        if binding.ciphertext_size is not None:
            # Local ciphertext sizes give conservative bounds before any backend
            # work, but only authentication and inner decoding establish the
            # exact plaintext length and context (Fernet padding is ambiguous).
            size = binding.ciphertext_size
            if not (
                size(binding.inner_prefix_size)
                <= len(body)
                <= size(binding.inner_prefix_size + self._limits.max_plaintext_bytes)
            ):
                raise InvalidCiphertextError("Invalid DCF envelope.")
        if not batch or binding.check_batch is None:
            binding.check_ciphertext(body)
        return _Item(binding, body)

    def _finish(
        self, binding: _Binding, value: bytes, *, encrypt: bool, remaining: int | None = None
    ) -> bytes:
        if type(value) is not bytes:
            raise _InvalidResult("Invalid DCF backend result.")
        if encrypt:
            size = len(binding.header) + len(value)
            if not value or size > self._limits.max_token_bytes:
                raise _InvalidResult("Invalid DCF backend result.")
            try:
                binding.check_ciphertext(value)
            except InvalidCiphertextError:
                raise _InvalidResult("Invalid DCF backend result.") from None
            if remaining is not None and size > remaining:
                raise _BatchBudgetError("DCF batch result exceeds byte limit.")
            return binding.header + value

        offset = _authenticated_payload_offset(
            value,
            binding.route,
            policy_id=self._policy_id,
            purpose=self._purpose,
            max_plaintext_bytes=self._limits.max_plaintext_bytes,
        )
        if remaining is not None and len(value) - offset > remaining:
            raise _BatchBudgetError("DCF batch result exceeds byte limit.")
        return value[offset:]

    def encrypt(self, plaintext: bytes) -> bytes:
        """Return a DCF v1 token for plaintext bytes using the active write route."""
        self._check_policy()
        item = self._prepare(plaintext, encrypt=True)
        return self._finish(
            item.binding,
            self._registry.encrypt(item.value, backend=item.binding.alias),
            encrypt=True,
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Return plaintext only after authenticating the selected route, policy, purpose, and payload."""
        self._check_policy()
        item = self._prepare(ciphertext, encrypt=False)
        return self._finish(
            item.binding,
            self._registry.decrypt(item.value, backend=item.binding.alias),
            encrypt=False,
        )

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Encrypt to the active route without running blocking envelope preparation on the event loop."""
        self._check_policy()
        item = await to_thread(self._prepare, plaintext, encrypt=True)
        result = await self._registry.aencrypt(item.value, backend=item.binding.alias)
        return await to_thread(self._finish, item.binding, result, encrypt=True)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt and validate the same envelope as decrypt() using the asynchronous backend path."""
        self._check_policy()
        item = await to_thread(self._prepare, ciphertext, encrypt=False)
        result = await self._registry.adecrypt(item.value, backend=item.binding.alias)
        return await to_thread(self._finish, item.binding, result, encrypt=False)

    def _snapshot(self, values: Sequence[bytes], *, encrypt: bool) -> tuple[bytes, ...]:
        if not isinstance(values, Sequence) or isinstance(
            values, (bytes, bytearray, memoryview, str)
        ):
            raise TypeError("DCF batch input must be a sequence of bytes.")
        items: list[bytes] = []
        total = 0
        # The sequence may implement iteration/length itself. Never trust a
        # custom length hint or materialize an unbounded sequence.
        for index, value in enumerate(islice(values, self._limits.max_batch_items + 1)):
            if index >= self._limits.max_batch_items:
                raise _budget_error()
            if not is_bytes(value):
                raise TypeError(f"DCF batch item at index {index} must be bytes.")
            size = bytes.__len__(value)
            if encrypt and size > self._limits.max_plaintext_bytes:
                raise _budget_error((index,))
            if not encrypt and size > self._limits.max_token_bytes:
                raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_CIPHERTEXT)
            total += size
            if total > self._limits.max_batch_bytes:
                raise _budget_error()
            items.append(value)
        return tuple(items)

    def _plan(self, items: tuple[bytes, ...], *, encrypt: bool) -> tuple[_Group, ...]:
        if not items:
            return ()
        groups: dict[_Binding, list[tuple[int, bytes]]] = {}
        if encrypt:
            binding = self._bindings[self._keyring.active_alias]
            predicted = 0
            # The active local backend has an exact ciphertext size. Admit the
            # entire aggregate before materializing any framed plaintext.
            for index, value in enumerate(items):
                try:
                    predicted += self._encryption_size(binding, value) or 0
                except ValueError:
                    failure = _budget_error((index,))
                else:
                    if predicted > self._limits.max_batch_bytes:
                        raise _budget_error()
                    continue
                raise failure from None
            groups[binding] = [
                (index, self._encode(binding, value)) for index, value in enumerate(items)
            ]
        else:
            for index, value in enumerate(items):
                try:
                    item = self._prepare(value, encrypt=False, batch=True)
                except InvalidCiphertextError:
                    failure = BatchOperationError(
                        (index,), reason=BatchFailureReason.INVALID_CIPHERTEXT
                    )
                else:
                    groups.setdefault(item.binding, []).append((index, item.value))
                    continue
                raise failure from None

        planned: list[_Group] = []
        # Every group's local validation must succeed before any group dispatch.
        for binding, rows in groups.items():
            positions = tuple(index for index, _ in rows)
            group = _Group(binding, positions, tuple(value for _, value in rows))
            if binding.check_batch is not None:
                try:
                    binding.check_batch(group.values, encrypt=encrypt)
                except BatchOperationError as exc:
                    failure = _remap(exc, positions)
                else:
                    planned.append(group)
                    continue
                raise failure from None
            planned.append(group)

        return tuple(planned)

    def _has_native_sync_batch(self, *, encrypt: bool) -> bool:
        if encrypt:
            return self._registry._has_native_sync_batch(self._keyring.active_alias)
        return any(self._registry._has_native_sync_batch(alias) for alias in self._bindings)

    def _batch_item_cost(
        self,
        value: bytes,
        index: int,
        *,
        encrypt: bool,
        storage_prefix_bytes: int,
        prepared_read: _Item | None = None,
    ) -> tuple[int, int] | None:
        """Calculate local ORM admission cost and a result-size upper bound.

        None means the item exceeds the native batch single-item wire budget,
        not that the provider failed. A supported scalar path can handle it.
        Batch output limits remain separate from per-value limits.
        """
        if encrypt:
            binding = self._bindings[self._keyring.active_alias]
            sized_output = self._encryption_size(binding, value)
            if (
                storage_prefix_bytes
                and sized_output is not None
                and sized_output + storage_prefix_bytes > self._limits.max_token_bytes
            ):
                raise ValueError("Blind indexed token exceeds DCF field byte limit.")
            output = sized_output or self._limits.max_token_bytes
            native_size = binding.inner_prefix_size + len(value)
        else:
            item = (
                prepared_read if prepared_read is not None else self._prepare(value, encrypt=False)
            )
            binding = item.binding
            native_size = len(item.value)
            # All shipped local routes with known ciphertext sizing expand
            # their input. This also covers Fernet's ambiguous padding.
            output = self._limits.max_plaintext_bytes
            if binding.ciphertext_size is not None:
                output = min(output, native_size)
        if binding.batch_item_bound is not None:
            native_output = binding.batch_item_bound(native_size, index, encrypt=encrypt)
            if native_output is None:
                return None
            # This is a conservative share of the aggregate transport bound,
            # not a bound on a specific result inside a multi-item response.
            output = native_output + (len(binding.header) if encrypt else 0)
        return len(value), output

    def _plan_sequence(self, values: Sequence[bytes], *, encrypt: bool) -> tuple[_Group, ...]:
        return self._plan(self._snapshot(values, encrypt=encrypt), encrypt=encrypt)

    async def _aplan(self, values: Sequence[bytes], *, encrypt: bool) -> tuple[_Group, ...]:
        if type(values) is list or type(values) is tuple:
            # Snapshot mutable builtins before yielding to the caller. No custom
            # application callbacks run here; all framing/native planning is off-loop.
            items = self._snapshot(values, encrypt=encrypt)
            return await to_thread(self._plan, items, encrypt=encrypt)
        # Custom iteration may block; the worker does local planning only.
        return await to_thread(self._plan_sequence, values, encrypt=encrypt)

    def _admit_group(
        self,
        group: _Group,
        result: list[bytes],
        output: list[bytes],
        remaining: int,
        *,
        encrypt: bool,
    ) -> int:
        for position, value in zip(group.positions, result, strict=True):
            try:
                decoded = self._finish(group.binding, value, encrypt=encrypt, remaining=remaining)
            except InvalidCiphertextError:
                failure = BatchOperationError(
                    (position,), reason=BatchFailureReason.INVALID_CIPHERTEXT
                )
            except _InvalidResult:
                failure = BatchOperationError((position,), reason=BatchFailureReason.INVALID_RESULT)
            except _BatchBudgetError:
                failure = _budget_error()
            else:
                output[position] = decoded
                remaining -= len(decoded)
                continue
            raise failure from None
        return remaining

    def _many(self, values: Sequence[bytes], *, encrypt: bool) -> list[bytes]:
        self._check_policy()
        groups = self._plan_sequence(values, encrypt=encrypt)
        operation = self._registry.encrypt_many if encrypt else self._registry.decrypt_many
        output = [b""] * sum(len(group.positions) for group in groups)
        remaining = self._limits.max_batch_bytes
        for group in groups:
            try:
                result = operation(group.values, backend=group.binding.alias)
            except BatchOperationError as exc:
                failure = _remap(exc, group.positions)
            else:
                remaining = self._admit_group(group, result, output, remaining, encrypt=encrypt)
                continue
            raise failure from None
        return output

    async def _amany(self, values: Sequence[bytes], *, encrypt: bool) -> list[bytes]:
        self._check_policy()
        groups = await self._aplan(values, encrypt=encrypt)
        operation = self._registry.aencrypt_many if encrypt else self._registry.adecrypt_many
        output = [b""] * sum(len(group.positions) for group in groups)
        remaining = self._limits.max_batch_bytes
        for group in groups:
            try:
                result = await operation(group.values, backend=group.binding.alias)
            except BatchOperationError as exc:
                failure = _remap(exc, group.positions)
            else:
                remaining = await to_thread(
                    self._admit_group, group, result, output, remaining, encrypt=encrypt
                )
                continue
            raise failure from None
        return output

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        """Encrypt a bounded sequence using the active route and return tokens in input order."""
        return self._many(plaintexts, encrypt=True)

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        """Decrypt a bounded sequence using its configured routes and return values in input order."""
        return self._many(ciphertexts, encrypt=False)

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        """Asynchronously encrypt a bounded sequence with the same limits and order as encrypt_many()."""
        return await self._amany(plaintexts, encrypt=True)

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        """Asynchronously decrypt a bounded sequence with the same limits and order as decrypt_many()."""
        return await self._amany(ciphertexts, encrypt=False)
