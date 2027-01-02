"""Prepare bounded, in-memory crypto batches before committing each row through the runner."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from django.db import DatabaseError, InterfaceError

from .._envelope import EnvelopeBackend, _Binding, _Item
from ..errors import BackendUnavailableError, BatchOperationError, InvalidCiphertextError
from .row import (
    _INVALID_STORAGE,
    RowOutcome,
    _BoundScope,
    _crypto_failure,
    _db_failure,
    _no_debug_sql,
    _outside_transaction,
    _payload_route,
    _Policy,
    _Prepared,
    _Raw,
    _read,
    _replacement,
    _Storage,
    _Unavailable,
)

_MAX_BYTES = 8 * 1024 * 1024
MAX_WINDOW_ROWS = 16


@dataclass(frozen=True, slots=True, repr=False)
class PreparedRow:
    pk: object
    storage: _Storage
    envelope: EnvelopeBackend
    policy: _Policy
    prepared: _Prepared


@dataclass(frozen=True, slots=True, repr=False)
class _Entry:
    pk: object
    storage: _Storage
    raw: _Raw
    prefix: bytes = b""
    token: bytes | None = None

    def result(
        self,
        envelope: EnvelopeBackend,
        policy: _Policy,
        outcome: RowOutcome,
        replacement: bytes | None = None,
    ) -> PreparedRow:
        return PreparedRow(
            self.pk, self.storage, envelope, policy, _Prepared(self.raw, outcome, replacement)
        )


class Window:
    """Hold prepared work for one field, envelope snapshot, and bounded admission window."""

    def __init__(self, scope: _BoundScope, expected: EnvelopeBackend) -> None:
        self.scope = scope
        self.spec = scope.spec
        self.policy = scope.policy
        self.envelope = scope.resolve(expected)
        self._db = scope.storage.db
        self._entries: list[_Entry] = []
        self.max_rows = min(MAX_WINDOW_ROWS, self.envelope._limits.max_batch_items)
        self._byte_limit = min(_MAX_BYTES, self.envelope._limits.max_batch_bytes)
        self._read_room = self._decode_room = self._byte_limit
        self._single = False
        self._read_binding: _Binding | None = None
        self._read_lengths: list[int] = []

    @property
    def native(self) -> bool:
        return self.max_rows > 1 and (
            self.envelope._has_native_sync_batch(encrypt=False)
            and self.envelope._has_native_sync_batch(encrypt=True)
        )

    @property
    def admitted(self) -> int:
        return len(self._entries)

    @property
    def can_batch(self) -> bool:
        # If no logical multi-value provider call is possible, leave the
        # scalar runner's existing retry semantics in charge instead.
        return not self._single and len(self._read_lengths) > 1

    def full(self) -> bool:
        return self._single or len(self._entries) >= self.max_rows

    def _cost(
        self, value: bytes, prefix: bytes, *, encrypt: bool, prepared: _Item | None = None
    ) -> tuple[int, int] | None:
        try:
            cost = self.envelope._batch_item_cost(
                value,
                self.max_rows - 1,
                encrypt=encrypt,
                storage_prefix_bytes=len(prefix),
                prepared_read=prepared,
            )
        except Exception as exc:  # noqa: BLE001 - never emit private storage
            error = _crypto_failure(exc, reading=not encrypt)
        else:
            if cost is None:
                return None
            incoming, outgoing = cost
            if encrypt:
                return incoming, outgoing + len(prefix)
            return incoming + len(prefix), outgoing
        raise error

    def admit(self, pk: object) -> bool:
        """Admit a separately reserved primary key; a full window does not consume that key."""
        if self.full():
            return False
        storage = self.scope.for_pk(pk)
        limit = self.envelope._limits.max_token_bytes
        remaining = self._read_room if self._entries else None
        try:
            raw = _read(storage, limit, remaining=remaining)
        except (DatabaseError, InterfaceError) as exc:
            error = _db_failure(exc)
        else:
            self.scope.check()
            return self._admit(storage, pk, raw)
        raise error

    def _admit(self, storage: _Storage, pk: object, raw: _Raw) -> bool:
        if raw is _Unavailable.WINDOW_FULL:
            return False
        if raw is _Unavailable.OVERSIZED or (raw is None and not storage.field.null):
            raise InvalidCiphertextError(_INVALID_STORAGE)
        if type(raw) is not bytes:
            self._entries.append(_Entry(pk, storage, raw))
            return True

        try:
            prefix, token = storage.field._split_storage(raw, self.envelope)
            # The outer identity is only an admission hint, never a trusted
            # classification. Keep one binding and one native wire request so
            # an opaque EnvelopeBackend call cannot dispatch a second alias
            # or transport chunk after its first request revoked the fence.
            item = self.envelope._prepare(token, encrypt=False)
            binding = item.binding
            if self._read_binding is not None and binding is not self._read_binding:
                return False
            lengths = (*self._read_lengths, len(item.value))
            native = self.envelope._registry._has_native_sync_batch(binding.alias)
            one_wire = native and (
                binding.batch_group_fits is None or binding.batch_group_fits(lengths, encrypt=False)
            )
            cost = self._cost(token, prefix, encrypt=False, prepared=item)
        except Exception as exc:  # noqa: BLE001 - never emit input from provider/codec
            error = _crypto_failure(exc, reading=True)
        else:
            fits = (
                one_wire
                and cost is not None
                and cost[0] <= self._read_room
                and cost[1] <= self._decode_room
            )
            if not fits and self._entries:
                return False
            if cost is not None and fits:
                self._read_room -= cost[0]
                self._decode_room -= cost[1]
                self._read_binding = binding
                self._read_lengths.append(len(item.value))
            else:
                # A scalar-valid value may exceed a stricter batch bound.
                # This choice is made before any provider dispatch.
                self._single = True
            self._entries.append(_Entry(pk, storage, raw, prefix, token))
            return True
        raise error

    def _run(self, inputs: list[bytes], *, encrypt: bool) -> list[bytes]:
        self.scope.check()
        # Strict Vault does its normal policy/metadata/auth checks, including
        # native key version and result identity for every operation.
        try:
            if len(inputs) == 1:
                scalar = self.envelope.encrypt if encrypt else self.envelope.decrypt
                output = [scalar(inputs[0])]
            else:
                batch = self.envelope.encrypt_many if encrypt else self.envelope.decrypt_many
                output = batch(inputs)
            if (
                len(output) != len(inputs)
                or any(type(v) is not bytes for v in output)
                or (len(inputs) > 1 and sum(map(len, output)) > self._byte_limit)
            ):
                raise BackendUnavailableError("DCF migration batch result did not fit its bounds.")
        except BatchOperationError:
            raise  # Runner maps bounded reasons only. No scalar replay.
        except Exception as exc:  # noqa: BLE001 - never emit provider input or output
            error = _crypto_failure(exc, reading=not encrypt)
        else:
            _outside_transaction(self._db)
            _no_debug_sql(self._db)
            self.scope.check()
            return output
        raise error

    def _decoded(self, dispatch: Callable[[], bool]) -> list[bytes] | None:
        tokens = [entry.token for entry in self._entries if entry.token is not None]
        if not tokens:
            return []
        if not dispatch():
            return None
        return self._run(tokens, encrypt=False)

    def prepare(self, dispatch: Callable[[], bool]) -> tuple[PreparedRow, ...]:
        """Prepare a contiguous row prefix; do not make results available for commit on failure."""
        if not self._entries:
            return ()
        decoded = self._decoded(dispatch)
        if decoded is None:
            return ()

        # Authenticate the storage and decode the field's codec losslessly;
        # use its exact authenticated encoded bytes, not a round trip through
        # normalized Python values. Even a header marked target/non-source
        # cannot become a counted outcome without this verification.
        try:
            selected, writes = self._plan_replacements(decoded)
            del decoded
        except Exception as exc:  # noqa: BLE001 - no codec/provider diagnostics
            error = _crypto_failure(exc, reading=True)
        else:
            if not writes:
                return tuple(selected)
            if not dispatch():
                return ()
            ciphertexts = self._run([value for _, value in writes], encrypt=True)
            return self._finish_replacements(selected, writes, ciphertexts)
        raise error

    def _plan_replacements(
        self, decoded: list[bytes]
    ) -> tuple[list[PreparedRow], list[tuple[int, bytes]]]:
        envelope, policy = self.envelope, self.policy
        selected: list[PreparedRow] = []
        writes: list[tuple[int, bytes]] = []
        plaintexts = iter(decoded)
        input_room = output_room = self._byte_limit
        binding = envelope._bindings[envelope._keyring.active_alias]
        write_lengths: list[int] = []
        for entry in self._entries:
            write_value: bytes | None = None
            if entry.token is None:
                outcome = RowOutcome.NULL if entry.raw is None else RowOutcome.MISSING
            else:
                field = entry.storage.field
                payload = field._verify_storage(entry.prefix, next(plaintexts))
                route = _payload_route(field, envelope, entry.token, payload)
                if route == self.spec.target:
                    outcome = RowOutcome.ALREADY_TARGET
                elif route != self.spec.source:
                    outcome = RowOutcome.OTHER_ROUTE
                else:
                    outcome = RowOutcome.MIGRATED
                    write_value = entry.prefix + payload

            if write_value is not None:
                cost = self._cost(write_value, entry.prefix, encrypt=True)
                length = binding.inner_prefix_size + len(write_value)
                one_wire = binding.batch_group_fits is None or binding.batch_group_fits(
                    (*write_lengths, length), encrypt=True
                )
                fits = (
                    one_wire
                    and cost is not None
                    and cost[0] <= input_room
                    and cost[1] <= output_room
                )
                if not fits and writes:
                    # Only commit/release the prepared prefix. Re-read the
                    # remaining PKs with fresh permits; never cache plaintext.
                    break
                writes.append((len(selected), write_value))
                if cost is not None and fits:
                    input_room -= cost[0]
                    output_room -= cost[1]
                    write_lengths.append(length)
                else:
                    # First source value is scalar-only under the batch caps.
                    selected.append(entry.result(envelope, policy, outcome))
                    break
            selected.append(entry.result(envelope, policy, outcome))
        return selected, writes

    def _finish_replacements(
        self, rows: list[PreparedRow], writes: list[tuple[int, bytes]], ciphertexts: list[bytes]
    ) -> tuple[PreparedRow, ...]:
        try:
            for (position, _), token in zip(writes, ciphertexts, strict=True):
                entry = self._entries[position]
                replacement = _replacement(self.spec, self.envelope, entry.prefix, token)
                rows[position] = entry.result(
                    self.envelope, self.policy, RowOutcome.MIGRATED, replacement
                )
        except Exception as exc:  # noqa: BLE001 - never emit provider result
            error = _crypto_failure(exc, reading=False)
        else:
            return tuple(rows)
        raise error
