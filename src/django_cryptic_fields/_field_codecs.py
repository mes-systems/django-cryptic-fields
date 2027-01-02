"""Encode and validate bounded JSON values for encrypted fields and Django forms."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from typing import TypeAlias

_JSON_V1 = b"DCF-field:json\x01"
_MAX_DEPTH = 64
_MAX_INTEGER_DIGITS = 512
_MAX_INTEGER = 10**_MAX_INTEGER_DIGITS - 1
# Largest plaintext budget supported by EnvelopeLimits. Forms have no
# resolver access; persistence still enforces the binding's actual limit.
_JSON_LIMIT = 16 * 1024 * 1024
_INVALID_JSON = "Invalid DCF encrypted JSON value."
_JSON_SIZE = "JSON exceeds DCF field byte limit."
_JSONValue: TypeAlias = "str | bool | int | float | None | list[_JSONValue] | dict[str, _JSONValue]"


def _emit_json(
    value: object, append: Callable[[bytes], None], remaining: Callable[[], int], depth: int
) -> None:
    if type(value) is str:
        if len(value) + 2 > remaining():
            raise ValueError(_JSON_SIZE)
        # Keep individual UTF-8 allocations bounded even for enormous input.
        append(b'"')
        for offset in range(0, len(value), 4096):
            escaped = json.dumps(value[offset : offset + 4096], ensure_ascii=False)
            append(escaped[1:-1].encode("utf-8"))
        append(b'"')
    elif type(value) is bool:
        append(b"true" if value else b"false")
    elif value is None:
        append(b"null")
    elif type(value) is int and -_MAX_INTEGER <= value <= _MAX_INTEGER:
        append(str(value).encode("ascii"))
    elif type(value) is float and math.isfinite(value):
        append(repr(value).encode("ascii"))
    elif depth < _MAX_DEPTH and type(value) is list:
        if max(2, 2 * len(value) + 1) > remaining():
            raise ValueError(_JSON_SIZE)
        append(b"[")
        for index, item in enumerate(value):
            if index:
                append(b",")
            _emit_json(item, append, remaining, depth + 1)
        append(b"]")
    elif depth < _MAX_DEPTH and type(value) is dict:
        if max(2, 5 * len(value) + 1) > remaining():
            raise ValueError(_JSON_SIZE)
        append(b"{")
        for index, (key, item) in enumerate(value.items()):
            if type(key) is not str:
                raise ValueError(_INVALID_JSON)
            if index:
                append(b",")
            _emit_json(key, append, remaining, depth + 1)
            append(b":")
            _emit_json(item, append, remaining, depth + 1)
        append(b"}")
    else:
        raise ValueError(_INVALID_JSON)


def _encode_json(value: object, limit: int) -> bytes:
    if value is None:
        raise ValueError(_INVALID_JSON)
    if limit < len(_JSON_V1):
        raise ValueError(_JSON_SIZE)
    payload = bytearray(_JSON_V1)

    def append(chunk: bytes) -> None:
        if len(payload) + len(chunk) > limit:
            raise ValueError(_JSON_SIZE)
        payload.extend(chunk)

    try:
        # A cycle cannot leave the bounded recursion even if it is the first
        # element in its container. Repeated acyclic references are valid.
        _emit_json(value, append, lambda: limit - len(payload), 0)
    except (UnicodeEncodeError, RecursionError):
        pass
    else:
        return bytes(payload)
    raise ValueError(_INVALID_JSON)


def _check_json_depth(text: str) -> None:
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_DEPTH:
                raise ValueError(_INVALID_JSON)
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError(_INVALID_JSON)


def _reject_json_constant(_: str) -> None:
    raise ValueError(_INVALID_JSON)


def _json_int(text: str) -> int:
    if len(text.removeprefix("-")) > _MAX_INTEGER_DIGITS:
        raise ValueError(_INVALID_JSON)
    return int(text)


def _json_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(_INVALID_JSON)
    if value == 0.0:
        # Distinguish an exact signed zero mantissa from a nonzero number
        # rounded all the way to zero. Scan only the decimal coefficient.
        for char in text:
            if char in "eE":
                break
            if "1" <= char <= "9":
                raise ValueError(_INVALID_JSON)
    return value


def _json_object(pairs: list[tuple[str, _JSONValue]]) -> dict[str, _JSONValue]:
    value: dict[str, _JSONValue] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(_INVALID_JSON)
        value[key] = item
    return value


def _require_unicode(value: _JSONValue) -> None:
    # json.loads accepts escaped unpaired surrogates. Those cannot be
    # faithfully re-encoded as UTF-8 and are not accepted by this codec.
    if type(value) is str:
        value.encode("utf-8")
    elif type(value) is list:
        for item in value:
            _require_unicode(item)
    elif type(value) is dict:
        for key, item in value.items():
            _require_unicode(key)
            _require_unicode(item)


def _load_json(text: str) -> _JSONValue:
    try:
        _check_json_depth(text)
        value: _JSONValue = json.loads(
            text,
            parse_int=_json_int,
            parse_float=_json_float,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_json_object,
        )
        if value is not None:
            _require_unicode(value)
            return value
    except (ValueError, RecursionError):
        pass
    raise ValueError(_INVALID_JSON)


def _decode_json(payload: bytes) -> _JSONValue:
    if payload.startswith(_JSON_V1):
        try:
            text = payload[len(_JSON_V1) :].decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            return _load_json(text)
    raise ValueError(_INVALID_JSON)


def _load_json_form_input(text: str) -> _JSONValue:
    budget = _JSON_LIMIT - len(_JSON_V1)
    if len(text) > budget:
        raise ValueError(_JSON_SIZE)
    if not text.isascii():
        for offset in range(0, len(text), 4096):
            budget -= len(text[offset : offset + 4096].encode("utf-8"))
            if budget < 0:
                raise ValueError(_JSON_SIZE)
    value = _load_json(text)
    # The canonical compact encoding can be larger than its submitted form
    # (e.g. 1e1 becomes 10.0). Both must fit the maximum codec budget.
    _encode_json(value, _JSON_LIMIT)
    return value
