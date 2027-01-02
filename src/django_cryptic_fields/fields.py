"""Django fields that store DCF envelopes as binary values and expose typed logical values.

The field's policy and purpose select an explicitly configured envelope
resolver. Ordinary lookups other than isnull and Django fixture serialization
are unsupported. The opt-in blind-index helper provides verified text equality
matching without making ordinary field equality queries available.
"""

from __future__ import annotations

import json
import math
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from hmac import compare_digest
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeVar, cast

from django import forms
from django.conf import settings
from django.core import checks, validators
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import NOT_PROVIDED
from django.db.models.lookups import IsNull
from django.forms.fields import InvalidJSONInput

from ._blind_index import (
    _INVALID_STORAGE,
    _PREFIX_BYTES,
    BlindIndexKeyring,
    BlindIndexNormalization,
    _index_scope,
    _is_normalization,
    _normalize,
    _split_indexed,
)
from ._envelope import EnvelopeBackend
from ._envelope_codec import _identifier
from ._field_codecs import (
    _JSON_LIMIT,
    _JSON_V1,
    _decode_json,
    _encode_json,
    _JSONValue,
    _load_json_form_input,
)
from ._numeric_codecs import (
    decode_decimal,
    decode_float,
    decode_integer,
    encode_decimal,
    encode_float,
    encode_integer,
)
from .errors import ConfigurationError, InvalidCiphertextError

if TYPE_CHECKING:
    from django.db.backends.base.base import BaseDatabaseWrapper

# This type/version marker lives *inside* the authenticated envelope payload.
# Both text field classes use the same format, independent of max_length.
_TEXT_V1 = b"DCF-field:text\x01"
_BINARY_V1 = b"DCF-field:binary\x01"
_MAX_CODEC_BYTES = 16 * 1024 * 1024
_T = TypeVar("_T")
_UNSUPPORTED_WRITE = "Use model save or bulk_create to write a DCF encrypted field."
_BOOLEAN_OPTIONS = ("primary_key", "unique", "db_index", "serialize")
_ABSENT_OPTIONS = ("choices", "unique_for_date", "unique_for_month", "unique_for_year")


def _check_options(
    *, null: bool, default: object, db_default: object, options: Mapping[str, object]
) -> None:
    if default is not NOT_PROVIDED and not (default is None and null):
        raise ConfigurationError("DCF encrypted fields cannot have a plaintext default.")
    if db_default is not NOT_PROVIDED:
        raise ConfigurationError("DCF encrypted fields cannot have a database default.")
    if (
        any(options.get(name, False) is not False for name in _BOOLEAN_OPTIONS)
        or any(options.get(name) is not None for name in _ABSENT_OPTIONS)
        or options.get("rel") is not None
    ):
        raise ConfigurationError("Unsupported DCF encrypted field options.")


def _require_storage(connection: BaseDatabaseWrapper) -> None:
    if connection.vendor not in ("postgresql", "sqlite"):
        raise ConfigurationError("DCF encrypted fields require PostgreSQL or SQLite.")


def _resolve_envelope(policy: str, purpose: str) -> EnvelopeBackend:
    try:
        # The application owns the resolver's lifetime and provider reuse. No
        # invocation occurs when defining, cloning, or deconstructing a field.
        resolver = getattr(settings, "DCF_FIELD_ENVELOPE_RESOLVER", None)
        envelope = resolver(policy, purpose) if callable(resolver) else None
    except Exception:  # noqa: BLE001 - custom setting/resolver errors may expose secrets
        envelope = None
    # Check the writing identity too. A successful encryption under the wrong
    # binding could otherwise persist a token the intended field cannot read.
    if (
        type(envelope) is not EnvelopeBackend
        or envelope._policy_id != policy
        or envelope._purpose != purpose
    ):
        raise ConfigurationError(
            "DCF field envelope resolver did not provide the requested binding."
        )
    return envelope


def _resolve_blind_keyring(policy: str, purpose: str) -> BlindIndexKeyring:
    try:
        resolver = getattr(settings, "DCF_FIELD_BLIND_INDEX_RESOLVER", None)
        keyring = resolver(policy, purpose) if callable(resolver) else None
    except Exception:  # noqa: BLE001 - custom setting/resolver errors may expose secrets
        keyring = None
    if type(keyring) is not BlindIndexKeyring:
        raise ConfigurationError("DCF blind index resolver did not provide a keyring.")
    return keyring


def _text_payload(value: str, limit: int) -> bytes:
    budget = limit - len(_TEXT_V1)
    if len(value) > budget:
        raise ValueError("Text exceeds DCF field byte limit.")
    try:
        if value.isascii() or len(value) * 4 <= budget:
            return _TEXT_V1 + value.encode("utf-8")
        # A code-point lower bound is not sufficient for variable-width
        # UTF-8. Admit bounded chunks before allocating the full payload.
        payload = bytearray(_TEXT_V1)
        for start in range(0, len(value), 4096):
            chunk = value[start : start + 4096].encode("utf-8")
            budget -= len(chunk)
            if budget < 0:
                raise ValueError("Text exceeds DCF field byte limit.")
            payload.extend(chunk)
        return bytes(payload)
    except UnicodeEncodeError:
        pass
    raise ValueError("DCF encrypted text must be valid UTF-8.")


def _decode_text(payload: bytes) -> str:
    if payload.startswith(_TEXT_V1):
        try:
            return payload[len(_TEXT_V1) :].decode("utf-8")
        except UnicodeDecodeError:
            pass
    raise ValueError("Invalid DCF text field ciphertext.")


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _FieldWrite:
    """Distinguish model preparation from SQL expressions and bulk updates."""

    field: _EncryptedField[Any]
    value: object
    blind_keyring: BlindIndexKeyring | None = None


def _without_form_input(exc: ValidationError) -> list[ValidationError]:
    # Django's built-in validators retain rejected input in params and args.
    # Preserve safe length counts and formatting by building fresh errors.
    errors = []
    for error in exc.error_list:
        params = dict(error.params or {})
        if "value" in params:
            params["value"] = "[redacted]"
        if "show_value" in params and error.code not in ("min_length", "max_length"):
            params["show_value"] = "[redacted]"
        errors.append(ValidationError(error.message, code=error.code, params=params or None))
    return errors


class _RedactedFormField(forms.Field):
    def clean(self, value: Any) -> Any:
        try:
            return super().clean(value)
        except ValidationError as exc:
            errors = _without_form_input(exc)
        raise ValidationError(errors)

    def run_validators(self, value: Any) -> None:
        try:
            super().run_validators(value)
        except ValidationError as exc:
            errors = _without_form_input(exc)
        else:
            return
        raise ValidationError(errors)


class _EncryptedStringFormField(_RedactedFormField, forms.CharField):
    pass


class _EncryptedAddressFormField(_EncryptedStringFormField):
    def to_python(self, value: object) -> str | None:
        if value is not None and type(value) is not str:
            raise ValidationError("DCF encrypted text requires a string.", code="invalid")
        return super().to_python(value)


class _EncryptedJSONFormField(_RedactedFormField):
    # JSON's escaped NUL is a valid logical value, including at the root.
    # CharField's automatic NUL validator would incorrectly reject it after
    # decoding; the strict JSON parser already refuses literal control bytes.
    default_error_messages = forms.JSONField.default_error_messages
    widget = forms.Textarea
    empty_values = (None,)

    def to_python(self, value: object) -> _JSONValue:
        if value is None:
            return None
        try:
            if self.disabled:
                _encode_json(value, _JSON_LIMIT)
                return cast(_JSONValue, value)
            if type(value) is str:
                if not value:
                    return None
                return _load_json_form_input(value)
        except ValueError:
            pass
        raise ValidationError(self.error_messages["invalid"], code="invalid")

    def bound_data(self, data: Any, initial: Any) -> Any:
        if self.disabled:
            return initial
        try:
            return self.to_python(data)
        except ValidationError:
            return InvalidJSONInput(data)

    def prepare_value(self, value: Any) -> Any:
        # Blank HTML input is SQL NULL, not a JSON null literal.
        if value is None:
            return ""
        if isinstance(value, InvalidJSONInput):
            return value
        return _encode_json(value, _JSON_LIMIT)[len(_JSON_V1) :].decode("utf-8")

    def has_changed(self, initial: Any, data: Any) -> bool:
        if self.disabled:
            return False
        try:
            current = self.to_python(data)

            # Ignore object key order, as Django JSONField does, but retain
            # distinctions between bool/int/float and signed floating zero.
            def comparison(value: _JSONValue) -> str:
                return json.dumps(
                    value,
                    sort_keys=True,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )

            return comparison(initial) != comparison(current)
        except (ValidationError, TypeError, ValueError, RecursionError):
            return True


class _EncryptedIntegerFormField(_RedactedFormField, forms.IntegerField):
    pass


class _EncryptedFloatFormField(_RedactedFormField, forms.FloatField):
    def has_changed(self, initial: Any, data: Any) -> bool:
        if self.disabled:
            return False
        try:
            current = self.to_python(data)
        except ValidationError:
            return True
        if type(current) is float:
            if not math.isfinite(current):
                return True
            if type(initial) is float:
                return struct.pack(">d", initial) != struct.pack(">d", current)
        return super().has_changed(initial, data)


class _EncryptedDecimalFormField(_RedactedFormField, forms.DecimalField):
    def has_changed(self, initial: Any, data: Any) -> bool:
        if self.disabled:
            return False
        try:
            current = self.to_python(data)
        except ValidationError:
            return True
        if type(current) is Decimal:
            if not current.is_finite():
                return True
            if type(initial) is Decimal:
                return initial.as_tuple() != current.as_tuple()
        return super().has_changed(initial, data)


class _EncryptedField(models.Field, Generic[_T]):
    """Shared binary storage contract for the typed encrypted fields.

    Model values remain logical values in Python. Prepare model writes through the field
    and encrypt at the SQL write boundary. A nullable field can store SQL NULL;
    empty values are encrypted normally. A raw non-NULL value or SQL expression
    cannot cross the ordinary update boundary. Reads authenticate and decode the
    stored bytes with the configured field policy and purpose.
    """

    empty_strings_allowed = False
    _allows_length = False
    _requires_length = False
    _form_class: ClassVar[type[forms.Field]] = forms.CharField
    _invalid_storage = "Invalid DCF encrypted field ciphertext."

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int | None = None,
        null: bool = False,
        default: Any = NOT_PROVIDED,
        db_default: Any = NOT_PROVIDED,
        serialize: bool = False,
        **kwargs: Any,
    ) -> None:
        if not _identifier(policy) or not _identifier(purpose):
            raise ConfigurationError("Invalid DCF field policy or purpose.")
        self._check_max_length(max_length)
        _check_options(
            null=null,
            default=default,
            db_default=db_default,
            options={**kwargs, "serialize": serialize},
        )
        self.policy = policy
        self.purpose = purpose
        super().__init__(
            verbose_name=verbose_name,
            name=name,
            max_length=max_length,
            null=null,
            default=default,
            db_default=db_default,
            serialize=serialize,
            **kwargs,
        )

    def _check_max_length(self, max_length: int | None) -> None:
        if max_length is not None and not self._allows_length:
            raise ConfigurationError("This DCF encrypted field does not support max_length.")
        if (max_length is None and self._requires_length) or (
            max_length is not None and (type(max_length) is not int or max_length <= 0)
        ):
            raise ConfigurationError("DCF encrypted field max_length must be a positive integer.")

    def _check_configuration(self) -> None:
        if not _identifier(self.policy) or not _identifier(self.purpose):
            raise ConfigurationError("Invalid DCF field policy or purpose.")
        self._check_max_length(self.max_length)
        _check_options(
            null=self.null,
            default=self.default,
            db_default=self.db_default,
            options={
                **{name: getattr(self, name) for name in (*_BOOLEAN_OPTIONS, *_ABSENT_OPTIONS)},
                "rel": self.remote_field,
            },
        )

    def check(self, **kwargs: Any) -> list[checks.CheckMessage]:
        try:
            self._check_configuration()
        except ConfigurationError as exc:
            return [checks.Error(str(exc), obj=self, id="django_cryptic_fields.E001")]
        errors = super().check(**kwargs)
        model = getattr(self, "model", None)
        if model is not None and model._meta.apps.models_ready:
            for other_model in model._meta.apps.get_models():
                for field in other_model._meta.local_concrete_fields:
                    if (
                        isinstance(field, _EncryptedField)
                        and field is not self
                        and (field.policy, field.purpose) == (self.policy, self.purpose)
                    ):
                        return [
                            *errors,
                            checks.Error(
                                "DCF field policy and purpose are already used by another field.",
                                obj=self,
                                id="django_cryptic_fields.E002",
                            ),
                        ]
        return errors

    def deconstruct(self) -> tuple[str | None, str, list[Any], dict[str, Any]]:
        # Django's migration autodetector can inject an effective one-off
        # default *after* constructing a field clone.
        self._check_configuration()
        name, path, args, kwargs = super().deconstruct()
        kwargs.update(policy=self.policy, purpose=self.purpose)
        return name, path, args, kwargs

    def get_default(self) -> _T | None:
        # Reject a default added after construction before Django invokes it.
        self._check_configuration()
        return super().get_default()

    def get_internal_type(self) -> str:
        # Django/psycopg can then use literal bytea[] UNNEST on bulk inserts.
        return "BinaryField"

    def db_type(self, connection: BaseDatabaseWrapper) -> str | None:
        _require_storage(connection)
        return super().db_type(connection)

    def get_lookup(self, lookup_name: str) -> type[IsNull] | None:
        return IsNull if lookup_name == "isnull" else None

    def get_transform(self, lookup_name: str) -> None:
        return None

    def _prepare_plaintext(self, value: object) -> _T:
        raise NotImplementedError

    def _encode_payload(self, value: _T, limit: int) -> bytes:
        raise NotImplementedError

    def _decode_payload(self, payload: bytes) -> _T:
        raise NotImplementedError

    def to_python(self, value: object) -> _T | None:
        if value is None:
            return None
        try:
            plaintext = self._prepare_plaintext(value)
            self._encode_payload(plaintext, _MAX_CODEC_BYTES)
            return plaintext
        except (TypeError, ValueError):
            pass
        raise ValidationError("Invalid DCF encrypted field value.", code="invalid")

    def _form_options(self) -> dict[str, Any]:
        return {}

    def formfield(
        self,
        form_class: type[forms.Field] | None = None,
        choices_form_class: type[forms.Field] | None = None,
        **kwargs: Any,
    ) -> forms.Field | None:
        defaults = self._form_options()
        # A blank numeric/JSON form yields None. Without an explicit custom
        # form or required override, do not accept it for a nonnullable model
        # field, which has no implicit default to fill in the gap.
        if form_class is None:
            defaults["required"] = not self.blank or not self.null
        return super().formfield(
            self._form_class if form_class is None else form_class,
            choices_form_class,
            **{**defaults, **kwargs},
        )

    def pre_save(self, model_instance: models.Model, add: bool) -> _FieldWrite:
        # A wrapper over the logical value, never a transformation of the
        # model instance. The compiler owns encryption of the actual write.
        return _FieldWrite(self, super().pre_save(model_instance, add))

    def get_prep_value(self, value: object) -> None:
        if value is not None:
            raise TypeError(_UNSUPPORTED_WRITE)
        if not self.null:
            raise ValueError("DCF encrypted field does not allow NULL.")

    def get_db_prep_value(
        self, value: object, connection: BaseDatabaseWrapper, prepared: bool = False
    ) -> None:
        _require_storage(connection)
        return self.get_prep_value(value)

    def get_db_prep_save(self, value: object, connection: BaseDatabaseWrapper) -> bytes | None:
        _require_storage(connection)
        self._check_configuration()
        if type(value) is _FieldWrite and value.field is self:
            if value.value is None:
                return self.get_prep_value(None)
            plaintext = self._prepare_plaintext(value.value)
            envelope = _resolve_envelope(self.policy, self.purpose)
            # Both supported Django adapters bind bytes as binary values.
            return self._encrypt_storage(plaintext, envelope, value.blind_keyring)
        # Bare NULL is allowed for nullable QuerySet.update and AddField. No
        # other bare value or SQL expression can cross this write boundary.
        return self.get_prep_value(value)

    def _encrypt_storage(
        self,
        plaintext: _T,
        envelope: EnvelopeBackend,
        blind_keyring: BlindIndexKeyring | None,
        /,
    ) -> bytes:
        prefix, payload = self._prepare_storage(plaintext, envelope, blind_keyring)
        return self._finish_storage(prefix, envelope.encrypt(payload), envelope)

    def _prepare_storage(
        self, plaintext: _T, envelope: EnvelopeBackend, blind_keyring: BlindIndexKeyring | None
    ) -> tuple[bytes, bytes]:
        return b"", self._encode_payload(plaintext, envelope._limits.max_plaintext_bytes)

    @staticmethod
    def _finish_storage(prefix: bytes, token: bytes, envelope: EnvelopeBackend) -> bytes:
        if not prefix:
            return token
        if len(token) + len(prefix) > envelope._limits.max_token_bytes:
            raise ValueError("Blind indexed token exceeds DCF field byte limit.")
        return prefix + token

    def _split_storage(self, value: bytes, envelope: EnvelopeBackend) -> tuple[bytes, bytes]:
        return b"", value

    @staticmethod
    def _verify_storage(prefix: bytes, payload: bytes) -> bytes:
        if prefix and not compare_digest(prefix, payload[: len(prefix)]):
            raise InvalidCiphertextError(_INVALID_STORAGE)
        return payload[len(prefix) :]

    def _decrypt_storage(self, value: bytes, envelope: EnvelopeBackend) -> bytes:
        prefix, token = self._split_storage(value, envelope)
        return self._verify_storage(prefix, envelope.decrypt(token))

    def _check_storage_type(self, value: object) -> None:
        if type(value) is not bytes and type(value) is not memoryview:
            raise InvalidCiphertextError(self._invalid_storage)

    def _storage_bytes(self, value: bytes | memoryview, envelope: EnvelopeBackend) -> bytes:
        if type(value) is memoryview:
            if (
                value.ndim != 1
                or value.itemsize != 1
                or not value.c_contiguous
                or value.nbytes > envelope._limits.max_token_bytes
            ):
                raise InvalidCiphertextError(self._invalid_storage)
            return value.tobytes()
        return value

    def _decode_storage_payload(self, payload: bytes) -> _T:
        try:
            return self._prepare_plaintext(self._decode_payload(payload))
        except (TypeError, ValueError):
            pass
        raise InvalidCiphertextError(self._invalid_storage)

    def _read_storage(self, value: bytes | memoryview, envelope: EnvelopeBackend) -> _T:
        storage = self._storage_bytes(value, envelope)
        return self._decode_storage_payload(self._decrypt_storage(storage, envelope))

    def from_db_value(
        self, value: object, expression: object, connection: BaseDatabaseWrapper
    ) -> _T | None:
        if value is None:
            # Outer joins can return SQL NULL even for a non-nullable column.
            return None
        _require_storage(connection)
        self._check_storage_type(value)
        envelope = _resolve_envelope(self.policy, self.purpose)
        return self._read_storage(cast("bytes | memoryview", value), envelope)

    def value_to_string(self, obj: models.Model) -> str:
        raise TypeError("DCF encrypted fields cannot be serialized as Django fixture values.")


class _EncryptedStringField(_EncryptedField[str]):
    """Shared text codec with optional blind-index normalization.

    Blind indexes allow explicit candidate selection and verification; the stored
    prefix alone is not proof of equality.
    """

    _allows_length = True
    _form_class = _EncryptedStringFormField
    _invalid_storage = "Invalid DCF text field ciphertext."
    _widget: type[forms.Widget] = forms.TextInput
    _syntax_validator: ClassVar[Callable[[str], None] | None] = None

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int | None = None,
        blind_index: BlindIndexNormalization | None = None,
        **kwargs: Any,
    ) -> None:
        self.blind_index = blind_index
        self._check_blind_index()
        super().__init__(
            verbose_name, name, policy=policy, purpose=purpose, max_length=max_length, **kwargs
        )

    def _check_blind_index(self) -> None:
        if self.blind_index is not None and not _is_normalization(self.blind_index):
            raise ConfigurationError("Invalid DCF blind index normalization.")

    def _check_configuration(self) -> None:
        super()._check_configuration()
        self._check_blind_index()

    def deconstruct(self) -> tuple[str | None, str, list[Any], dict[str, Any]]:
        name, path, args, kwargs = super().deconstruct()
        if self.blind_index is not None:
            kwargs["blind_index"] = self.blind_index
        return name, path, args, kwargs

    def _blind_input(self, value: object, mode: BlindIndexNormalization) -> bytes:
        # Same logical validation and maximum admitted plaintext as writes,
        # independent of the currently configured provider's narrower limits.
        text = self._prepare_plaintext(value)
        payload = self._encode_payload(text, _MAX_CODEC_BYTES - _PREFIX_BYTES)
        return _normalize(payload[len(_TEXT_V1) :], mode)

    def _prepare_storage(
        self, plaintext: str, envelope: EnvelopeBackend, blind_keyring: BlindIndexKeyring | None
    ) -> tuple[bytes, bytes]:
        mode = self.blind_index
        if mode is None:
            return super()._prepare_storage(plaintext, envelope, blind_keyring)
        payload = self._encode_payload(
            plaintext, envelope._limits.max_plaintext_bytes - _PREFIX_BYTES
        )
        keyring = blind_keyring or _resolve_blind_keyring(self.policy, self.purpose)
        prefix = keyring._current(
            _index_scope(self.policy, self.purpose),
            mode,
            _normalize(payload[len(_TEXT_V1) :], mode),
        )
        return prefix, prefix + payload

    def _split_storage(self, value: bytes, envelope: EnvelopeBackend) -> tuple[bytes, bytes]:
        mode = self.blind_index
        if mode is None:
            return super()._split_storage(value, envelope)
        if len(value) > envelope._limits.max_token_bytes or not _is_normalization(mode):
            raise InvalidCiphertextError(_INVALID_STORAGE)
        return _split_indexed(value, mode)

    def to_python(self, value: object) -> str | None:
        # Preserve text's model-level validation contract.
        if value is None or type(value) is str:
            return value
        raise ValidationError("DCF encrypted text requires a string.", code="invalid")

    def _validate_text(self, value: str) -> None:
        if self.max_length is not None and len(value) > self.max_length:
            raise ValidationError("DCF encrypted text exceeds max_length.", code="max_length")
        validator = self._syntax_validator
        # Keep the empty ciphertext distinct from SQL NULL even if blank
        # validation changes; Django validates blank at the model/form layer.
        if validator is not None and value:
            try:
                validator(value)
            except ValidationError:
                pass
            else:
                return
            raise ValidationError("Invalid DCF encrypted text value.", code="invalid")

    def validate(self, value: object, model_instance: models.Model) -> None:
        super().validate(value, model_instance)
        if type(value) is str:
            self._validate_text(value)

    def _prepare_plaintext(self, value: object) -> str:
        if type(value) is not str:
            raise TypeError(_UNSUPPORTED_WRITE)
        try:
            self._validate_text(value)
        except ValidationError as exc:
            message = exc.message
        else:
            return value
        raise ValueError(message)

    def _encode_payload(self, value: str, limit: int) -> bytes:
        return _text_payload(value, limit)

    def _decode_payload(self, payload: bytes) -> str:
        return _decode_text(payload)

    def formfield(
        self,
        form_class: type[forms.Field] | None = None,
        choices_form_class: type[forms.Field] | None = None,
        **kwargs: Any,
    ) -> forms.Field:
        # Preserve whitespace: stripping silently changes secrets.
        defaults = {"max_length": self.max_length, "strip": False, "widget": self._widget, **kwargs}
        if self.null:
            defaults.setdefault("empty_value", None)
        if self._syntax_validator is not None:
            defaults["validators"] = [self._syntax_validator, *defaults.get("validators", ())]
        return models.Field.formfield(
            self,
            self._form_class if form_class is None else form_class,
            choices_form_class,
            **defaults,
        )


class EncryptedTextField(_EncryptedStringField):
    """Store Unicode text in an authenticated envelope; max_length optionally limits logical characters."""

    _widget = forms.Textarea


class EncryptedCharField(_EncryptedStringField):
    """Store Unicode text with a required positive logical max_length in a binary column."""

    _requires_length = True

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            verbose_name, name, policy=policy, purpose=purpose, max_length=max_length, **kwargs
        )


class EncryptedEmailField(_EncryptedStringField):
    """Store Django-validated email text without changing its spelling or enabling ordinary equality lookups."""

    _widget = forms.EmailInput
    _form_class = _EncryptedAddressFormField
    _requires_length = True
    _syntax_validator = validators.validate_email

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int = 254,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            verbose_name, name, policy=policy, purpose=purpose, max_length=max_length, **kwargs
        )


class EncryptedURLField(_EncryptedStringField):
    """Store Django-validated URL text without scheme insertion or normalization."""

    _widget = forms.URLInput
    _form_class = _EncryptedAddressFormField
    _requires_length = True
    _syntax_validator = validators.URLValidator()

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int = 200,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            verbose_name, name, policy=policy, purpose=purpose, max_length=max_length, **kwargs
        )


class EncryptedBinaryField(_EncryptedField[bytes]):
    """Exact bytes, including empty bytes, with optional byte-count max_length."""

    _allows_length = True

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_length: int | None = None,
        editable: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            verbose_name,
            name,
            policy=policy,
            purpose=purpose,
            max_length=max_length,
            editable=editable,
            **kwargs,
        )

    def deconstruct(self) -> tuple[str | None, str, list[Any], dict[str, Any]]:
        name, path, args, kwargs = super().deconstruct()
        # The base Django Field default is editable=True; ours is False.
        if self.editable:
            kwargs["editable"] = True
        else:
            kwargs.pop("editable", None)
        return name, path, args, kwargs

    def formfield(
        self,
        form_class: type[forms.Field] | None = None,
        choices_form_class: type[forms.Field] | None = None,
        **kwargs: Any,
    ) -> forms.Field | None:
        if form_class is None:
            return None
        return super().formfield(form_class, choices_form_class, **kwargs)

    def _prepare_plaintext(self, value: object) -> bytes:
        if type(value) is not bytes:
            raise TypeError("DCF encrypted binary requires bytes.")
        if self.max_length is not None and len(value) > self.max_length:
            raise ValueError("DCF encrypted binary exceeds max_length.")
        return value

    def _encode_payload(self, value: bytes, limit: int) -> bytes:
        if len(_BINARY_V1) + len(value) > limit:
            raise ValueError("Binary exceeds DCF field byte limit.")
        return _BINARY_V1 + value

    def _decode_payload(self, payload: bytes) -> bytes:
        if not payload.startswith(_BINARY_V1):
            raise ValueError("Invalid DCF encrypted binary payload.")
        return payload[len(_BINARY_V1) :]


class EncryptedJSONField(_EncryptedField[_JSONValue]):
    """Store strict JSON values; top-level None represents SQL NULL only when null=True."""

    empty_values = (None,)
    _form_class = _EncryptedJSONFormField

    def _prepare_plaintext(self, value: object) -> _JSONValue:
        if type(value) not in (str, bool, int, float, list, dict):
            raise TypeError("DCF encrypted JSON requires a JSON value.")
        return cast(_JSONValue, value)

    def _encode_payload(self, value: _JSONValue, limit: int) -> bytes:
        return _encode_json(value, limit)

    def _decode_payload(self, payload: bytes) -> _JSONValue:
        return _decode_json(payload)


class _EncryptedIntegerField(_EncryptedField[int]):
    _form_class = _EncryptedIntegerFormField
    _width: int

    def _form_options(self) -> dict[str, Any]:
        bound = 1 << (self._width - 1)
        return {"min_value": -bound, "max_value": bound - 1}

    def _prepare_plaintext(self, value: object) -> int:
        if type(value) is not int:
            raise TypeError("DCF encrypted integer requires an int.")
        return value

    def _encode_payload(self, value: int, limit: int) -> bytes:
        return encode_integer(value, self._width, limit)

    def _decode_payload(self, payload: bytes) -> int:
        return decode_integer(payload, self._width)


class EncryptedSmallIntegerField(_EncryptedIntegerField):
    """Signed 16-bit integer, excluding bool."""

    _width = 16


class EncryptedIntegerField(_EncryptedIntegerField):
    """Signed 32-bit integer, excluding bool."""

    _width = 32


class EncryptedBigIntegerField(_EncryptedIntegerField):
    """Signed 64-bit integer, excluding bool."""

    _width = 64


class EncryptedFloatField(_EncryptedField[float]):
    """Finite binary64 float, preserving signed zero."""

    _form_class = _EncryptedFloatFormField

    def _prepare_plaintext(self, value: object) -> float:
        if type(value) is not float:
            raise TypeError("DCF encrypted float requires a float.")
        return value

    def _encode_payload(self, value: float, limit: int) -> bytes:
        return encode_float(value, limit)

    def _decode_payload(self, payload: bytes) -> float:
        return decode_float(payload)


class EncryptedDecimalField(_EncryptedField[Decimal]):
    """Store a finite Decimal while preserving its sign, coefficient, and exponent."""

    _form_class = _EncryptedDecimalFormField

    def __init__(
        self,
        verbose_name: str | None = None,
        name: str | None = None,
        *,
        policy: str,
        purpose: str,
        max_digits: int,
        decimal_places: int,
        **kwargs: Any,
    ) -> None:
        self.max_digits = max_digits
        self.decimal_places = decimal_places
        self._check_precision()
        super().__init__(verbose_name, name, policy=policy, purpose=purpose, **kwargs)

    def _check_precision(self) -> None:
        if (
            type(self.max_digits) is not int
            or type(self.decimal_places) is not int
            or not 0 <= self.decimal_places <= self.max_digits
            or self.max_digits == 0
        ):
            raise ConfigurationError("Invalid DCF encrypted Decimal precision.")

    def _check_configuration(self) -> None:
        super()._check_configuration()
        self._check_precision()

    def deconstruct(self) -> tuple[str | None, str, list[Any], dict[str, Any]]:
        name, path, args, kwargs = super().deconstruct()
        kwargs.update(max_digits=self.max_digits, decimal_places=self.decimal_places)
        return name, path, args, kwargs

    def _form_options(self) -> dict[str, Any]:
        return {
            "max_digits": self.max_digits,
            "decimal_places": self.decimal_places,
            # Avoid rounding/overflow in NumberInput's Decimal step synthesis.
            "widget": forms.TextInput,
        }

    def _prepare_plaintext(self, value: object) -> Decimal:
        if type(value) is not Decimal:
            raise TypeError("DCF encrypted Decimal requires a Decimal.")
        return value

    def _encode_payload(self, value: Decimal, limit: int) -> bytes:
        return encode_decimal(value, self.max_digits, self.decimal_places, limit)

    def _decode_payload(self, payload: bytes) -> Decimal:
        return decode_decimal(payload, self.max_digits, self.decimal_places)
