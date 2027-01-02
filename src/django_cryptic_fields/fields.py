"""Model fields that store DCF envelopes and expose logical strings."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from django import forms
from django.conf import settings
from django.core import checks
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import NOT_PROVIDED
from django.db.models.lookups import IsNull

from ._envelope import EnvelopeBackend
from ._envelope_codec import _identifier
from .errors import ConfigurationError, InvalidCiphertextError

if TYPE_CHECKING:
    from django.db.backends.base.base import BaseDatabaseWrapper

# This type/version marker lives *inside* the authenticated envelope payload.
# Both text field classes use the same format, independent of max_length.
_TEXT_V1 = b"DCF-field:text\x01"
_INVALID_STORAGE = "Invalid DCF text field ciphertext."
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
    raise InvalidCiphertextError(_INVALID_STORAGE)


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _FieldWrite:
    """Distinguish model preparation from SQL expressions and bulk updates."""

    field: _EncryptedStringField
    value: object


class _EncryptedStringFormField(forms.CharField):
    def run_validators(self, value: Any) -> None:
        try:
            super().run_validators(value)
        except ValidationError as exc:
            # Django's length and NUL validators retain rejected input in
            # params and in the exception args. Build fresh errors rather than
            # just changing params; keep safe length counts and formatting.
            errors = [
                ValidationError(
                    error.message,
                    code=error.code,
                    params={**error.params, "value": "[redacted]"},
                )
                if error.params and "value" in error.params
                else error
                for error in exc.error_list
            ]
        else:
            return
        raise ValidationError(errors)


class _EncryptedStringField(models.Field):
    empty_strings_allowed = False
    _requires_length = False
    _widget: type[forms.Widget] = forms.TextInput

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
                        isinstance(field, _EncryptedStringField)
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

    def get_default(self) -> str | None:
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

    def to_python(self, value: object) -> str | None:
        # Model/forms validation must not coerce bytes, expressions, or
        # arbitrary objects into a string that would become a secret value.
        if value is None or type(value) is str:
            return value
        raise ValidationError("DCF encrypted text requires a string.", code="invalid")

    def validate(self, value: object, model_instance: models.Model) -> None:
        super().validate(value, model_instance)
        if type(value) is str and self.max_length is not None and len(value) > self.max_length:
            raise ValidationError("DCF encrypted text exceeds max_length.", code="max_length")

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
        return super().formfield(
            _EncryptedStringFormField if form_class is None else form_class,
            choices_form_class,
            **defaults,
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
            text = value.value
            if type(text) is str:
                if self.max_length is not None and len(text) > self.max_length:
                    raise ValueError("DCF encrypted text exceeds max_length.")
                envelope = _resolve_envelope(self.policy, self.purpose)
                payload = _text_payload(text, envelope._limits.max_plaintext_bytes)
                # Both supported Django adapters bind bytes as binary values.
                return envelope.encrypt(payload)
            return self.get_prep_value(text)
        # Bare NULL is allowed for nullable QuerySet.update and AddField. No
        # other bare value or SQL expression can cross this write boundary.
        return self.get_prep_value(value)

    def from_db_value(
        self, value: object, expression: object, connection: BaseDatabaseWrapper
    ) -> str | None:
        if value is None:
            # Outer joins can return SQL NULL even for a non-nullable column.
            return None
        _require_storage(connection)
        if type(value) is not bytes and type(value) is not memoryview:
            raise InvalidCiphertextError(_INVALID_STORAGE)
        envelope = _resolve_envelope(self.policy, self.purpose)
        if type(value) is memoryview:
            if (
                value.ndim != 1
                or value.itemsize != 1
                or not value.c_contiguous
                or value.nbytes > envelope._limits.max_token_bytes
            ):
                raise InvalidCiphertextError(_INVALID_STORAGE)
            value = value.tobytes()
        text = _decode_text(envelope.decrypt(value))
        if self.max_length is not None and len(text) > self.max_length:
            raise InvalidCiphertextError(_INVALID_STORAGE)
        return text

    def value_to_string(self, obj: models.Model) -> str:
        raise TypeError("DCF encrypted fields cannot be serialized as Django fixture values.")


class EncryptedTextField(_EncryptedStringField):
    """Envelope-protected Unicode text with optional logical max_length."""

    _widget = forms.Textarea


class EncryptedCharField(_EncryptedStringField):
    """Unicode text with a positive logical max_length, stored as binary."""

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
