"""Loaded on first Transit operation only. No process-global environment credentials."""

import ssl
from collections.abc import Callable
from typing import Any

from hvac.adapters import RawAdapter
from hvac.api.auth_methods import AppRole
from hvac.api.secrets_engines import Transit
from requests import PreparedRequest, Response, Session
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError, RequestException, SSLError, Timeout

from . import _vault_pqc
from ._pqc_tls import strict_tls_context
from ._vault_batch import DETAIL_STATUSES, VaultBatch, parse
from ._vault_response import retryable_failure, successful_section, unique_pairs
from .errors import BackendUnavailableError, BatchFailureReason, RetryableTransportError
from .vault import VaultAppRole, VaultProfile, _credential


class _VaultSession(Session):
    def get_redirect_target(self, resp: Response) -> None:
        # Even with allow_redirects=False, Requests consumes redirect bodies
        # while preparing Response.next. Vault redirects are never followed.
        return None


class _StrictAdapter(HTTPAdapter):
    """Requests 2.32.5+: key the private pool on our already configured context."""

    def __init__(self, context: ssl.SSLContext, verify: str | bool, profile: VaultProfile) -> None:
        self._profile = profile
        self._context = context
        self._verify = verify
        super().__init__()

    def _check(self, url: str | None, verify: object, cert: object) -> None:
        VaultProfile._require_current_policy(self._profile)
        if (
            url is None
            or not url.lower().startswith("https://")
            or type(verify) is not type(self._verify)
            or verify != self._verify
            or cert is not None
        ):
            raise SSLError("Unexpected strict Vault transport settings.")

    def build_connection_pool_key_attributes(
        self, request: PreparedRequest, verify: Any, cert: Any = None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        self._check(request.url, verify, cert)
        host, _ = super().build_connection_pool_key_attributes(request, verify, cert)
        # Discard ALL per-request trust/key material. Do not mix our policy with
        # Requests' default SSLContext or load another CA on the pooled context.
        return host, {"ssl_context": self._context, "cert_reqs": ssl.CERT_REQUIRED}

    def cert_verify(self, conn: Any, url: str, verify: Any, cert: Any) -> None:
        # The base method mutates the selected pool (CA paths, cert_reqs) *after*
        # lookup. Trust is already bound to this profile's context, never per-call.
        self._check(url, verify, cert)

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        raise SSLError("Proxies are not supported by strict Vault transport.")


class _LoopbackHTTPAdapter(HTTPAdapter):
    """The exception is a literal, pinned loopback HTTP origin, never a proxy."""

    def __init__(self, profile: VaultProfile) -> None:
        self._profile = profile
        super().__init__()

    def build_connection_pool_key_attributes(
        self, request: PreparedRequest, verify: Any, cert: Any = None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        VaultProfile._require_current_policy(self._profile)
        if (
            request.url is None
            or not self._profile._matches_loopback_origin(request.url)
            or verify is not True
            or cert is not None
        ):
            raise SSLError("Unexpected loopback Vault transport settings.")
        return super().build_connection_pool_key_attributes(request, verify, cert)

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        raise SSLError("Proxies are not supported by strict Vault transport.")


def _read_response(send: Callable[[], Response], section: str) -> dict[str, object]:
    # Non-200 responses are never interpreted as application data. Discard remote
    # bodies, URLs and SDK exceptions; they may contain request-specific secrets.
    status = None
    retryable = False
    try:
        with send() as response:
            status = response.status_code
            if status == 200:
                data = successful_section(response.json(object_pairs_hook=unique_pairs), section)
                if data is not None:
                    return data
    except SSLError:
        pass
    except (Timeout, ConnectionError):
        retryable = True
    except (OSError, RequestException, ValueError, RecursionError):
        pass
    if retryable_failure(status, retryable):
        raise RetryableTransportError("Vault is temporarily unavailable.")
    raise BackendUnavailableError("Vault rejected the request or returned invalid data.")


class VaultHTTP:
    def __init__(self, profile: VaultProfile) -> None:
        VaultProfile._require_current_policy(profile)
        self.profile = profile
        session = _VaultSession()
        session.trust_env = False
        # hvac's scalar methods do not accept per-call stream=, so configure
        # its dedicated session. Inspect the status before consuming a body.
        session.stream = True
        # hvac takes verify from a supplied session ahead of the adapter keyword.
        session.verify = profile.ca_bundle or True
        if profile._strict_pqc:
            if profile._uses_plaintext:
                # The CA bundle is inapplicable to this explicit HTTP origin.
                # Preserve verify=True, and deny any request to another origin.
                session.verify = True
                loopback = _LoopbackHTTPAdapter(profile)
                session.mount("http://", loopback)
                session.mount("https://", loopback)
            else:
                strict = _StrictAdapter(
                    strict_tls_context(profile.ca_bundle, fallbacks=profile._pqc_fallbacks),
                    session.verify,
                    profile,
                )
                session.mount("https://", strict)
                session.mount("http://", strict)  # deny plaintext before any request is sent
        self.adapter = RawAdapter(
            base_uri=profile.address,
            session=session,
            verify=session.verify,
            token=profile.token,
            namespace=profile.namespace,
            timeout=profile.timeout,
            allow_redirects=False,
            ignore_exceptions=True,
        )
        self.transit = Transit(self.adapter)
        self.approle = AppRole(self.adapter) if profile.approle is not None else None

    def close(self) -> None:
        self.adapter.close()

    def set_token(self, token: str | None) -> None:
        # Called only by the thread with the exclusive lease on this session.
        self.adapter.token = token

    def login(self, role: VaultAppRole) -> tuple[str, int]:
        VaultProfile._require_current_policy(self.profile)
        approle = self.approle
        if approle is None:
            raise BackendUnavailableError("Vault AppRole is not configured.")
        auth = _read_response(
            lambda: approle.login(
                role_id=role.role_id,
                secret_id=role.secret_id,
                mount_point=role.mount,
                use_token=False,
            ),
            "auth",
        )
        token, duration = auth.get("client_token"), auth.get("lease_duration")
        if (
            not isinstance(token, str)
            or not _credential(token)
            or type(duration) is not int
            or not 1 <= duration <= 2**31 - 1
        ):
            raise BackendUnavailableError("Vault returned an invalid AppRole lease.")
        return token, duration

    def _metadata(self, path: str) -> dict[str, object]:
        status = None
        retryable = False
        try:
            with self.adapter.get(
                url=path, stream=True, headers={"Accept-Encoding": "identity"}
            ) as response:
                status = response.status_code
                if status == 200 and response.headers.get("Content-Encoding", "").lower() in (
                    "",
                    "identity",
                ):
                    raw = bytearray()
                    for part in response.iter_content(chunk_size=64 * 1024):
                        if len(raw) + len(part) > _vault_pqc.METADATA_LIMIT:
                            break
                        raw.extend(part)
                    else:
                        return _vault_pqc.metadata_data(bytes(raw))
        except SSLError:
            pass
        except (Timeout, ConnectionError):
            retryable = True
        except (OSError, RequestException, ValueError):
            pass
        if retryable_failure(status, retryable):
            raise RetryableTransportError("Vault is temporarily unavailable.")
        raise BackendUnavailableError("Vault key metadata could not be verified.")

    def approved_key_version(
        self, mount: str, key: str, versions: frozenset[int] = frozenset()
    ) -> int:
        VaultProfile._require_current_policy(self.profile)
        if not self.profile._strict_pqc:
            raise BackendUnavailableError("Strict Vault transport is required.")
        path = f"/v1/{mount}/keys/{key}"
        latest = _vault_pqc.approved_latest(self._metadata(path), key)
        for version in _vault_pqc.historical_versions(versions, latest):
            _vault_pqc.approve_version(self._metadata(f"{path}/{version}"), key, version)
        return latest

    def approve_rewrap(self, mount: str, key: str, source: int, target: int) -> None:
        VaultProfile._require_current_policy(self.profile)
        path = f"/v1/{mount}/keys/{key}"
        _vault_pqc.approve_rewrap_policy(self._metadata(path), key, source, target)
        if self.profile._strict_pqc:
            # Do not infer the type of a historical key from its creation timestamp.
            _vault_pqc.approve_version(self._metadata(f"{path}/{source}"), key, source)

    def call(self, mount: str, key: str, value: str, encrypt: bool) -> str:
        VaultProfile._require_current_policy(self.profile)
        strict = self.profile._strict_pqc
        pinned = None
        if strict:
            versions = frozenset() if encrypt else frozenset({_vault_pqc.ciphertext_version(value)})
            pinned = self.approved_key_version(mount, key, versions)
        if encrypt:
            data = _read_response(
                lambda: self.transit.encrypt_data(
                    name=key, plaintext=value, mount_point=mount, key_version=pinned
                ),
                "data",
            )
            result = data.get("ciphertext")
        else:
            data = _read_response(
                lambda: self.transit.decrypt_data(name=key, ciphertext=value, mount_point=mount),
                "data",
            )
            result = data.get("plaintext")
        if not isinstance(result, str):
            raise BackendUnavailableError("Vault returned invalid Transit data.")
        if encrypt and pinned is not None:
            _vault_pqc.require_ciphertext_version(result, pinned, data.get("key_version"))
        return result

    def batch(self, mount: str, key: str, batch: VaultBatch) -> list[bytes]:
        VaultProfile._require_current_policy(self.profile)
        op = batch.operation
        status = None
        retryable = False
        try:
            with self.adapter.post(
                url=f"/v1/{mount}/{op}/{key}",
                data=batch.body,
                headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
                stream=True,
            ) as response:
                status = response.status_code
                raw = bytearray()
                if status in DETAIL_STATUSES:
                    if response.headers.get("Content-Encoding", "").lower() not in ("", "identity"):
                        raise batch.fail(BatchFailureReason.INVALID_RESULT)
                    for part in response.iter_content(chunk_size=64 * 1024):
                        if len(raw) + len(part) > batch.response_limit:
                            raise batch.fail(BatchFailureReason.INVALID_RESULT)
                        raw.extend(part)
                return parse(batch, status, bytes(raw))
        except SSLError:
            pass
        except (Timeout, ConnectionError):
            retryable = True
        except (OSError, RequestException, ValueError):
            pass
        reason = (
            BatchFailureReason.RETRYABLE_TRANSPORT
            if retryable_failure(status, retryable, detail_statuses=DETAIL_STATUSES)
            else BatchFailureReason.BACKEND_UNAVAILABLE
        )
        raise batch.fail(reason)
