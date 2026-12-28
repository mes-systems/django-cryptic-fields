"""Loaded on first Transit operation only. No process-global environment credentials."""

from collections.abc import Callable

from hvac.adapters import RawAdapter
from hvac.api.auth_methods import AppRole
from hvac.api.secrets_engines import Transit
from requests import Response, Session
from requests.exceptions import ConnectionError, RequestException, SSLError, Timeout

from ._vault_batch import DETAIL_STATUSES, VaultBatch, parse
from .errors import BackendUnavailableError, BatchFailureReason, RetryableTransportError
from .vault import VaultAppRole, VaultProfile, _credential


def _read_response(send: Callable[[], Response], section: str) -> dict[str, object]:
    # Non-200 responses are never interpreted as application data. Discard remote
    # bodies, URLs and SDK exceptions; they may contain request-specific secrets.
    retryable = False
    try:
        with send() as response:
            if response.status_code == 200:
                body = response.json()
                data = body.get(section) if isinstance(body, dict) else None
                if isinstance(data, dict):
                    return data
            retryable = response.status_code in {429, 502, 503, 504}
    except SSLError:
        pass
    except (Timeout, ConnectionError):
        retryable = True
    except (OSError, RequestException, ValueError):
        pass
    if retryable:
        raise RetryableTransportError("Vault is temporarily unavailable.")
    raise BackendUnavailableError("Vault rejected the request or returned invalid data.")


class VaultHTTP:
    def __init__(self, profile: VaultProfile) -> None:
        session = Session()
        session.trust_env = False
        # hvac takes verify from a supplied session ahead of the adapter keyword.
        session.verify = profile.ca_bundle or True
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

    def call(self, mount: str, key: str, value: str, encrypt: bool) -> str:
        if encrypt:
            data = _read_response(
                lambda: self.transit.encrypt_data(name=key, plaintext=value, mount_point=mount),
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
        return result

    def batch(self, mount: str, key: str, batch: VaultBatch) -> list[bytes]:
        op = "encrypt" if batch.encrypt else "decrypt"
        retryable = False
        try:
            with self.adapter.post(
                url=f"/v1/{mount}/{op}/{key}",
                data=batch.body,
                headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
                stream=True,
            ) as response:
                raw = bytearray()
                if response.status_code in DETAIL_STATUSES:
                    if response.headers.get("Content-Encoding", "").lower() not in ("", "identity"):
                        raise batch.fail(BatchFailureReason.INVALID_RESULT)
                    for part in response.iter_content(chunk_size=64 * 1024):
                        if len(raw) + len(part) > batch.response_limit:
                            raise batch.fail(BatchFailureReason.INVALID_RESULT)
                        raw.extend(part)
                return parse(batch, response.status_code, bytes(raw))
        except SSLError:
            pass
        except (Timeout, ConnectionError):
            retryable = True
        except (OSError, RequestException, ValueError):
            pass
        reason = (
            BatchFailureReason.RETRYABLE_TRANSPORT
            if retryable
            else BatchFailureReason.BACKEND_UNAVAILABLE
        )
        raise batch.fail(reason)
