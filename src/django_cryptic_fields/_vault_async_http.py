"""Native async HTTP for Vault. Imported only on first asynchronous Transit operation."""

from __future__ import annotations

import asyncio
import ssl

import httpx

from ._vault_batch import DETAIL_STATUSES, VaultBatch, parse
from .errors import BackendUnavailableError, BatchFailureReason, RetryableTransportError
from .vault import _MAX_CLIENTS, VaultAppRole, VaultProfile, _credential


def _tls_failure(exc: BaseException) -> bool:
    # httpcore/AnyIO wrap certificate failures as transport ConnectError.
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


class VaultAsyncHTTP:
    def __init__(self, profile: VaultProfile) -> None:
        # Constructed off the event loop: loading trust roots can read the filesystem.
        self.timeout = profile.timeout
        headers = {"X-Vault-Request": "true"}
        if profile.namespace is not None:
            headers["X-Vault-Namespace"] = profile.namespace
        self.client = httpx.AsyncClient(
            base_url=profile.address,
            headers=headers,
            verify=ssl.create_default_context(cafile=profile.ca_bundle)
            if profile.ca_bundle
            else True,
            trust_env=False,
            follow_redirects=False,
            timeout=profile.timeout,
            limits=httpx.Limits(max_connections=_MAX_CLIENTS, max_keepalive_connections=1),
        )

    async def aclose(self) -> None:
        try:
            # Public shutdown bounds the observer without cancelling actual disposal.
            await self.client.aclose()
            return
        except (asyncio.TimeoutError, httpx.HTTPError, OSError):
            pass
        raise BackendUnavailableError("Could not close the Vault HTTP transport.")

    async def _post(
        self, path: str, payload: dict[str, str], section: str, token: str | None = None
    ) -> dict[str, object]:
        retryable = False
        try:
            headers = {"X-Vault-Token": token} if token is not None else {}
            response = await asyncio.wait_for(
                self.client.post(path, headers=headers, json=payload), self.timeout
            )
            if response.status_code == 200:
                body = response.json()
                data = body.get(section) if isinstance(body, dict) else None
                if isinstance(data, dict):
                    return data
            retryable = response.status_code in {429, 502, 503, 504}
        except (asyncio.TimeoutError, httpx.TimeoutException):
            retryable = True
        except httpx.NetworkError as exc:
            retryable = not _tls_failure(exc)
        except httpx.RemoteProtocolError as exc:
            # httpcore's HTTP/1 EOF before *any* response has no chained socket
            # errno. requests reports this specific condition as ConnectionError.
            # Do not broaden to truncated bodies, malformed framing or headers.
            retryable = exc.args == ("Server disconnected without sending a response.",)
        except (httpx.HTTPError, OSError, ValueError, RecursionError):
            pass
        # Raise outside handlers so secrets in HTTP exception context aren't retained.
        if retryable:
            raise RetryableTransportError("Vault is temporarily unavailable.")
        raise BackendUnavailableError("Vault rejected the request or returned invalid data.")

    async def login(self, role: VaultAppRole) -> tuple[str, int]:
        data = await self._post(
            f"/v1/auth/{role.mount}/login",
            {"role_id": role.role_id, "secret_id": role.secret_id},
            "auth",
        )
        token, duration = data.get("client_token"), data.get("lease_duration")
        if (
            not isinstance(token, str)
            or not _credential(token)
            or type(duration) is not int
            or not 1 <= duration <= 2**31 - 1
        ):
            raise BackendUnavailableError("Vault returned an invalid AppRole lease.")
        return token, duration

    async def call(self, mount: str, key: str, value: str, encrypt: bool, token: str) -> str:
        action, incoming, outgoing = (
            ("encrypt", "plaintext", "ciphertext")
            if encrypt
            else ("decrypt", "ciphertext", "plaintext")
        )
        data = await self._post(f"/v1/{mount}/{action}/{key}", {incoming: value}, "data", token)
        result = data.get(outgoing)
        if not isinstance(result, str):
            raise BackendUnavailableError("Vault returned invalid Transit data.")
        return result

    async def batch(self, mount: str, key: str, batch: VaultBatch, token: str) -> list[bytes]:
        op = "encrypt" if batch.encrypt else "decrypt"

        async def receive() -> tuple[int, bytes]:
            async with self.client.stream(
                "POST",
                f"/v1/{mount}/{op}/{key}",
                content=batch.body,
                headers={
                    "Content-Type": "application/json",
                    "X-Vault-Token": token,
                    "Accept-Encoding": "identity",
                },
            ) as response:
                raw = bytearray()
                if response.status_code in DETAIL_STATUSES:
                    if response.headers.get("Content-Encoding", "").lower() not in ("", "identity"):
                        raise batch.fail(BatchFailureReason.INVALID_RESULT)
                    async for part in response.aiter_bytes(chunk_size=64 * 1024):
                        if len(raw) + len(part) > batch.response_limit:
                            raise batch.fail(BatchFailureReason.INVALID_RESULT)
                        raw.extend(part)
                return response.status_code, bytes(raw)

        retryable = False
        try:
            status, data = await asyncio.wait_for(receive(), self.timeout)
            return parse(batch, status, data)
        except (asyncio.TimeoutError, httpx.TimeoutException):
            retryable = True
        except httpx.NetworkError as exc:
            retryable = not _tls_failure(exc)
        except httpx.RemoteProtocolError as exc:
            retryable = exc.args == ("Server disconnected without sending a response.",)
        except (httpx.HTTPError, OSError, ValueError):
            pass
        reason = (
            BatchFailureReason.RETRYABLE_TRANSPORT
            if retryable
            else BatchFailureReason.BACKEND_UNAVAILABLE
        )
        raise batch.fail(reason)
