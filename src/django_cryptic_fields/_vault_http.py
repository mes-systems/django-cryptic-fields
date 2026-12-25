"""Loaded on first Transit operation only. No process-global environment credentials."""

from hvac.adapters import RawAdapter
from hvac.api.secrets_engines import Transit
from requests import Response, Session
from requests.exceptions import ConnectionError, RequestException, SSLError, Timeout

from .errors import BackendUnavailableError, RetryableTransportError
from .vault import VaultProfile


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

    def close(self) -> None:
        self.adapter.close()

    def call(self, mount: str, key: str, value: str, encrypt: bool) -> str:
        # A non-200 is never interpreted as application data. Discard remote bodies,
        # URLs and SDK exceptions; they may contain request-specific secrets.
        retryable = False
        try:
            response: Response
            if encrypt:
                response = self.transit.encrypt_data(name=key, plaintext=value, mount_point=mount)
            else:
                response = self.transit.decrypt_data(name=key, ciphertext=value, mount_point=mount)
            with response:
                if response.status_code == 200:
                    body = response.json()
                    data = body.get("data") if isinstance(body, dict) else None
                    field = "ciphertext" if encrypt else "plaintext"
                    if isinstance(data, dict) and isinstance(data.get(field), str):
                        return data[field]
                retryable = response.status_code in {429, 502, 503, 504}
        except SSLError:
            pass
        except (Timeout, ConnectionError):
            retryable = True
        except (OSError, RequestException, ValueError):
            pass
        if retryable:
            raise RetryableTransportError("Vault Transit is temporarily unavailable.")
        raise BackendUnavailableError(
            "Vault Transit rejected the request or returned invalid data."
        )
