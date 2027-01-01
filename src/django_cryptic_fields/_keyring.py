"""Private, immutable binding of envelope routes to trusted backend aliases."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ._envelope_codec import RouteIdentity
from .core import BackendRegistry
from .errors import ConfigurationError, InvalidCiphertextError

_MAX_ROUTES = 64


@dataclass(frozen=True, slots=True, eq=False, repr=False, init=False)
class KeyringSnapshot:
    """One writer, bounded readers, and no dynamic lookup by ciphertext key id.

    Stage a separately provisioned backend for reading before activating it for
    writes. An alias can identify only one route in a snapshot; distinct aliases
    are not proof of distinct key material, appropriate suite, or fleet rollout.
    The adapter must check suite/backend compatibility against trusted configuration.
    """

    active: RouteIdentity
    routes: Mapping[RouteIdentity, str]

    def __init__(self, *, active: RouteIdentity, routes: Mapping[RouteIdentity, str]) -> None:
        if type(active) is not RouteIdentity or not isinstance(routes, Mapping):
            raise ConfigurationError("Invalid keyring configuration.")
        copied: dict[RouteIdentity, str] = {}
        aliases: set[str] = set()
        for route, alias in routes.items():
            if len(copied) >= _MAX_ROUTES:
                raise ConfigurationError("Too many keyring routes.")
            if type(route) is not RouteIdentity or route in copied:
                raise ConfigurationError("Invalid or repeated keyring route.")
            if type(alias) is not str or not BackendRegistry._valid_name(alias) or alias in aliases:
                raise ConfigurationError("Invalid or repeated keyring backend alias.")
            copied[route] = alias
            aliases.add(alias)
        if active not in copied:
            raise ConfigurationError("Active keyring route is not configured.")
        object.__setattr__(self, "active", active)
        object.__setattr__(self, "routes", MappingProxyType(copied))

    @property
    def active_alias(self) -> str:
        """Trusted backend alias for the only write route."""
        return self.routes[self.active]

    def resolve(self, route: RouteIdentity) -> str:
        """Select exactly one configured reader or reject the envelope."""
        if type(route) is RouteIdentity:
            alias = self.routes.get(route)
            if alias is not None:
                return alias
        raise InvalidCiphertextError("Invalid DCF envelope.")

    def stage(self, route: RouteIdentity, backend_alias: str) -> "KeyringSnapshot":
        """Return a snapshot with an additional reader. Never replace a binding."""
        if type(route) is not RouteIdentity or route in self.routes:
            raise ConfigurationError("Invalid or repeated keyring route.")
        routes = dict(self.routes)
        routes[route] = backend_alias
        return KeyringSnapshot(active=self.active, routes=routes)

    def activate(self, route: RouteIdentity) -> "KeyringSnapshot":
        """Switch the writer to a known route; all readers remain configured."""
        return KeyringSnapshot(active=route, routes=self.routes)
