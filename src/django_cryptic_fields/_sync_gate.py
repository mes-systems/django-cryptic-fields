"""Serialize calls to a shared synchronous backend from threads and asyncio event loops."""

from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import Future
from threading import Lock, get_ident
from typing import TypeVar

_Input = TypeVar("_Input")
_Result = TypeVar("_Result")


class SyncGate:
    def __init__(self) -> None:
        self._lock = Lock()
        self._sync_waiting: OrderedDict[Future[None], None] = OrderedDict()
        self._async_waiting: OrderedDict[Future[None], None] = OrderedDict()
        self._sync_offer: Future[None] | None = None
        self._async_offer: Future[None] | None = None
        self._running: Future[None] | None = None
        self._owner: int | None = None

    def request(self, *, sync: bool) -> Future[None]:
        ready: Future[None] = Future()
        with self._lock:
            waiting = self._sync_waiting if sync else self._async_waiting
            waiting[ready] = None
            self._grant_next()
        return ready

    @staticmethod
    def _next(waiting: OrderedDict[Future[None], None]) -> Future[None] | None:
        while waiting:
            ready, _ = waiting.popitem(last=False)
            # asyncio's wrapper can independently cancel a queued future.
            if ready.set_running_or_notify_cancel():
                return ready
        return None

    def _grant_next(self) -> None:
        if self._running is not None or self._sync_offer is not None:
            return

        # A sync caller already has a thread. Do not make it wait on a worker
        # that could be queued behind that very caller in the default executor.
        self._sync_offer = self._next(self._sync_waiting)
        if self._sync_offer is not None:
            self._sync_offer.set_result(None)
        elif self._async_offer is None:
            self._async_offer = self._next(self._async_waiting)
            if self._async_offer is not None:
                self._async_offer.set_result(None)

    def withdraw(self, ready: Future[None]) -> None:
        """Withdraw queued or reserved work unless the backend operation has already begun."""
        with self._lock:
            if self._running is ready:
                return
            if self._sync_offer is ready:
                self._sync_offer = None
            elif self._async_offer is ready:
                self._async_offer = None
            else:
                self._sync_waiting.pop(ready, None)
                self._async_waiting.pop(ready, None)
            self._grant_next()

    def is_owner(self) -> bool:
        with self._lock:
            return self._owner == get_ident()

    def run(
        self,
        ready: Future[None],
        operation: Callable[[_Input], _Result],
        value: _Input,
        *,
        sync: bool,
    ) -> tuple[_Result] | None:
        with self._lock:
            available = self._sync_offer if sync else self._async_offer
            if (
                available is not ready
                or self._running is not None
                or (not sync and self._sync_offer is not None)
            ):
                # Cancelled, or a live sync caller took priority. This worker
                # has not touched the backend or changed anyone else's offer.
                return None
            self._running = ready
            self._owner = get_ident()
        try:
            return (operation(value),)
        finally:
            with self._lock:
                self._owner = None
                self._running = None
                if sync:
                    self._sync_offer = None
                else:
                    self._async_offer = None
                self._grant_next()
