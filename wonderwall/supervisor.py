"""Supervision for the blocking service threads (DNS, HTTP proxy)."""

import asyncio
import logging
import threading
from collections.abc import Callable

log = logging.getLogger(__name__)


def start_supervised(
    name: str, target: Callable[[], None], loop: asyncio.AbstractEventLoop
) -> asyncio.Future:
    """Run a blocking `target` in a daemon thread and return a future that fails if it stops.

    The target is expected to run forever, so any exit -- exception or normal
    return -- is logged through the configured handlers and set on the future.
    The thread stays a daemon so a crash elsewhere can still end the process.
    """
    future = loop.create_future()

    def finish(exc: BaseException) -> None:
        if not future.done():
            future.set_exception(exc)

    def report(exc: BaseException) -> None:
        try:
            loop.call_soon_threadsafe(finish, exc)
        except RuntimeError:
            pass  # loop already closed: the process is shutting down anyway

    def run() -> None:
        try:
            target()
        except BaseException as e:
            log.critical("%s thread crashed", name, exc_info=True)
            report(e)
        else:
            log.critical("%s thread exited unexpectedly", name)
            report(RuntimeError(f"{name} thread exited"))

    threading.Thread(target=run, name=name, daemon=True).start()
    return future
