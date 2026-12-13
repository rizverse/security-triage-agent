"""Select a Windows event loop compatible with the database clients."""

import asyncio
import sys
from collections.abc import Coroutine
from typing import Any


def configure_event_loop() -> None:
    """Install the selector policy on Windows before creating any loops."""
    if sys.platform == "win32":
        if not isinstance(asyncio.get_event_loop_policy(), asyncio.WindowsSelectorEventLoopPolicy):
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def run_async[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run a script with the platform-appropriate asyncio policy."""
    configure_event_loop()
    return asyncio.run(coroutine)
