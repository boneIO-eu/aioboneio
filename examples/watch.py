"""Print what boneIO Black controllers tell, one line per event, until Ctrl+C.

    read -rs BONEIO_KEY && export BONEIO_KEY
    python examples/watch.py --controller wss://192.168.1.50:8443 BONEIO_KEY root.crt

Each ``--controller`` is the controller's address with its port, the name of the
environment variable that holds its key (so the key is never on a command line
or in the shell's history) and, for ``wss://``, the file of its certificate
authority that examples/pair.py wrote. Give ``--controller`` once for every
controller to watch.
"""

import argparse
import asyncio
import logging
import os
import ssl
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import NoReturn
from urllib.parse import urlsplit

import aiohttp

from aioboneio import (
    BoneIOError,
    Client,
    EntityAdded,
    EntityUpdated,
    Message,
    PairingError,
    StateChanged,
    authority,
    pinned_context,
)


def describe(event: Message) -> str:
    """One line for ``event``; a state is cut to 120 characters."""
    if isinstance(event, StateChanged):
        return f"state {event.entity.id} {str(event.entity.state)[:120]}"
    if isinstance(event, EntityAdded | EntityUpdated):
        return f"{type(event).__name__} {event.entity.id}"
    return repr(event)


def printer(client: Client, host: str) -> Callable[[Message], None]:
    """A listener that prints each event of ``client`` after its controller's serial."""

    def show(event: Message) -> None:
        print(f"{client.hello.serial if client.hello else host}: {describe(event)}")

    return show


async def watch(
    controllers: list[tuple[str, str, int, str, ssl.SSLContext | None]], refuse: Callable[[str], NoReturn]
) -> None:
    """Watch every controller; ``refuse`` ends the program for an address the client does not take."""
    async with aiohttp.ClientSession() as session:
        clients: list[Client] = []
        try:
            for url, host, port, key, tls in controllers:
                try:
                    client = Client(session, host, key, tls=tls, port=port)
                except ValueError as err:
                    refuse(f"{url}: {err}")
                client.listen(printer(client, host))
                clients.append(client)
                try:
                    await client.start()
                except BoneIOError as err:
                    raise SystemExit(f"{url}: {err}") from None
            # Until Ctrl+C cancels this.
            await asyncio.Event().wait()
        finally:
            for client in clients:
                await client.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Print what boneIO Black controllers tell, until Ctrl+C.")
    parser.add_argument(
        "--controller",
        action="append",
        nargs="+",
        required=True,
        metavar="URL KEY_VARIABLE [CA_FILE]",
        help="ws://HOST:PORT or wss://HOST:PORT, the environment variable with its key, for wss:// its authority",
    )
    args = parser.parse_args()
    controllers: list[tuple[str, str, int, str, ssl.SSLContext | None]] = []
    for given in args.controller:
        if len(given) not in (2, 3):
            parser.error("--controller takes URL KEY_VARIABLE [CA_FILE]")
        url, variable, ca_file = given[0], given[1], given[2] if len(given) == 3 else None
        try:
            address = urlsplit(url)
            scheme, host, port = address.scheme, address.hostname, address.port
        except ValueError:
            scheme, host, port = "", None, None
        if scheme not in ("ws", "wss") or host is None or port is None:
            parser.error(f"{url}: give ws://HOST:PORT or wss://HOST:PORT")
        key = os.environ.get(variable)
        if not key:
            # Not the name itself: it may be the key, put there by mistake.
            parser.error(f"{url}: give the name of an environment variable that holds the key, not the key")
        tls = None
        if scheme == "wss":
            if ca_file is None:
                parser.error(f"{url}: wss:// needs the controller's authority file; examples/pair.py writes one")
            try:
                tls = pinned_context(authority(Path(ca_file).read_text()))
            except (OSError, ValueError, PairingError) as err:
                parser.error(f"{ca_file}: not an authority file examples/pair.py wrote ({err})")
        controllers.append((url, host, port, key, tls))

    logging.basicConfig()
    with suppress(KeyboardInterrupt):
        asyncio.run(watch(controllers, parser.error))


if __name__ == "__main__":
    main()
