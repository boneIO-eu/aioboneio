"""One WebSocket connection to a boneIO Black controller, from the handshake to the snapshot."""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import math
import ssl
from collections.abc import Mapping, Sequence
from typing import Any, Literal

import aiohttp
from yarl import URL

from .errors import (
    BoneIOError,
    CannotConnect,
    CertificateError,
    CommandError,
    Forbidden,
    InvalidAuth,
    NotConnected,
    NotPermitted,
    ProtocolError,
    RateLimited,
    UnsupportedVersion,
)
from .models import Hello, Key, Snapshot

_LOGGER = logging.getLogger(__name__)

PROTOCOL_VERSION = 1
HEARTBEAT_SECONDS = 20.0
SOCKET_PATH = "/api/native/ws"


class Connection:
    """An open connection whose reader task routes every server message until the socket ends.

    A ``snapshot`` goes to the waiting ``subscribe``, a ``result`` to the request
    waiting for its ``id``; every other message goes, unchanged and in order, to
    ``receive()``. Once the socket ends, ``receive()``, every request and everything
    still waiting raise the error that ended it.
    """

    def __init__(self, ws: aiohttp.ClientWebSocketResponse[Literal[True]], hello: Hello) -> None:
        self.hello = hello
        self._ws = ws
        self._messages: asyncio.Queue[dict[str, Any] | BoneIOError] = asyncio.Queue()
        self._snapshot: asyncio.Future[dict[str, Any]] | None = None
        self._error: BoneIOError | None = None
        self._waiting: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._ids = itertools.count(1)
        self._reader = asyncio.create_task(self._read())

    @property
    def closed(self) -> bool:
        return self._error is not None

    @classmethod
    async def open(
        cls,
        session: aiohttp.ClientSession,
        url: str,
        key: str,
        tls: ssl.SSLContext | None,
        *,
        timeout: float = 10.0,
    ) -> Connection:
        """Connect with ``key`` and read ``hello``.

        ``tls=None`` checks the certificate of a ``wss://`` address against the system's authorities; a ``ws://``
        address has none. A key that cannot be sent in a header is ``InvalidAuth`` before anything is sent.
        """
        if not key or any(char.isspace() or not char.isprintable() for char in key):
            raise InvalidAuth("the key is empty or holds white space or control characters")
        try:
            async with asyncio.timeout(timeout):
                ws = await session.ws_connect(
                    url,
                    headers={"Authorization": f"Bearer {key}"},
                    heartbeat=HEARTBEAT_SECONDS,
                    ssl=tls if tls is not None else True,
                    # Without ws_close, close() waits 10 s for the CLOSE frame of a controller that is gone.
                    timeout=aiohttp.ClientWSTimeout(ws_close=2.0),
                )
                try:
                    data = _decode(await ws.receive())
                    if data.get("type") != "hello":
                        raise ProtocolError("the first message is not hello")
                    hello = Hello.from_dict(data)
                    if hello.min_version > PROTOCOL_VERSION or hello.version < PROTOCOL_VERSION:
                        raise UnsupportedVersion(hello.version, hello.min_version)
                except BaseException:
                    await ws.close()
                    raise
        except aiohttp.ClientResponseError as err:
            # The handshake's own error, or the one of a session made with raise_for_status.
            failure: BoneIOError = _refusal(err)
        except aiohttp.ClientConnectorCertificateError as err:
            failure = CertificateError(str(err))
        except (aiohttp.ClientError, TimeoutError, OSError) as err:
            failure = CannotConnect(str(err) or "the controller did not answer in time")
        else:
            return cls(ws, hello)
        # Raised out here, so it keeps no reference to aiohttp's error: its repr shows the request's headers, the key's
        # among them.
        raise failure

    async def subscribe(self, entities: Sequence[str] | None = None, *, timeout: float = 30.0) -> Snapshot:
        """Start or restart the stream, only for ``entities`` when given, and return its snapshot."""
        message: dict[str, Any] = {"type": "subscribe", "version": PROTOCOL_VERSION}
        if entities is not None:
            message["entities"] = list(entities)
        self._snapshot = asyncio.get_running_loop().create_future()
        try:
            await self._send(message)
            async with asyncio.timeout(timeout):
                data = await self._snapshot
        except TimeoutError as err:
            raise CannotConnect("no snapshot came in time") from err
        finally:
            self._snapshot = None
        return Snapshot.from_dict(data)

    async def request(self, message: Mapping[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        """Send ``message`` with a new ``id`` and return the ``result`` with that ``id``.

        ``ok: false`` raises ``CommandError``, ``NotPermitted`` for the error ``not_permitted``;
        no answer within ``timeout`` raises ``CannotConnect``.
        """
        request_id = next(self._ids)
        answer = asyncio.get_running_loop().create_future()
        self._waiting[request_id] = answer
        try:
            async with asyncio.timeout(timeout):
                # The send counts too: it blocks while the controller does not read.
                await self._send({**message, "id": request_id})
                result: dict[str, Any] = await answer
        except TimeoutError as err:
            raise CannotConnect("no answer came in time") from err
        finally:
            del self._waiting[request_id]
            # The connection may have ended while the send was blocked; the caller has its error already.
            if answer.done() and not answer.cancelled():
                answer.exception()
        if result.get("ok") is not True:
            if result.get("error") == "not_permitted":
                raise NotPermitted
            raise CommandError(str(result.get("error")))
        return result

    async def command(self, entity_id: str, command: str, args: Mapping[str, Any] | None = None) -> None:
        """Tell an entity to do one of its ``commands``; the effect comes later as a ``state``."""
        message: dict[str, Any] = {"type": "command", "entity": entity_id, "command": command}
        if args is not None:
            message["args"] = dict(args)
        await self.request(message)

    async def set_area(self, device_id: str, area_name: str | None) -> None:
        """Put a device in the area named ``area_name``, or in none for ``None``."""
        await self.request({"type": "set_area", "device": device_id, "area_name": area_name})

    async def rename(self, device_id: str, name: str) -> None:
        """Give the device ``device_id`` the name ``name``. Sent as is: an old controller closes the socket on it."""
        await self.request({"type": "rename", "device": device_id, "name": name})

    async def rename_area(self, area_name: str, new_name: str) -> None:
        """Give the area named ``area_name`` the name ``new_name``; it keeps its id and its devices."""
        await self.request({"type": "rename_area", "area_name": area_name, "new_name": new_name})

    async def send_areas(self, names: Sequence[str]) -> None:
        """Tell the controller the client's own areas, the whole list; there is no answer. Sent as is."""
        await self._send({"type": "client_areas", "areas": list(names)})

    async def rotate_key(self) -> Key:
        """Renew the key this connection was opened with; the old one works until the new one is first used."""
        return Key.from_dict(await self.request({"type": "rotate_key"}))

    async def receive(self) -> dict[str, Any]:
        """The next server message other than a ``result`` and a ``snapshot``, as it came."""
        message = await self._messages.get()
        if isinstance(message, BoneIOError):
            self._messages.put_nowait(message)
            raise message
        return message

    def end(self) -> None:
        """End the connection now for everyone waiting on it with ``NotConnected``; ``close()`` closes the socket."""
        self._end(NotConnected())

    async def close(self) -> None:
        """Close the socket and end the reader; safe to call again and after the controller closed."""
        self._reader.cancel()
        await asyncio.wait([self._reader])
        self._end(NotConnected())
        await self._ws.close()

    async def _send(self, message: dict[str, Any]) -> None:
        if self._error is not None:
            raise self._error
        try:
            await self._ws.send_json(message)
        except ConnectionError as err:
            raise (self._error or NotConnected()) from err

    async def _read(self) -> None:
        try:
            while True:
                self._route(_decode(await self._ws.receive()))
        except ProtocolError as err:
            self._end(err)
            await self._ws.close(code=aiohttp.WSCloseCode.UNSUPPORTED_DATA)
        except BoneIOError as err:
            self._end(err)
        except Exception:
            # Whatever breaks the reader still ends the connection, so no caller waits forever.
            _LOGGER.exception("Closing the connection: a message from the controller could not be handled")
            self._end(ProtocolError("a message from the controller could not be handled"))
            await self._ws.close(code=aiohttp.WSCloseCode.INTERNAL_ERROR)

    def _route(self, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "result":
            request_id = message.get("id")
            # Only an int can be one of ours; a bool would pass for 1, and a list cannot be looked up.
            answer = self._waiting.get(request_id) if type(request_id) is int else None
            if answer is not None and not answer.done():
                answer.set_result(message)
            else:
                _LOGGER.debug("Passing over a result no request waits for: %r", request_id)
        elif kind == "snapshot":
            if self._snapshot is not None and not self._snapshot.done():
                self._snapshot.set_result(message)
            else:
                _LOGGER.debug("Passing over a snapshot no subscribe waits for")
        else:
            self._messages.put_nowait(message)

    def _end(self, error: BoneIOError) -> None:
        """Hand ``error`` to everyone waiting on the connection, and to everyone who asks later."""
        if self._error is not None:
            return
        self._error = error
        if self._snapshot is not None and not self._snapshot.done():
            self._snapshot.set_exception(error)
        for answer in self._waiting.values():
            if not answer.done():
                answer.set_exception(error)
        self._messages.put_nowait(error)


def _decode(message: aiohttp.WSMessage) -> dict[str, Any]:
    """The JSON object of a text frame; for anything else, raises the error that ends the connection."""
    if message.type is aiohttp.WSMsgType.TEXT:
        try:
            data = json.loads(message.data)
        except ValueError as err:
            raise ProtocolError("a frame is not JSON") from err
        if not isinstance(data, dict):
            raise ProtocolError("a frame is not a JSON object")
        return data
    if message.type is aiohttp.WSMsgType.BINARY:
        raise ProtocolError("a binary frame")
    if message.type is aiohttp.WSMsgType.CLOSE:
        # The code of the CLOSE frame itself: ws.close_code reads 1006 when the transport went first.
        if message.data == 4001:
            raise InvalidAuth("the key was revoked or expired")
        if message.data == 4010:
            raise UnsupportedVersion(None, None)
        raise NotConnected(message.data)
    # CLOSED, CLOSING, or ERROR when the transport broke or the peer stopped answering pings.
    raise NotConnected()


def _refusal(err: aiohttp.ClientResponseError) -> BoneIOError:
    """The error for a handshake answered with an HTTP status instead of the upgrade."""
    if err.status == 401:
        return InvalidAuth("the key was refused")
    if err.status == 403:
        return Forbidden()
    if err.status == 429:
        return RateLimited(_retry_after(err.headers))
    return CannotConnect(f"the controller refused the connection with HTTP {err.status}")


def _retry_after(headers: Mapping[str, str] | None) -> float | None:
    """The seconds of a ``Retry-After`` header, when it holds a finite number that is not negative."""
    try:
        seconds = float(headers.get("Retry-After", "")) if headers is not None else math.nan
    except ValueError:
        seconds = math.nan
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def _url(scheme: str, host: str, port: int, path: str) -> URL:
    """The URL of ``path`` at ``host`` and ``port``; an IPv6 literal may come with or without its brackets.

    Raises:
        ValueError: ``host`` is not a host name or address, or ``port`` is not a port.
    """
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return URL.build(scheme=scheme, host=host, port=port, path=path)
    except (TypeError, ValueError) as err:
        raise ValueError(f"not an address of a controller: {err}") from None
