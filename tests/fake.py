"""A stand-in for a boneIO Black controller's native API on 127.0.0.1, steered by its attributes."""

import asyncio
import json
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

from aiohttp import WSMsgType, web
from conftest import load_examples, load_labelled

KEY = "boneio_pat_test_key"


class FakeController:
    """Serves ``/api/native/ws`` the way the controller does, and records what the client did.

    A test changes the attributes to steer the next connection or message:
    ``keys`` maps each valid secret to its end of validity, ``refuse`` answers the
    handshake with ``(status, code, headers)`` instead of the upgrade, ``hello`` and
    ``snapshot`` are the messages sent, ``before_snapshot`` goes out after a
    ``subscribe`` and before its ``snapshot``, ``errors`` maps a command to the error
    code of its ``result``, ``silent`` leaves requests unanswered, ``hold`` keeps back
    that many answers and then sends them last first, and ``deaf`` leaves pings
    unanswered. A ``rotate_key`` is answered with the document's ``rotate_key-result``.
    ``received`` holds every client message and ``heard`` is set at each one; ``connections``,
    ``authorizations`` and ``query_strings`` hold the key, the ``Authorization``
    header and the query string of every accepted connection, in order.
    """

    def __init__(self) -> None:
        examples = load_examples()
        self.keys: dict[str, datetime] = {KEY: datetime.now(UTC) + timedelta(days=365)}
        self.refuse: tuple[int, str, dict[str, str]] | None = None
        self.hello: dict[str, Any] = examples["hello"]
        self.snapshot: dict[str, Any] = examples["snapshot"]
        self.before_snapshot: list[dict[str, Any]] = []
        self.received: list[dict[str, Any]] = []
        self.errors: dict[str, str] = {}
        self.silent = False
        self.hold = 0
        self.heard = asyncio.Event()
        self.deaf = False
        self.connections: list[str] = []
        self.authorizations: list[str] = []
        self.query_strings: list[str] = []
        self.port = 0
        # Open sockets with their transports; ``idle`` is set while there are none.
        self.sockets: dict[web.WebSocketResponse, asyncio.Transport] = {}
        self.idle = asyncio.Event()
        self.idle.set()
        self._runner: web.AppRunner | None = None
        self._rotated = load_labelled()["rotate_key-result"]
        self._held: list[dict[str, Any]] = []

    async def start(self, port: int = 0, tls: ssl.SSLContext | None = None) -> None:
        app = web.Application()
        app.router.add_get("/api/native/ws", self._socket)
        # Without shutdown_timeout=0, cleanup() waits 60 s for open connections.
        self._runner = web.AppRunner(app, shutdown_timeout=0)
        await self._runner.setup()
        await web.TCPSite(self._runner, "127.0.0.1", port, ssl_context=tls).start()
        self.port = self._runner.addresses[0][1]

    async def stop(self) -> None:
        """Cut every socket without a CLOSE frame, then stop listening."""
        for transport in self.sockets.values():
            transport.abort()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    async def send(self, message: dict[str, Any]) -> None:
        for ws in self._open():
            await ws.send_json(message)

    async def close(self, code: int, *, abort: bool = False) -> None:
        """Close every socket with ``code``; with ``abort``, cut the transport right after the CLOSE frame."""
        for ws in self._open():
            if abort:
                await ws._writer.close(code)
                self.sockets[ws].abort()
            else:
                await ws.close(code=code)

    def _open(self) -> list[web.WebSocketResponse]:
        """The sockets whose transport is still up; a cut one stays in ``sockets`` until its handler ends."""
        return [ws for ws, transport in self.sockets.items() if not transport.is_closing()]

    async def _socket(self, request: web.Request) -> web.StreamResponse:
        if self.refuse is not None:
            status, code, headers = self.refuse
            return _refusal(status, code, headers)
        authorization = request.headers.get("Authorization", "")
        key = authorization.removeprefix("Bearer ")
        expires = self.keys.get(key) if authorization.startswith("Bearer ") else None
        if expires is None or expires <= datetime.now(UTC):
            return _refusal(401, "api_key_invalid", {})

        ws = web.WebSocketResponse(autoping=not self.deaf)
        await ws.prepare(request)
        assert request.transport is not None
        self.sockets[ws] = request.transport
        self.idle.clear()
        self.connections.append(key)
        self.authorizations.append(authorization)
        self.query_strings.append(request.query_string)
        try:
            await ws.send_json(self.hello)
            while True:
                message = await ws.receive()
                if message.type in (WSMsgType.PING, WSMsgType.PONG):
                    continue
                if message.type is not WSMsgType.TEXT:
                    break
                await self._answer(ws, json.loads(message.data))
        finally:
            del self.sockets[ws]
            if not self.sockets:
                self.idle.set()
        return ws

    async def _answer(self, ws: web.WebSocketResponse, message: dict[str, Any]) -> None:
        self.received.append(message)
        self.heard.set()
        if message.get("type") == "subscribe":
            if message.get("version") != 1:
                await ws.close(code=4010)
                return
            for before in self.before_snapshot:
                await ws.send_json(before)
            await ws.send_json(self.snapshot)
        elif "id" in message and not self.silent:
            error = self.errors.get(message.get("command", ""))
            if error is None and message.get("type") == "rotate_key":
                answer = {**self._rotated, "id": message["id"]}
            else:
                answer = {"type": "result", "id": message["id"], "ok": error is None}
            if error is not None:
                answer["error"] = error
            self._held.append(answer)
            if len(self._held) >= self.hold:
                for held in reversed(self._held):
                    await ws.send_json(held)
                self._held.clear()


def _refusal(status: int, code: str, headers: dict[str, str]) -> web.Response:
    return web.json_response({"detail": code.replace("_", " "), "code": code}, status=status, headers=headers)
