"""A stand-in for a boneIO Black controller's native API on 127.0.0.1, steered by its attributes."""

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any

from aiohttp import WSMsgType, web
from conftest import load_examples, load_labelled

from aioboneio import comparison_code

KEY = "boneio_pat_test_key"
PASSWORD = "fake-admin-password-4b1d"


class FakeController:
    """Serves ``/api/native/ws`` the way the controller does, and records what the client did.

    A test changes the attributes to steer the next connection or message:
    ``keys`` maps each valid secret to its end of validity, ``refuse`` answers the
    handshake with ``(status, code, headers)`` instead of the upgrade, ``hello`` and
    ``snapshot`` are the messages sent, ``before_snapshot`` goes out after a
    ``subscribe`` and before its ``snapshot``, ``errors`` maps a command to the error
    code of its ``result``, ``silent`` leaves requests unanswered, ``hold`` keeps back
    that many answers and then sends them last first, and ``deaf`` leaves pings
    unanswered. ``received`` holds every client message and ``heard`` is set at each
    one; ``connections``, ``authorizations`` and ``query_strings`` hold the key, the
    ``Authorization`` header and the query string of every accepted connection, in order.

    Over HTTP it serves pairing: ``pairing`` answers ``GET /api/native/pairing``
    (built from the authority given to ``start``), ``pairing_second`` the second
    such request instead, when set. ``POST /api/login`` takes the user names and
    passwords of ``accounts``, counts every request in ``logins`` and gives a token
    that goes into ``tokens``; ``POST /api/api-keys`` wants such a token, records its
    body in ``key_requests`` and makes a key valid for ``key_days``. ``route_refusals``
    maps any of the three paths to ``(status, body, headers)`` sent instead.

    A ``rotate_key`` is answered in the shape of the document's ``rotate_key-result``
    with a new key valid for ``key_days``, whose ``key`` goes into ``renewed``. The key
    it renews is dropped when the new one first opens a connection; renewing the same
    key again before that drops the unused new one. ``lose_renewals`` is how many
    ``rotate_key`` are answered by closing the socket with 1011 instead, after the key
    was made.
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
        self.pairing: dict[str, Any] = load_labelled()["pairing"]
        self.pairing_second: dict[str, Any] | None = None
        self.accounts: dict[str, str] = {"admin": PASSWORD}
        self.logins = 0
        self.tokens: dict[str, str] = {}
        self.key_requests: list[dict[str, Any]] = []
        # The code ``POST /api/native/pair`` accepts (10 bytes); ``None`` answers 409. ``pair_requests`` are the bodies;
        # ``bad_proof`` answers with a proof made without the code.
        self.pairing_code: bytes | None = None
        self.pair_requests: list[dict[str, Any]] = []
        self.bad_proof = False
        self.key_days = 365
        self.renewed: list[dict[str, Any]] = []
        self.lose_renewals = 0
        self.route_refusals: dict[str, tuple[int, dict[str, Any], dict[str, str]]] = {}
        self._rotated = load_labelled()["rotate_key-result"]
        self._held: list[dict[str, Any]] = []
        self._pairing_requests = 0
        # New key -> the key it renews, which stops working when the new one is first used.
        self._renews: dict[str, str] = {}

    async def start(self, port: int = 0, tls: ssl.SSLContext | None = None, *, authority: str | None = None) -> None:
        """Listen on ``port``, over TLS with ``tls``; ``authority`` is the PEM ``pairing`` names."""
        if authority is not None:
            der = ssl.PEM_cert_to_DER_cert(authority)
            self.pairing = {"trust": "pinned", "ca": authority, "code": comparison_code(der)}
        app = web.Application()
        app.router.add_get("/api/native/ws", self._socket)
        app.router.add_get("/api/native/pairing", self._pairing)
        app.router.add_post("/api/native/pair", self._pair)
        app.router.add_post("/api/login", self._login)
        app.router.add_post("/api/api-keys", self._api_keys)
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
        if key in self._renews:
            self.keys.pop(self._renews.pop(key), None)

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
                await self._answer(ws, key, json.loads(message.data))
        finally:
            del self.sockets[ws]
            if not self.sockets:
                self.idle.set()
        return ws

    async def _answer(self, ws: web.WebSocketResponse, key: str, message: dict[str, Any]) -> None:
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
            error = self.errors.get(message.get("command") or message.get("type", ""))
            if error is None and message.get("type") == "rotate_key":
                answer = {**self._rotated, "id": message["id"], "key": self._renew(key)}
                if self.lose_renewals:
                    self.lose_renewals -= 1
                    await ws.close(code=1011)
                    return
            else:
                answer = {"type": "result", "id": message["id"], "ok": error is None}
            if error is not None:
                answer["error"] = error
            self._held.append(answer)
            if len(self._held) >= self.hold:
                for held in reversed(self._held):
                    await ws.send_json(held)
                self._held.clear()

    def _renew(self, old: str) -> dict[str, Any]:
        """Make a key that renews ``old`` and return the ``key`` of the answer; it replaces one not used yet."""
        for unused, renewed in list(self._renews.items()):
            if renewed == old:
                del self._renews[unused]
                self.keys.pop(unused, None)
        secret = f"boneio_pat_{secrets.token_urlsafe(24)}"
        expires = datetime.now(UTC) + timedelta(days=self.key_days)
        self.keys[secret] = expires
        self._renews[secret] = old
        key = {**self._rotated["key"], "id": secrets.token_hex(4), "secret": secret, "expires_at": expires.isoformat()}
        self.renewed.append(key)
        return key

    async def _pairing(self, request: web.Request) -> web.Response:
        if refused := self._refused(request):
            return refused
        self._pairing_requests += 1
        second = self._pairing_requests == 2 and self.pairing_second is not None
        return web.json_response(self.pairing_second if second else self.pairing)

    async def _pair(self, request: web.Request) -> web.Response:
        """The controller's side of the pairing with a code, as the plan's binding specification has it."""
        if refused := self._refused(request):
            return refused
        body = await request.json()
        self.pair_requests.append(body)
        if self.pairing_code is None:
            return web.json_response({"code": "no_pairing_code"}, status=409)
        ca = ssl.PEM_cert_to_DER_cert(self.pairing["ca"]) if self.pairing["ca"] else b""
        binding = self.pairing["trust"].encode() + b"\x00" + ca
        nonce = _unb64(body["client_nonce"])
        k = hmac.new(self.pairing_code, b"boneio-pair-v1 key", hashlib.sha256).digest()
        want = hmac.new(k, b"client" + binding + nonce, hashlib.sha256).digest()
        if not hmac.compare_digest(want, _unb64(body["answer"])):
            return web.json_response({"code": "wrong_code"}, status=401)
        made = await self._api_keys_made(body["name"])
        if self.bad_proof:
            k = bytes(32)
        message = b"controller" + binding + nonce + hashlib.sha256(made["secret"].encode()).digest()
        proof = hmac.new(k, message, hashlib.sha256).digest()
        return web.json_response({**made, "proof": base64.urlsafe_b64encode(proof).rstrip(b"=").decode()})

    async def _login(self, request: web.Request) -> web.Response:
        self.logins += 1
        if refused := self._refused(request):
            return refused
        body = await request.json()
        username = body.get("username")
        if username not in self.accounts or self.accounts[username] != body.get("password"):
            return web.json_response({"detail": "Invalid credentials"}, status=401)
        token = f"fake-token-{secrets.token_hex(8)}"
        self.tokens[token] = username
        return web.json_response({"token": token, "role": "admin", "username": username})

    async def _api_keys(self, request: web.Request) -> web.Response:
        if refused := self._refused(request):
            return refused
        owner = self.tokens.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if owner is None:
            return web.json_response({"detail": "Not authenticated"}, status=401)
        body = await request.json()
        self.key_requests.append(body)
        return web.json_response(await self._api_keys_made(body["name"], owner, body["scope"]))

    async def _api_keys_made(self, name: str, owner: str = "admin", scope: str = "integration") -> dict[str, Any]:
        now = datetime.now(UTC)
        expires = now + timedelta(days=self.key_days)
        secret = f"boneio_pat_{secrets.token_urlsafe(24)}"
        self.keys[secret] = expires
        key = {
            "id": secrets.token_hex(4),
            "name": name,
            "owner": owner,
            "scope": scope,
            "created_at": now.isoformat(),
            "expires_at": expires.isoformat(),
            "last_used": "",
            "last_ip": "",
            "last_agent": "",
        }
        return {"key": key, "secret": secret}

    def _refused(self, request: web.Request) -> web.Response | None:
        if request.path not in self.route_refusals:
            return None
        status, body, headers = self.route_refusals[request.path]
        return web.json_response(body, status=status, headers=headers)


def _refusal(status: int, code: str, headers: dict[str, str]) -> web.Response:
    return web.json_response({"detail": code.replace("_", " "), "code": code}, status=status, headers=headers)


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
