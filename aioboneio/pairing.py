"""Pairing: coming to trust a controller's certificate, then getting a key over the checked connection.

Nothing that could open the controller, neither a password nor a key, is sent
before its certificate checked against the authority the person is shown.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

import aiohttp
from yarl import URL

from .connection import SOCKET_PATH, Connection, _retry_after, _url
from .errors import (
    BoneIOError,
    CannotConnect,
    CertificateError,
    Forbidden,
    InvalidAuth,
    NotEnabled,
    NotReady,
    PairingError,
    ProtocolError,
    RateLimited,
)
from .models import Hello, Key
from .trust import authority, comparison_code, pinned_context

PAIRING_PATH = "/api/native/pairing"
TIMEOUT_SECONDS = 10.0
#: The most of an answer that is read; a larger one is not read on.
MAX_ANSWER_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class PairingOffer:
    """How to trust the controller at ``host`` and ``port``, checked there.

    ``tls`` is the context the second pairing request was verified with. ``ca`` is
    the DER of the controller's authority and ``code`` the code to show the person;
    both are ``None`` with ``hostname`` trust. ``create_key`` and ``exchange_key``
    send only to ``host`` and ``port``, the address the offer was checked at.
    """

    trust: Literal["pinned", "hostname"]
    ca: bytes | None
    code: str | None
    tls: ssl.SSLContext
    host: str
    port: int


async def fetch_pairing(
    session: aiohttp.ClientSession,
    host: str,
    port: int = 8443,
    *,
    system_context: ssl.SSLContext | None = None,
) -> PairingOffer:
    """Ask how to trust the controller, then ask again over a connection checked that way.

    With ``hostname`` trust the certificate is checked against ``system_context``,
    or the system's authorities when it is not given.

    Raises:
        PairingError: The answer is not one to trust, or it changed once checked.
        CertificateError: The checked connection did not verify.
        NotEnabled, Forbidden, NotReady: The controller refused to pair.
        CannotConnect: Anything else.
        ValueError: ``host`` and ``port`` are not an address; nothing was sent.
    """
    url = _url("https", host, port, PAIRING_PATH)
    told = await _pairing_answer(session, url, False)
    der: bytes | None = None
    code: str | None = None
    if told["trust"] == "pinned":
        der = authority(told["ca"])
        code = comparison_code(der)
        if told["code"] != code:
            raise PairingError("the code is not the one of the authority")
        tls = pinned_context(der)
    else:
        # Loading the system's authorities reads files: off the event loop.
        tls = system_context if system_context is not None else await asyncio.to_thread(ssl.create_default_context)
    if await _pairing_answer(session, url, tls) != told:
        raise PairingError("the controller answered differently once checked")
    return PairingOffer(told["trust"], der, code, tls, host, port)


async def create_key(
    session: aiohttp.ClientSession, offer: PairingOffer, username: str, password: str, *, name: str
) -> Key:
    """Sign in as an administrator and make an ``integration`` key named ``name``, at the offer's address only.

    Raises:
        InvalidAuth: The user name or password was refused.
        RateLimited: Too many sign-in attempts.
        Forbidden: The account may not make the key.
        CertificateError: The controller's certificate no longer checks.
        ProtocolError: An answer of the wrong shape.
        BoneIOError: Any other refusal; CannotConnect when it could not be asked.
        ValueError: The offer's ``host`` and ``port`` are not an address; nothing was sent.
    """
    login_url = _url("https", offer.host, offer.port, "/api/login")
    keys_url = _url("https", offer.host, offer.port, "/api/api-keys")
    login = await _post(session, login_url, offer.tls, json={"username": username, "password": password})
    token = login.get("token")
    if not isinstance(token, str):
        raise ProtocolError("the login answer has no token")
    made = await _post(
        session,
        keys_url,
        offer.tls,
        json={"name": name, "scope": "integration", "days": 365},
        headers={"Authorization": f"Bearer {token}"},
    )
    return Key.from_dict(made)


async def exchange_key(session: aiohttp.ClientSession, offer: PairingOffer, key: str) -> tuple[Hello, Key]:
    """Check a pasted key by connecting with it at the offer's address, and renew it; returns ``hello`` and the new key.

    The pasted key keeps working until the new one is first used.
    """
    url = _url("wss", offer.host, offer.port, SOCKET_PATH)
    connection = await Connection.open(session, str(url), key, offer.tls)
    try:
        return connection.hello, await connection.rotate_key()
    finally:
        await connection.close()


async def _pairing_answer(session: aiohttp.ClientSession, url: URL, tls: ssl.SSLContext | Literal[False]) -> Any:
    """The pairing answer, of the documented shape; ``tls=False`` does not check the certificate."""
    status, answer, _ = await _request(session, "GET", url, tls)
    if status == 404:
        raise NotEnabled("the native API is turned off")
    if status == 403:
        raise Forbidden(_code(answer))
    if status == 503:
        raise NotReady("the controller has no certificate authority yet")
    if status != 200:
        raise CannotConnect(f"{PAIRING_PATH} answered HTTP {status}")
    if not isinstance(answer, dict) or not {"trust", "ca", "code"} <= answer.keys():
        raise PairingError("the pairing answer is not of the documented shape")
    if answer["trust"] == "pinned":
        if not isinstance(answer["ca"], str) or not isinstance(answer["code"], str):
            raise PairingError("the pairing answer is not of the documented shape")
    elif answer["trust"] == "hostname":
        if answer["ca"] is not None or answer["code"] is not None:
            raise PairingError("the pairing answer is not of the documented shape")
    else:
        raise PairingError("the pairing answer names an unknown trust")
    return answer


async def _post(session: aiohttp.ClientSession, url: URL, tls: ssl.SSLContext, **kwargs: Any) -> dict[str, Any]:
    """The JSON object ``url`` answers with 200; every other status is the error it stands for."""
    status, answer, headers = await _request(session, "POST", url, tls, **kwargs)
    if status == 200:
        if not isinstance(answer, dict):
            raise ProtocolError("the answer is not a JSON object")
        return answer
    if status == 401:
        raise InvalidAuth("the sign-in was refused")
    if status == 403:
        raise Forbidden(_code(answer))
    if status == 429:
        raise RateLimited(_retry_after(headers))
    # The body is left out: it may echo what was sent.
    raise BoneIOError(f"{url.path} answered HTTP {status}")


async def _request(
    session: aiohttp.ClientSession,
    method: str,
    url: URL,
    tls: ssl.SSLContext | Literal[False],
    *,
    headers: Mapping[str, str] | None = None,
    **kwargs: Any,
) -> tuple[int, Any, Mapping[str, str]]:
    """The status, the JSON body (``None`` when it is not JSON or too large) and the headers of one answer.

    Redirects are not followed: what is sent goes only to the address the caller named. Nothing is decompressed,
    so the size limit counts what was sent, and a compressed answer reads as not JSON.
    """
    failure: BoneIOError
    try:
        async with (
            asyncio.timeout(TIMEOUT_SECONDS),
            session.request(
                method,
                url,
                ssl=tls,
                allow_redirects=False,
                # The status is read here, whatever the caller's session was made with.
                raise_for_status=False,
                auto_decompress=False,
                headers={"Accept-Encoding": "identity", **(headers or {})},
                **kwargs,
            ) as response,
        ):
            body = bytearray()
            async for chunk in response.content.iter_chunked(MAX_ANSWER_BYTES):
                body += chunk
                if len(body) > MAX_ANSWER_BYTES:
                    return response.status, None, response.headers
            try:
                return response.status, json.loads(body), response.headers
            except (ValueError, RecursionError):
                # RecursionError: arrays nested deeper than the interpreter's limit.
                return response.status, None, response.headers
    except aiohttp.ClientConnectorCertificateError as err:
        failure = CertificateError(str(err))
    except (aiohttp.ClientError, TimeoutError, OSError) as err:
        failure = CannotConnect(str(err) or "the controller did not answer in time")
    # Raised out here, so it keeps no reference to aiohttp's error: its repr shows the request's headers.
    raise failure


def _code(answer: Any) -> str | None:
    """The ``code`` of an error body, when it has one."""
    code = answer.get("code") if isinstance(answer, dict) else None
    return code if isinstance(code, str) else None
