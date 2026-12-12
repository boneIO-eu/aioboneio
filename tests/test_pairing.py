"""Pairing: the authority is checked before anything is sent, and only then a password or a key."""

import asyncio
import gzip
import json
import logging
import socket
import ssl
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from typing import Any

import aiohttp
import aiohttp.web
import pytest
from aiohttp.abc import AbstractResolver, ResolveResult
from conftest import Authority, MakeLeaf, ServerContext
from fake import KEY, PASSWORD, FakeController

from aioboneio import (
    BoneIOError,
    CannotConnect,
    CertificateError,
    Client,
    Forbidden,
    InvalidAuth,
    Key,
    NotEnabled,
    NotReady,
    PairingError,
    PairingOffer,
    RateLimited,
    comparison_code,
    create_key,
    exchange_key,
    fetch_pairing,
)
from aioboneio.connection import Connection

HOST = "127.0.0.1"
PAIRING_PATH = "/api/native/pairing"


@pytest.fixture
async def controller(
    controller: FakeController, ca: Authority, make_leaf: MakeLeaf, server_context: ServerContext
) -> FakeController:
    """The fake controller over TLS with a certificate from ``ca``, naming ``ca`` in its pairing answer."""
    await controller.stop()
    await controller.start(tls=server_context(make_leaf(ca.cert, ca.key)), authority=ca.pem)
    return controller


async def make_key(session: aiohttp.ClientSession, controller: FakeController, password: str = PASSWORD) -> Key:
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)
        return await create_key(session, offer, "admin", password, name="Home Assistant")


async def test_a_pinned_offer_carries_the_authority_and_its_code(
    controller: FakeController, session: aiohttp.ClientSession, ca: Authority
) -> None:
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)

    assert offer.trust == "pinned"
    assert (offer.host, offer.port) == (HOST, controller.port)
    assert offer.ca == ca.der
    assert offer.code == comparison_code(ca.der)


async def test_pairing_with_a_password_makes_an_integration_key(
    controller: FakeController, session: aiohttp.ClientSession
) -> None:
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)
        key = await create_key(session, offer, "admin", PASSWORD, name="Home Assistant")

    assert controller.key_requests == [{"name": "Home Assistant", "scope": "integration", "days": 365}]
    assert key.secret in controller.keys
    await connects(session, controller, key, offer)
    assert controller.connections == [key.secret]


async def connects(session: aiohttp.ClientSession, controller: FakeController, key: Key, offer: PairingOffer) -> None:
    """A client with ``key`` and ``offer.tls`` connects to ``controller``."""
    client = Client(session, HOST, key, tls=offer.tls, port=controller.port)
    try:
        async with asyncio.timeout(5):
            await client.start()
        assert client.connected
    finally:
        await client.stop()


def _two_authorities(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing = {**controller.pairing, "ca": ca.pem + other_ca.pem}


def _a_code_of_another_authority(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing = {**controller.pairing, "code": comparison_code(other_ca.der)}


def _another_answer_once_checked(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing_second = {"trust": "pinned", "ca": other_ca.pem, "code": comparison_code(other_ca.der)}


def _another_authority_than_served(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing = {"trust": "pinned", "ca": other_ca.pem, "code": comparison_code(other_ca.der)}


def _an_unknown_trust(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing = {"trust": "something", "ca": None, "code": None}


def _a_too_large_answer(controller: FakeController, ca: Authority, other_ca: Authority) -> None:
    controller.pairing = {**controller.pairing, "padding": "x" * 64 * 1024}


@pytest.mark.parametrize(
    ("steer", "error"),
    [
        (_two_authorities, PairingError),
        (_a_code_of_another_authority, PairingError),
        (_another_answer_once_checked, PairingError),
        (_another_authority_than_served, CertificateError),
        (_an_unknown_trust, PairingError),
        (_a_too_large_answer, PairingError),
    ],
    ids=[
        "two authorities",
        "wrong code",
        "another answer once checked",
        "another authority",
        "unknown trust",
        "too large",
    ],
)
async def test_nothing_is_sent_to_a_controller_that_does_not_check(
    steer: Callable[[FakeController, Authority, Authority], None],
    error: type[BoneIOError],
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    other_ca: Authority,
) -> None:
    steer(controller, ca, other_ca)

    with pytest.raises(error):
        await make_key(session, controller)

    assert controller.logins == 0
    assert controller.key_requests == []


@pytest.mark.parametrize(
    "body",
    [
        b"not JSON",
        b"[]",
        b'{"trust": "pinned"}',
        b'{"trust": "pinned", "ca": 1, "code": 2}',
        b"[" * 60_000,
        None,
    ],
    ids=["not JSON", "not an object", "missing fields", "wrong types", "nested too deep", "compressed"],
)
async def test_an_answer_that_is_not_a_pairing_answer_is_refused(
    body: bytes | None,
    session: aiohttp.ClientSession,
    ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    async def answer(request: aiohttp.web.Request) -> aiohttp.web.Response:
        if body is None:
            # A good answer, compressed though not asked for: its size could be anything once decompressed.
            good = {"trust": "pinned", "ca": ca.pem, "code": comparison_code(ca.der)}
            compressed = gzip.compress(json.dumps(good).encode())
            return aiohttp.web.Response(
                body=compressed, content_type="application/json", headers={"Content-Encoding": "gzip"}
            )
        return aiohttp.web.Response(body=body, content_type="application/json")

    app = aiohttp.web.Application()
    app.router.add_get(PAIRING_PATH, answer)
    runner = aiohttp.web.AppRunner(app, shutdown_timeout=0)
    await runner.setup()
    try:
        await aiohttp.web.TCPSite(runner, HOST, 0, ssl_context=server_context(make_leaf(ca.cert, ca.key))).start()

        with pytest.raises(PairingError):
            async with asyncio.timeout(5):
                await fetch_pairing(session, HOST, runner.addresses[0][1])
    finally:
        await runner.cleanup()


@pytest.mark.parametrize(
    ("refusal", "error"),
    [
        ((404, {"detail": "Not Found"}, {}), NotEnabled),
        ((403, {"detail": "HTTPS required", "code": "https_required"}, {}), Forbidden),
        ((503, {"detail": "No authority yet", "code": "ca_not_ready"}, {}), NotReady),
        (None, CannotConnect),
    ],
    ids=["turned off", "not over HTTPS", "no authority yet", "nothing listens"],
)
async def test_pairing_errors(
    refusal: tuple[int, dict[str, Any], dict[str, str]] | None,
    error: type[BoneIOError],
    controller: FakeController,
    session: aiohttp.ClientSession,
) -> None:
    if refusal is None:
        await controller.stop()
    else:
        controller.route_refusals[PAIRING_PATH] = refusal

    with pytest.raises(error) as caught:
        async with asyncio.timeout(5):
            await fetch_pairing(session, HOST, controller.port)

    if isinstance(caught.value, Forbidden):
        assert caught.value.code == "https_required"


@pytest.mark.parametrize(
    ("path", "refusal", "error"),
    [
        (PAIRING_PATH, (404, {"detail": "Not Found"}, {}), NotEnabled),
        (PAIRING_PATH, (503, {"detail": "No authority yet", "code": "ca_not_ready"}, {}), NotReady),
        ("/api/login", (401, {"detail": "Invalid credentials"}, {}), InvalidAuth),
        ("/api/login", (429, {"detail": "Too many sign-in attempts."}, {"Retry-After": "30"}), RateLimited),
    ],
    ids=["turned off", "no authority yet", "wrong password", "too many logins"],
)
async def test_a_session_that_raises_for_status_reads_the_same(
    controller: FakeController, path: str, refusal: tuple[int, dict[str, Any], dict[str, str]], error: type[BoneIOError]
) -> None:
    controller.route_refusals[path] = refusal

    async with aiohttp.ClientSession(raise_for_status=True) as session:
        with pytest.raises(error):
            await make_key(session, controller)


async def test_an_address_that_is_no_address_is_refused_before_anything_is_sent(
    controller: FakeController, session: aiohttp.ClientSession
) -> None:
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)

    with pytest.raises(ValueError):
        await fetch_pairing(session, f"{HOST}/x", controller.port)
    with pytest.raises(ValueError):
        await create_key(session, replace(offer, host=f"{HOST}/x"), "admin", PASSWORD, name="Home Assistant")
    with pytest.raises(ValueError):
        await exchange_key(session, replace(offer, host=f"{HOST}/x"), KEY)

    assert controller.logins == 0
    assert controller.connections == []


@pytest.mark.parametrize("host", ["::1", "[::1]"])
async def test_an_ipv6_literal_is_taken_with_or_without_brackets(session: aiohttp.ClientSession, host: str) -> None:
    with socket.socket(socket.AF_INET6) as unused:
        unused.bind(("::1", 0))
        port = unused.getsockname()[1]

    # Nothing listens there: an address that was taken is one that could not be reached.
    with pytest.raises(CannotConnect):
        async with asyncio.timeout(5):
            await fetch_pairing(session, host, port)


async def test_a_wrong_password_is_invalid_auth(controller: FakeController, session: aiohttp.ClientSession) -> None:
    with pytest.raises(InvalidAuth):
        await make_key(session, controller, "not the password")

    assert controller.logins == 1
    assert controller.key_requests == []


async def test_too_many_logins_is_rate_limited(controller: FakeController, session: aiohttp.ClientSession) -> None:
    controller.route_refusals["/api/login"] = (429, {"detail": "Too many sign-in attempts."}, {"Retry-After": "30"})

    with pytest.raises(RateLimited) as caught:
        await make_key(session, controller)

    assert caught.value.retry_after == 30


async def test_an_account_that_may_not_make_keys_is_forbidden(
    controller: FakeController, session: aiohttp.ClientSession
) -> None:
    controller.route_refusals["/api/api-keys"] = (403, {"detail": "Sign in again.", "code": "reauth_required"}, {})

    with pytest.raises(Forbidden) as caught:
        await make_key(session, controller)

    assert caught.value.code == "reauth_required"


async def test_a_redirect_is_not_followed(controller: FakeController, session: aiohttp.ClientSession) -> None:
    controller.route_refusals["/api/login"] = (307, {}, {"Location": PAIRING_PATH})

    with pytest.raises(BoneIOError, match="/api/login answered HTTP 307"):
        await make_key(session, controller)

    assert controller.logins == 1


class _Loopback(AbstractResolver):
    """Resolves every name to 127.0.0.1, so a test can reach the fake by a name its certificate lacks."""

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        return [
            ResolveResult(
                hostname=host, host=HOST, port=port, family=socket.AF_INET, proto=0, flags=socket.AI_NUMERICHOST
            )
        ]

    async def close(self) -> None:
        pass


@pytest.fixture
async def loopback_session() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_Loopback())) as session:
        yield session


async def test_hostname_trust_uses_the_given_context(
    controller: FakeController, loopback_session: aiohttp.ClientSession, ca: Authority
) -> None:
    controller.pairing = {"trust": "hostname", "ca": None, "code": None}
    system = ssl.create_default_context(cadata=ca.der)

    async with asyncio.timeout(5):
        offer = await fetch_pairing(loopback_session, HOST, controller.port, system_context=system)

    assert (offer.trust, offer.ca, offer.code) == ("hostname", None, None)
    assert offer.tls is system
    with pytest.raises(CertificateError):
        async with asyncio.timeout(5):
            await fetch_pairing(loopback_session, "controller.invalid", controller.port, system_context=system)


async def test_a_pasted_key_is_exchanged(controller: FakeController, session: aiohttp.ClientSession) -> None:
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)
        hello, key = await exchange_key(session, offer, KEY)

    assert hello.serial == controller.hello["serial"]
    assert key.secret != KEY
    await connects(session, controller, key, offer)
    with pytest.raises(InvalidAuth):
        async with asyncio.timeout(5):
            await Connection.open(session, f"wss://{HOST}:{controller.port}/api/native/ws", KEY, offer.tls)


async def offer_before_the_authority_changed(
    session: aiohttp.ClientSession,
    controller: FakeController,
    other_ca: Authority,
    leaf: tuple[bytes, bytes],
    server_context: ServerContext,
) -> PairingOffer:
    """The offer of ``controller``, which then serves ``leaf`` from ``other_ca`` on the same port."""
    async with asyncio.timeout(5):
        offer = await fetch_pairing(session, HOST, controller.port)
    await controller.stop()
    await controller.start(controller.port, server_context(leaf), authority=other_ca.pem)
    return offer


async def test_no_password_goes_once_the_authority_changed(
    controller: FakeController,
    session: aiohttp.ClientSession,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    leaf = make_leaf(other_ca.cert, other_ca.key)
    offer = await offer_before_the_authority_changed(session, controller, other_ca, leaf, server_context)

    with pytest.raises(CertificateError):
        async with asyncio.timeout(5):
            await create_key(session, offer, "admin", PASSWORD, name="Home Assistant")

    assert controller.logins == 0
    assert controller.key_requests == []


async def test_no_pasted_key_goes_once_the_authority_changed(
    controller: FakeController,
    session: aiohttp.ClientSession,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    leaf = make_leaf(other_ca.cert, other_ca.key)
    offer = await offer_before_the_authority_changed(session, controller, other_ca, leaf, server_context)

    with pytest.raises(CertificateError):
        async with asyncio.timeout(5):
            await exchange_key(session, offer, KEY)

    assert controller.connections == []


def _chain(error: BaseException | None) -> list[BaseException]:
    """The error and every error it was raised from or while handling."""
    chain = []
    while error is not None:
        chain.append(error)
        error = error.__cause__ or error.__context__
    return chain


async def test_secrets_stay_out_of_logs_and_errors(
    controller: FakeController, session: aiohttp.ClientSession, caplog: pytest.LogCaptureFixture
) -> None:
    wrong = "wrong-password-9c3e"
    errors: list[BaseException] = []
    with caplog.at_level(logging.DEBUG):
        key = await make_key(session, controller)
        with pytest.raises(InvalidAuth) as refused:
            await make_key(session, controller, wrong)
        errors.append(refused.value)
        controller.route_refusals["/api/api-keys"] = (500, {"detail": "boneio_pat_in_a_body"}, {})
        with pytest.raises(BoneIOError) as failed:
            await make_key(session, controller)
        errors.append(failed.value)
        with pytest.raises(InvalidAuth) as unknown:
            async with asyncio.timeout(5):
                offer = await fetch_pairing(session, HOST, controller.port)
                await exchange_key(session, offer, "boneio_pat_unknown")
        errors.append(unknown.value)

    assert controller.tokens
    secrets = [PASSWORD, wrong, key.secret, "boneio_pat_", *controller.tokens]
    texts = [caplog.text, *(f"{error} {error!r}" for raised in errors for error in _chain(raised))]
    for text in texts:
        for secret in secrets:
            assert secret not in text


async def test_a_controller_that_falls_back_to_hostname_trust_gets_no_password(
    controller: FakeController, session: aiohttp.ClientSession
) -> None:
    # Still serving a certificate from its own authority, which the system does not trust.
    controller.pairing = {"trust": "hostname", "ca": None, "code": None}

    with pytest.raises(CertificateError):
        await make_key(session, controller)

    assert controller.logins == 0
    assert controller.key_requests == []
