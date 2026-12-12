import asyncio
import socket
from typing import Any

import aiohttp
import pytest
from conftest import Authority, MakeLeaf, ServerContext, url
from fake import KEY, FakeController

from aioboneio import (
    CannotConnect,
    CertificateError,
    Forbidden,
    InvalidAuth,
    NotConnected,
    ProtocolError,
    RateLimited,
    UnsupportedVersion,
    pinned_context,
)
from aioboneio import connection as connection_module
from aioboneio.connection import Connection


async def receive(connection: Connection) -> dict[str, Any]:
    async with asyncio.timeout(5):
        return await connection.receive()


async def test_it_opens_with_the_key_in_the_header_and_reads_hello(
    controller: FakeController, connection: Connection
) -> None:
    assert connection.hello.serial == "blk_test01"
    assert controller.connections == [KEY]
    assert controller.authorizations == [f"Bearer {KEY}"]
    assert controller.query_strings == [""]


@pytest.mark.parametrize("raise_for_status", [False, True], ids=["plain session", "session raising for status"])
@pytest.mark.parametrize(
    ("refuse", "error"),
    [
        ((401, "api_key_invalid", {}), InvalidAuth),
        ((403, "forbidden", {}), Forbidden),
        ((429, "rate_limited", {"Retry-After": "7"}), RateLimited),
        ((503, "too_many_clients", {}), CannotConnect),
    ],
    ids=["401", "403", "429", "503"],
)
async def test_refusals(
    controller: FakeController,
    refuse: tuple[int, str, dict[str, str]],
    error: type[Exception],
    raise_for_status: bool,
) -> None:
    controller.refuse = refuse

    async with aiohttp.ClientSession(raise_for_status=raise_for_status) as session:
        with pytest.raises(error) as caught:
            await Connection.open(session, url(controller), KEY, None)

    if isinstance(caught.value, RateLimited):
        assert caught.value.retry_after == 7
    assert controller.connections == []


@pytest.mark.parametrize("retry_after", ["inf", "nan", "-1", "1e400", "soon"])
async def test_a_retry_after_that_is_no_wait_is_left_out(
    controller: FakeController, session: aiohttp.ClientSession, retry_after: str
) -> None:
    controller.refuse = (429, "rate_limited", {"Retry-After": retry_after})

    with pytest.raises(RateLimited) as caught:
        await Connection.open(session, url(controller), KEY, None)

    assert caught.value.retry_after is None


@pytest.mark.parametrize(
    "key", ["", f"{KEY}\n", f"{KEY}\r\nX-Other: 1", f"{KEY} x", f"\t{KEY}", f"{KEY}\x00", f"{KEY}\x7f"]
)
async def test_a_key_that_cannot_be_a_header_is_invalid_auth_before_connecting(
    session: aiohttp.ClientSession, key: str
) -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]

    # Nothing listens on the port: an attempt to connect would be CannotConnect.
    with pytest.raises(InvalidAuth) as caught:
        await Connection.open(session, f"ws://127.0.0.1:{port}/api/native/ws", key, None)

    assert KEY not in f"{caught.value} {caught.value!r}"


async def test_without_a_context_a_wss_certificate_is_checked(
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    await controller.stop()
    await controller.start(port=controller.port, tls=server_context(make_leaf(ca.cert, ca.key)))

    with pytest.raises(CertificateError):
        await Connection.open(session, url(controller, "wss"), KEY, None)
    assert controller.connections == []


async def test_nothing_listening_is_cannot_connect(controller: FakeController, session: aiohttp.ClientSession) -> None:
    await controller.stop()

    with pytest.raises(CannotConnect):
        await Connection.open(session, url(controller), KEY, None)


async def test_a_foreign_certificate_is_a_certificate_error(
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    await controller.stop()
    await controller.start(port=controller.port, tls=server_context(make_leaf(other_ca.cert, other_ca.key)))

    with pytest.raises(CertificateError):
        await Connection.open(session, url(controller, "wss"), KEY, pinned_context(ca.der))
    assert controller.connections == []


async def test_a_controller_too_new_is_refused(controller: FakeController, session: aiohttp.ClientSession) -> None:
    controller.hello = {**controller.hello, "min_version": 2, "version": 3}

    with pytest.raises(UnsupportedVersion) as caught:
        await Connection.open(session, url(controller), KEY, None)

    assert (caught.value.version, caught.value.min_version) == (3, 2)
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_subscribe_returns_the_snapshot_and_keeps_what_came_before_it(
    controller: FakeController, connection: Connection
) -> None:
    controller.before_snapshot = [{"type": "ready"}]

    snapshot = await connection.subscribe()

    assert len(snapshot.entities) == 2
    assert await receive(connection) == {"type": "ready"}
    assert controller.received == [{"type": "subscribe", "version": 1}]

    await connection.subscribe(["boneio_blk_test01_coverc2"])

    assert controller.received[-1] == {
        "type": "subscribe",
        "version": 1,
        "entities": ["boneio_blk_test01_coverc2"],
    }


async def test_messages_come_in_order(
    controller: FakeController, connection: Connection, examples: dict[str, dict[str, Any]]
) -> None:
    sent = [examples["state"], examples["event"], {"type": "something_new", "value": 1}, {"value": 2}]
    for message in sent:
        await controller.send(message)

    assert [await receive(connection) for _ in sent] == sent


async def test_a_revoked_key_is_invalid_auth_even_when_the_transport_is_cut(
    controller: FakeController, session: aiohttp.ClientSession
) -> None:
    for _ in range(20):
        connection = await Connection.open(session, url(controller), KEY, None)
        await controller.close(4001, abort=True)

        with pytest.raises(InvalidAuth):
            await receive(connection)
        await connection.close()
        async with asyncio.timeout(5):
            await controller.idle.wait()


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (1001, NotConnected),
        (4008, NotConnected),
        (1011, NotConnected),
        (4010, UnsupportedVersion),
        (None, NotConnected),
    ],
    ids=["1001", "4008", "1011", "4010", "cut without a frame"],
)
async def test_other_close_codes(
    controller: FakeController, connection: Connection, code: int | None, error: type[Exception]
) -> None:
    if code is None:
        await controller.stop()
    else:
        await controller.close(code)

    with pytest.raises(error) as caught:
        await receive(connection)

    if isinstance(caught.value, NotConnected):
        assert caught.value.code == code


@pytest.mark.parametrize("text", ["not json", "[1, 2]"], ids=["not json", "not an object"])
async def test_what_is_not_json_is_a_protocol_error(
    controller: FakeController, connection: Connection, text: str
) -> None:
    for ws in controller.sockets:
        await ws.send_str(text)

    with pytest.raises(ProtocolError):
        await receive(connection)
    assert connection.closed
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_a_peer_that_went_silent_is_noticed(
    controller: FakeController, session: aiohttp.ClientSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(connection_module, "HEARTBEAT_SECONDS", 0.1)
    controller.deaf = True
    connection = await Connection.open(session, url(controller), KEY, None)
    loop = asyncio.get_running_loop()
    started = loop.time()

    with pytest.raises(NotConnected):
        await receive(connection)

    assert loop.time() - started < 1
    await connection.close()


async def test_closing_twice_leaves_nothing_running(controller: FakeController, session: aiohttp.ClientSession) -> None:
    tasks = len(asyncio.all_tasks())
    connection = await Connection.open(session, url(controller), KEY, None)

    await connection.close()
    await connection.close()

    assert connection.closed
    assert len(asyncio.all_tasks()) == tasks
    with pytest.raises(NotConnected):
        await receive(connection)


async def test_a_message_that_breaks_the_reader_ends_the_connection(
    controller: FakeController, connection: Connection, caplog: pytest.LogCaptureFixture
) -> None:
    # json.loads raises RecursionError here, which is not a ValueError.
    frame = "[" * 100_000 + "]" * 100_000
    for ws in controller.sockets:
        await ws.send_str(frame)

    with pytest.raises(ProtocolError):
        await receive(connection)
    assert connection.closed
    async with asyncio.timeout(5):
        await controller.idle.wait()
    assert "[[[" not in caplog.text
