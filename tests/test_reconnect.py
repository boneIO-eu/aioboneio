import asyncio
import socket
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp
import pytest
from conftest import Authority, Heard, MakeLeaf, ServerContext, client_side_tasks
from fake import KEY, FakeController

import aioboneio.client
from aioboneio import (
    CannotConnect,
    CertificateError,
    Client,
    Connected,
    Connection,
    Disconnected,
    Forbidden,
    InvalidAuth,
    Key,
    Message,
    NotConnected,
    ProtocolError,
    RateLimited,
    Snapshot,
    SnapshotLoaded,
    UnsupportedVersion,
    pinned_context,
)

NEW_KEY = "boneio_pat_new_key"


@pytest.fixture(autouse=True)
def short_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (0.01, 0.02))


class Attempts:
    """Every attempt of a client to open a connection: when each began, and when each that failed ended."""

    def __init__(self) -> None:
        self.begun: list[float] = []
        self.failed: list[float] = []
        self._changed = asyncio.Event()

    async def until_failed(self, count: int) -> None:
        async with asyncio.timeout(5):
            while len(self.failed) < count:
                await self._changed.wait()
                self._changed.clear()


@pytest.fixture
def attempts(monkeypatch: pytest.MonkeyPatch) -> Attempts:
    attempts = Attempts()
    original = Connection.open

    async def counted(*args: Any, **kwargs: Any) -> Connection:
        loop = asyncio.get_running_loop()
        attempts.begun.append(loop.time())
        try:
            return await original(*args, **kwargs)
        except Exception:
            attempts.failed.append(loop.time())
            attempts._changed.set()
            raise

    monkeypatch.setattr(Connection, "open", counted)
    return attempts


async def halted(heard: Heard) -> Disconnected:
    """The first ``Disconnected`` that says the client gave up."""
    while True:
        event = await heard.until(Disconnected)
        assert isinstance(event, Disconnected)
        if not event.retrying:
            return event


def told(heard: Heard) -> list[tuple[type[Message], type[BaseException] | None, bool | None]]:
    """Each event as its type, with the error's type and ``retrying`` of a ``Disconnected``."""
    return [
        (Disconnected, type(event.error), event.retrying)
        if isinstance(event, Disconnected)
        else (type(event), None, None)
        for event in heard.events
    ]


def a_key(secret: str) -> Key:
    now = datetime.now(UTC)
    return Key(id="5e0c19a7", secret=secret, created_at=now, expires_at=now + timedelta(days=365))


async def test_it_comes_back_after_the_controller_restarts(
    controller: FakeController, client: Client, heard: Heard
) -> None:
    entities = client.entities
    first, *rest = controller.snapshot["entities"]
    controller.snapshot = {**controller.snapshot, "entities": [{**first, "name": "Garage door"}, *rest]}

    await controller.close(1001)

    dropped = await heard.next()
    assert isinstance(dropped, Disconnected) and dropped.retrying is True
    assert isinstance(dropped.error, NotConnected) and dropped.error.code == 1001
    assert isinstance(await heard.next(), Connected)
    assert isinstance(await heard.next(), SnapshotLoaded)
    assert entities[first["id"]].name == "Garage door"
    assert client.connected and client.ready
    assert len(controller.connections) == 2


async def test_it_keeps_trying_while_the_controller_is_down(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts
) -> None:
    port = controller.port

    await controller.stop()
    await attempts.until_failed(3)

    assert len(client.entities) == 2
    assert (client.connected, client.ready) == (False, False)
    with pytest.raises(NotConnected):
        await client.command("boneio_blk_test01_coverc2", "open")

    await controller.start(port=port)
    await heard.until(SnapshotLoaded)

    assert client.connected
    assert told(heard) == [
        (Disconnected, NotConnected, True),
        (Disconnected, CannotConnect, True),
        (Connected, None, None),
        (SnapshotLoaded, None, None),
    ]


async def revoke_the_key(controller: FakeController) -> None:
    await controller.close(4001, abort=True)


async def refuse_the_key(controller: FakeController) -> None:
    controller.refuse = (401, "api_key_invalid", {})
    await controller.close(1011)


async def end_the_version(controller: FakeController) -> None:
    await controller.close(4010)


@pytest.mark.parametrize(
    ("end", "error"),
    [(revoke_the_key, InvalidAuth), (refuse_the_key, InvalidAuth), (end_the_version, UnsupportedVersion)],
)
async def test_a_revoked_key_stops_it(
    controller: FakeController,
    client: Client,
    heard: Heard,
    attempts: Attempts,
    end: Callable[[FakeController], Awaitable[None]],
    error: type[Exception],
) -> None:
    await end(controller)

    event = await halted(heard)
    assert isinstance(event.error, error)
    tried = len(attempts.begun)
    await asyncio.sleep(0.2)
    assert len(attempts.begun) == tried
    assert client.connected is False


async def test_a_changed_certificate_stops_it(
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    port = controller.port
    await controller.stop()
    await controller.start(port=port, tls=server_context(make_leaf(ca.cert, ca.key)))
    client = Client(session, "127.0.0.1", KEY, tls=pinned_context(ca.der), port=port)
    heard = Heard()
    client.listen(heard)
    try:
        await client.start()

        await controller.stop()
        await controller.start(port=port, tls=server_context(make_leaf(other_ca.cert, other_ca.key)))

        assert isinstance((await halted(heard)).error, CertificateError)
    finally:
        await client.stop()


async def test_a_controller_with_the_api_turned_off_is_asked_again(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts
) -> None:
    controller.refuse = (403, "", {})

    await controller.close(1011)
    await attempts.until_failed(3)
    controller.refuse = None
    await heard.until(SnapshotLoaded)

    assert told(heard) == [
        (Disconnected, NotConnected, True),
        (Disconnected, Forbidden, True),
        (Connected, None, None),
        (SnapshotLoaded, None, None),
    ]


async def test_rate_limited_waits_as_told(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts
) -> None:
    controller.refuse = (429, "rate_limited", {"Retry-After": "0.3"})

    await controller.close(1011)
    await attempts.until_failed(2)

    refused = attempts.failed[0]
    assert min(begun for begun in attempts.begun if begun > refused) - refused >= 0.3
    assert (Disconnected, RateLimited, True) in told(heard)


async def test_a_new_address_is_used_at_once(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (30,))
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        dead = unused.getsockname()[1]

    client.set_address("127.0.0.1", dead)
    await attempts.until_failed(1)
    client.set_address("127.0.0.1", controller.port)
    await heard.until(SnapshotLoaded)

    assert client.connected
    assert len(controller.connections) == 2
    assert told(heard)[:2] == [(Disconnected, type(None), True), (Disconnected, CannotConnect, True)]


async def test_a_new_key_restarts_a_stopped_client(controller: FakeController, client: Client, heard: Heard) -> None:
    await controller.close(4001)
    await halted(heard)
    controller.keys[NEW_KEY] = controller.keys.pop(KEY)

    client.set_key(a_key(NEW_KEY))
    await heard.until(SnapshotLoaded)

    assert client.connected
    assert controller.connections == [KEY, NEW_KEY]


async def test_a_new_key_while_connected_is_used_on_one_new_connection(
    controller: FakeController, client: Client, heard: Heard
) -> None:
    controller.keys[NEW_KEY] = controller.keys[KEY]

    client.set_key("boneio_pat_not_this_one")
    client.set_key(NEW_KEY)
    await heard.until(SnapshotLoaded)

    assert controller.connections == [KEY, NEW_KEY]
    assert len(controller.sockets) == 1
    assert told(heard) == [(Disconnected, type(None), True), (Connected, None, None), (SnapshotLoaded, None, None)]


async def test_fifty_drops_leave_one_reader(controller: FakeController, client: Client, heard: Heard) -> None:
    tasks = client_side_tasks()

    for _ in range(50):
        await controller.close(1011)
        await heard.until(SnapshotLoaded)

    assert client_side_tasks() == tasks
    assert client.connected


async def test_stop_while_waiting_ends_at_once(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    tasks = client_side_tasks()
    heard = Heard()
    client.listen(heard)
    await client.start()
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (30,))

    await controller.close(1011)
    await heard.until(Disconnected)
    async with asyncio.timeout(1):
        await client.stop()

    assert client_side_tasks() == tasks
    assert [type(event) for event in heard.events] == [Connected, SnapshotLoaded, Disconnected]


async def test_a_stopped_client_stays_stopped(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts
) -> None:
    other = FakeController()
    other.keys = {NEW_KEY: controller.keys[KEY]}
    await other.start()
    try:
        await client.stop()

        client.set_address("127.0.0.1", other.port)
        client.set_key(NEW_KEY)
        await asyncio.sleep(0.2)

        assert attempts.begun == []
        await client.start()
        assert (controller.connections, other.connections) == ([KEY], [NEW_KEY])
    finally:
        await client.stop()
        await other.stop()


async def test_stop_while_opening_leaves_nothing_running(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    opening = asyncio.Event()

    async def hangs(*args: Any, **kwargs: Any) -> Connection:
        opening.set()
        await asyncio.Event().wait()
        raise AssertionError("never opens")

    monkeypatch.setattr(Connection, "open", hangs)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()
    starting = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await opening.wait()

    await client.stop()

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting
    assert client_side_tasks() == tasks
    assert heard.events == []


async def test_stop_while_waiting_for_the_snapshot_tells_once(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribing = asyncio.Event()

    async def hangs(self: Connection, entities: Any = None) -> Snapshot:
        subscribing.set()
        await asyncio.Event().wait()
        raise AssertionError("never answers")

    monkeypatch.setattr(Connection, "subscribe", hangs)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()
    starting = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await subscribing.wait()

    await client.stop()

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting
    assert told(heard) == [(Connected, None, None), (Disconnected, type(None), False)]
    assert client_side_tasks() == tasks
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_a_second_stop_waits_for_the_first_and_a_waiting_start_ends(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribing, closing, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_close = Connection.close

    async def hangs(self: Connection, entities: Any = None) -> Snapshot:
        subscribing.set()
        await asyncio.Event().wait()
        raise AssertionError("never answers")

    async def held(self: Connection) -> None:
        # Stands in for a controller that does not answer the CLOSE frame.
        closing.set()
        await release.wait()
        await original_close(self)

    monkeypatch.setattr(Connection, "subscribe", hangs)
    monkeypatch.setattr(Connection, "close", held)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()
    starting = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await subscribing.wait()

    first = asyncio.create_task(client.stop())
    async with asyncio.timeout(5):
        await closing.wait()
    second = asyncio.create_task(client.stop())
    for _ in range(2):
        await asyncio.sleep(0)

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting
    assert not first.done() and not second.done()
    release.set()
    async with asyncio.timeout(5):
        await asyncio.gather(first, second)
    assert client_side_tasks() == tasks
    assert told(heard) == [(Connected, None, None), (Disconnected, type(None), False)]


async def test_a_start_after_a_stop_leaves_the_earlier_waiting_start_ended(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribing = asyncio.Event()
    original_subscribe = Connection.subscribe

    async def hangs_once(self: Connection, entities: Any = None) -> Snapshot:
        if not subscribing.is_set():
            subscribing.set()
            await asyncio.Event().wait()
        return await original_subscribe(self, entities)

    monkeypatch.setattr(Connection, "subscribe", hangs_once)
    heard = Heard()
    client.listen(heard)
    earlier = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await subscribing.wait()

    stopping = asyncio.create_task(client.stop())
    later = asyncio.create_task(client.start())

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await earlier
    async with asyncio.timeout(5):
        await asyncio.gather(stopping, later)
    assert client.connected
    assert told(heard) == [
        (Connected, None, None),
        (Disconnected, type(None), False),
        (Connected, None, None),
        (SnapshotLoaded, None, None),
    ]


async def test_two_starts_at_once_open_one_connection(controller: FakeController, client: Client) -> None:
    results = await asyncio.gather(client.start(), client.start(), return_exceptions=True)

    assert sorted(type(result).__name__ for result in results) == ["NoneType", "RuntimeError"]
    assert len(controller.connections) == 1


async def test_while_a_dropped_connection_closes_the_client_is_disconnected(
    controller: FakeController, client: Client, heard: Heard, monkeypatch: pytest.MonkeyPatch
) -> None:
    closing, release = asyncio.Event(), asyncio.Event()
    original = Connection.close

    async def held(self: Connection) -> None:
        if not closing.is_set():
            closing.set()
            await release.wait()
        await original(self)

    monkeypatch.setattr(Connection, "close", held)

    await controller.close(4001)
    async with asyncio.timeout(5):
        await closing.wait()

    assert (client.connected, client.ready) == (False, False)
    with pytest.raises(NotConnected):
        await client.command("boneio_blk_test01_coverc2", "open")
    stopping = asyncio.create_task(client.stop())
    release.set()
    async with asyncio.timeout(5):
        await stopping
    assert told(heard) == [(Disconnected, InvalidAuth, False)]


async def test_start_while_retrying_is_refused_and_after_a_halt_starts_afresh(
    controller: FakeController, client: Client, heard: Heard, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (30,))
    await controller.close(1011)
    await heard.until(Disconnected)

    with pytest.raises(RuntimeError):
        await client.start()

    client.set_key(KEY)
    await heard.until(SnapshotLoaded)
    await controller.close(4001)
    await halted(heard)
    await client.start()

    assert client.connected
    assert len(controller.connections) == 3


async def test_a_failure_applying_a_message_reconnects(
    controller: FakeController,
    client: Client,
    heard: Heard,
    examples: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    original = Client._change
    failures = [RuntimeError("a bug")]

    def breaks_once(self: Client, kind: Any, message: dict[str, Any]) -> Message | None:
        if failures:
            raise failures.pop()
        return original(self, kind, message)

    monkeypatch.setattr(Client, "_change", breaks_once)

    await controller.send(examples["state"])
    await heard.until(SnapshotLoaded)

    assert told(heard) == [(Disconnected, ProtocolError, True), (Connected, None, None), (SnapshotLoaded, None, None)]
    assert client.connected
    assert any(record.exc_info is not None for record in caplog.records)
