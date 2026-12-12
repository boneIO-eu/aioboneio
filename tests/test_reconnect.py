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
    Disconnected,
    Forbidden,
    InvalidAuth,
    Key,
    Message,
    NotConnected,
    ProtocolError,
    RateLimited,
    SnapshotLoaded,
    StateChanged,
    UnsupportedVersion,
    pinned_context,
)
from aioboneio.connection import Connection
from aioboneio.models import Snapshot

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


class Held:
    """The client's connections, each live until its close() ends; close() waits for ``release``.

    ``peak`` is the most connections live or being opened at once.
    """

    def __init__(self) -> None:
        self.live: set[Connection] = set()
        self.peak = 0
        self.closing = asyncio.Event()
        self.release = asyncio.Event()


@pytest.fixture
def held(monkeypatch: pytest.MonkeyPatch) -> Held:
    held = Held()
    original_open, original_close = Connection.open, Connection.close

    async def opened(*args: Any, **kwargs: Any) -> Connection:
        held.peak = max(held.peak, len(held.live) + 1)
        connection = await original_open(*args, **kwargs)
        held.live.add(connection)
        return connection

    async def closed(self: Connection) -> None:
        # Stands in for a controller that does not answer the CLOSE frame.
        held.closing.set()
        await held.release.wait()
        await original_close(self)
        held.live.discard(self)

    monkeypatch.setattr(Connection, "open", opened)
    monkeypatch.setattr(Connection, "close", closed)
    return held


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


async def test_a_certificate_that_does_not_check_is_tried_again_slowly(
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
    attempts: Attempts,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (0.01, 0.01, 0.01, 0.4))
    port = controller.port
    await controller.stop()
    await controller.start(port=port, tls=server_context(make_leaf(ca.cert, ca.key)))
    with pytest.raises(CertificateError):
        await Client(session, "127.0.0.1", KEY, tls=pinned_context(other_ca.der), port=port).start()
    client = Client(session, "127.0.0.1", KEY, tls=pinned_context(ca.der), port=port)
    heard = Heard()
    client.listen(heard)
    try:
        await client.start()

        await controller.stop()
        await controller.start(port=port, tls=server_context(make_leaf(other_ca.cert, other_ca.key)))
        while not isinstance((refused := await heard.until(Disconnected)).error, CertificateError):
            pass
        assert isinstance(refused, Disconnected) and refused.retrying is True
        failed = len(attempts.failed)
        await attempts.until_failed(failed + 1)

        # The last of BACKOFF_SECONDS, less its jitter, not the next one in line.
        assert attempts.begun[-1] - attempts.failed[failed - 1] >= 0.4 * 0.8
        assert controller.connections == [KEY]
        assert all(event.retrying for event in heard.events if isinstance(event, Disconnected))

        await controller.stop()
        await controller.start(port=port, tls=server_context(make_leaf(ca.cert, ca.key)))
        await heard.until(SnapshotLoaded)

        assert client.connected
        assert controller.connections == [KEY, KEY]
    finally:
        await client.stop()


def test_a_certificate_that_does_not_check_waits_the_longest_backoff() -> None:
    assert (
        aioboneio.client._delay(CertificateError("unknown authority"), 0) >= 0.8 * aioboneio.client.BACKOFF_SECONDS[-1]
    )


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


async def test_a_retry_after_that_is_no_wait_leaves_the_backoff(
    controller: FakeController, client: Client, heard: Heard, attempts: Attempts
) -> None:
    controller.refuse = (429, "rate_limited", {"Retry-After": "inf"})

    await controller.close(1011)
    await attempts.until_failed(2)

    assert (Disconnected, RateLimited, True) in told(heard)


def test_a_retry_after_is_waited_for_an_hour_at_most() -> None:
    assert aioboneio.client._delay(RateLimited(86400.0), 0) == 3600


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
    controller: FakeController, client: Client, held: Held, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribing, stopping_again = asyncio.Event(), asyncio.Event()

    async def hangs(self: Connection, entities: Any = None) -> Snapshot:
        subscribing.set()
        await asyncio.Event().wait()
        raise AssertionError("never answers")

    async def stop_again() -> None:
        stopping_again.set()
        await client.stop()

    monkeypatch.setattr(Connection, "subscribe", hangs)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()
    starting = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await subscribing.wait()

    first = asyncio.create_task(client.stop())
    async with asyncio.timeout(5):
        await held.closing.wait()
    second = asyncio.create_task(stop_again())
    async with asyncio.timeout(5):
        await stopping_again.wait()

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting
    assert not first.done() and not second.done()
    held.release.set()
    async with asyncio.timeout(5):
        await asyncio.gather(first, second)
    assert client_side_tasks() == tasks
    assert held.live == set()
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


async def test_never_two_connections_at_once(
    controller: FakeController, client: Client, held: Held, heard: Heard
) -> None:
    controller.keys[NEW_KEY] = controller.keys[KEY]

    client.set_key("boneio_pat_not_this_one")
    client.set_key(NEW_KEY)
    client.set_address("127.0.0.1", controller.port)
    async with asyncio.timeout(5):
        await held.closing.wait()
    held.release.set()
    await heard.until(SnapshotLoaded)

    assert held.peak == 1
    assert controller.connections == [KEY, NEW_KEY]


async def test_a_stop_right_after_set_key_returns_once_nothing_runs(client: Client, held: Held) -> None:
    tasks = client_side_tasks()
    await client.start()
    live_at_return: list[set[Connection]] = []

    async def change_then_stop() -> None:
        client.set_key(NEW_KEY)
        await client.stop()

    stopping = asyncio.create_task(change_then_stop())
    stopping.add_done_callback(lambda _: live_at_return.append(set(held.live)))
    async with asyncio.timeout(5):
        await held.closing.wait()
    held.release.set()
    async with asyncio.timeout(5):
        await stopping

    assert live_at_return == [set()]
    assert client_side_tasks() == tasks
    assert not client.connected


async def test_stop_start_stop_ends_with_nothing_running(client: Client, held: Held) -> None:
    tasks = client_side_tasks()
    await client.start()
    at_return: list[tuple[bool, set[Connection]]] = []

    first = asyncio.create_task(client.stop())
    starting = asyncio.create_task(client.start())
    second = asyncio.create_task(client.stop())
    second.add_done_callback(lambda _: at_return.append((first.done(), set(held.live))))
    async with asyncio.timeout(5):
        await held.closing.wait()
    held.release.set()
    async with asyncio.timeout(5):
        await asyncio.gather(first, second)
    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting

    assert at_return == [(True, set())]
    assert client_side_tasks() == tasks
    assert held.live == set() and not client.connected


async def test_a_stop_as_a_timeout_fires_still_ends_the_client(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribing = asyncio.Event()
    runs: list[asyncio.Task[Any]] = []

    async def swallows(self: Connection, entities: Any = None) -> Snapshot:
        run = asyncio.current_task()
        assert run is not None
        runs.append(run)
        subscribing.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            # What a timeout whose deadline fired does: the cancel becomes an error.
            run.uncancel()
            raise CannotConnect("no snapshot came in time") from None
        raise AssertionError("never answers")

    monkeypatch.setattr(Connection, "subscribe", swallows)
    tasks = client_side_tasks()
    starting = asyncio.create_task(client.start())
    async with asyncio.timeout(5):
        await subscribing.wait()

    runs[0].cancel()
    async with asyncio.timeout(5):
        await client.stop()

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await starting
    assert client_side_tasks() == tasks
    assert not client.connected
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_a_start_cancelled_after_the_snapshot_leaves_the_client_stopped(
    controller: FakeController, client: Client
) -> None:
    starting: list[asyncio.Task[None]] = []

    def cancel_the_start(event: Message) -> None:
        if isinstance(event, SnapshotLoaded):
            # Runs before start() wakes to the snapshot it already got.
            asyncio.get_running_loop().call_soon(starting[0].cancel)

    client.listen(cancel_the_start)
    tasks = client_side_tasks()
    starting.append(asyncio.create_task(client.start()))

    with pytest.raises(asyncio.CancelledError):
        async with asyncio.timeout(5):
            await starting[0]
    assert client_side_tasks() == tasks
    assert not client.connected
    async with asyncio.timeout(5):
        await controller.idle.wait()
    await client.start()
    assert client.connected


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


@pytest.mark.parametrize("kind", [Connected, SnapshotLoaded, StateChanged])
async def test_a_listener_raising_cancelled_error_stops_nothing(
    controller: FakeController,
    client: Client,
    examples: dict[str, dict[str, Any]],
    caplog: pytest.LogCaptureFixture,
    kind: type[Message],
) -> None:
    def cancelled(event: Message) -> None:
        if isinstance(event, kind):
            # What the result() of a cancelled future raises; no cancellation of the client's task.
            raise asyncio.CancelledError()

    client.listen(cancelled)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()

    async with asyncio.timeout(5):
        await client.start()
    await controller.send(examples["state"])
    await controller.send(examples["state"])
    await heard.until(StateChanged)
    await heard.until(StateChanged)

    assert client.connected
    assert [type(event) for event in heard.events] == [Connected, SnapshotLoaded, StateChanged, StateChanged]
    assert any(record.getMessage() == f"A listener failed on {kind.__name__}" for record in caplog.records)
    await client.stop()
    assert client_side_tasks() == tasks
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_a_run_ended_by_a_stray_cancellation_leaves_the_client_stopped(
    controller: FakeController, client: Client, examples: dict[str, dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    original_subscribe, original_change = Connection.subscribe, Client._change
    strays = [asyncio.CancelledError(), asyncio.CancelledError()]

    async def subscribe(self: Connection, entities: Any = None) -> Snapshot:
        if len(strays) == 2:
            raise strays.pop()
        return await original_subscribe(self, entities)

    def change(self: Client, kind: Any, message: dict[str, Any]) -> Message | None:
        if strays:
            raise strays.pop()
        return original_change(self, kind, message)

    monkeypatch.setattr(Connection, "subscribe", subscribe)
    monkeypatch.setattr(Client, "_change", change)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()

    with pytest.raises(NotConnected):
        async with asyncio.timeout(5):
            await client.start()
    assert client_side_tasks() == tasks
    async with asyncio.timeout(5):
        await controller.idle.wait()

    await client.start()
    await controller.send(examples["state"])
    assert await heard.until(Disconnected) == Disconnected(error=None, retrying=False)
    async with asyncio.timeout(5):
        await controller.idle.wait()

    await client.start()
    assert client.connected
    await client.stop()
    assert client_side_tasks() == tasks


async def test_a_failure_while_connecting_is_logged_as_what_it_is(
    controller: FakeController,
    client: Client,
    heard: Heard,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    original = Connection.open
    failures = [RuntimeError("Session is closed")]

    async def fails_once(*args: Any, **kwargs: Any) -> Connection:
        if failures:
            raise failures.pop()
        return await original(*args, **kwargs)

    monkeypatch.setattr(Connection, "open", fails_once)

    await controller.close(1011)
    await heard.until(SnapshotLoaded)

    failed = [record for record in caplog.records if record.exc_info is not None]
    assert [record.getMessage() for record in failed] == ["The client failed; ending the connection"]
    assert told(heard)[1] == (Disconnected, ProtocolError, True)


async def test_a_change_during_an_attempt_that_fails_tells_the_failure_once(
    controller: FakeController, client: Client, heard: Heard, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = controller.port
    original = Connection.open
    opened, third = 0, asyncio.Event()

    async def changes_on_the_second(*args: Any, **kwargs: Any) -> Connection:
        nonlocal opened
        opened += 1
        if opened == 2:
            client.set_key(KEY)
        try:
            return await original(*args, **kwargs)
        finally:
            if opened == 3:
                third.set()

    monkeypatch.setattr(Connection, "open", changes_on_the_second)

    await controller.stop()
    async with asyncio.timeout(5):
        await third.wait()
    await controller.start(port=port)
    await heard.until(SnapshotLoaded)

    assert told(heard) == [
        (Disconnected, NotConnected, True),
        (Disconnected, CannotConnect, True),
        (Connected, None, None),
        (SnapshotLoaded, None, None),
    ]
