import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta

import aiohttp
import pytest
from conftest import Heard, client_side_tasks, url
from fake import KEY, FakeController

import aioboneio.client
from aioboneio import Client, Connected, Disconnected, InvalidAuth, Key, SnapshotLoaded
from aioboneio.connection import Connection

COVER = "boneio_blk_test01_coverc2"
OTHER_KEY = "boneio_pat_other_key"

type MakeClient = Callable[[Key | str, Callable[[Key], Awaitable[None]] | None], Client]


@pytest.fixture(autouse=True)
def short_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (0.01, 0.02))


@pytest.fixture
async def clients(controller: FakeController, session: aiohttp.ClientSession) -> AsyncIterator[MakeClient]:
    """``clients(key, on_new_key)`` is a client of ``controller``; every one is stopped after the test."""
    made: list[Client] = []

    def make(key: Key | str, on_new_key: Callable[[Key], Awaitable[None]] | None) -> Client:
        client = Client(session, "127.0.0.1", key, tls=None, port=controller.port, on_new_key=on_new_key)
        made.append(client)
        return client

    yield make
    for client in made:
        await client.stop()


def a_key(controller: FakeController, secret: str, *, lifetime: int, left: int) -> Key:
    """A key that lasts ``lifetime`` days and has ``left`` days to go, valid on ``controller``."""
    expires = datetime.now(UTC) + timedelta(days=left)
    controller.keys[secret] = expires
    return Key(id="5e0c19a7", secret=secret, created_at=expires - timedelta(days=lifetime), expires_at=expires)


class Store:
    """An ``on_new_key`` that keeps every key, with the keys of the controller's connections when it got it."""

    def __init__(self, controller: FakeController) -> None:
        self.keys: list[Key] = []
        self.connections_then: list[list[str]] = []
        self.stored = asyncio.Event()
        self._controller = controller

    async def __call__(self, key: Key) -> None:
        self.connections_then.append(list(self._controller.connections))
        self.keys.append(key)
        self.stored.set()

    async def wait(self) -> Key:
        async with asyncio.timeout(5):
            await self.stored.wait()
        return self.keys[-1]


async def started(client: Client) -> Heard:
    """A listener of ``client``, which is started with it; the start's two events are taken already."""
    heard = Heard()
    client.listen(heard)
    await client.start()
    assert [type(await heard.next()) for _ in range(2)] == [Connected, SnapshotLoaded]
    heard.events.clear()
    return heard


async def in_use(heard: Heard) -> None:
    """Wait until the client connected again and loaded the snapshot: a renewed key is in use."""
    await heard.until(Disconnected)
    await heard.until(Connected)
    await heard.until(SnapshotLoaded)


def renewals(controller: FakeController) -> int:
    return sum(message["type"] == "rotate_key" for message in controller.received)


async def refused(session: aiohttp.ClientSession, controller: FakeController, secret: str) -> bool:
    try:
        connection = await Connection.open(session, url(controller), secret, None)
    except InvalidAuth:
        return True
    await connection.close()
    return False


async def test_a_key_near_its_end_is_renewed_and_stored_before_it_is_used(
    controller: FakeController, session: aiohttp.ClientSession, clients: MakeClient
) -> None:
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=10), store)

    heard = await started(client)
    new = await store.wait()
    await in_use(heard)

    assert store.connections_then == [[KEY]]
    assert new.secret == controller.renewed[0]["secret"]
    assert controller.connections == [KEY, new.secret]
    assert client.connected
    assert await refused(session, controller, KEY)


async def test_a_key_with_time_left_is_kept(controller: FakeController, clients: MakeClient) -> None:
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=200), store)

    await started(client)
    await client.command(COVER, "open")

    assert [message["type"] for message in controller.received] == ["subscribe", "command"]
    assert store.keys == []


async def test_a_short_key_is_renewed_once_and_then_left_alone(controller: FakeController, clients: MakeClient) -> None:
    controller.key_days = 30
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=30, left=5), store)

    heard = await started(client)
    await store.wait()
    await in_use(heard)
    for _ in range(3):
        await controller.close(1011)
        await heard.until(SnapshotLoaded)
    await client.command(COVER, "open")

    assert renewals(controller) == 1
    await client.stop()

    fresh = clients(a_key(controller, OTHER_KEY, lifetime=7, left=7), store)
    await started(fresh)
    await fresh.command(COVER, "open")

    assert renewals(controller) == 1
    assert len(store.keys) == 1


async def test_one_renewal_at_a_time(
    controller: FakeController, clients: MakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked, release = asyncio.Event(), asyncio.Event()
    stored: list[Key] = []

    async def slow_store(key: Key) -> None:
        asked.set()
        await release.wait()
        stored.append(key)

    client = clients(a_key(controller, KEY, lifetime=365, left=10), slow_store)
    heard = await started(client)
    async with asyncio.timeout(5):
        await asked.wait()

    await controller.close(1011)
    await heard.until(SnapshotLoaded)
    await client.command(COVER, "open")

    assert renewals(controller) == 1
    assert controller.connections == [KEY, KEY]
    release.set()
    await in_use(heard)
    assert controller.connections == [KEY, KEY, stored[0].secret]

    asked.clear()
    cancelled = asyncio.Event()

    async def store_never(key: Key) -> None:
        asked.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    tasks = client_side_tasks()
    other = clients(a_key(controller, OTHER_KEY, lifetime=365, left=10), store_never)
    keys_set: list[Key | str] = []
    original = Client.set_key

    def set_key(self: Client, key: Key | str) -> None:
        keys_set.append(key)
        original(self, key)

    monkeypatch.setattr(Client, "set_key", set_key)
    await other.start()
    async with asyncio.timeout(5):
        await asked.wait()

    async with asyncio.timeout(1):
        await other.stop()

    assert cancelled.is_set()
    assert keys_set == []
    assert client_side_tasks() == tasks


async def test_a_stored_key_is_used_though_another_was_set_while_it_was_stored(
    controller: FakeController, clients: MakeClient
) -> None:
    asked, release = asyncio.Event(), asyncio.Event()
    stored: list[Key] = []

    async def slow_store(key: Key) -> None:
        asked.set()
        await release.wait()
        stored.append(key)

    client = clients(a_key(controller, KEY, lifetime=365, left=10), slow_store)
    heard = await started(client)
    async with asyncio.timeout(5):
        await asked.wait()
    a_key(controller, OTHER_KEY, lifetime=365, left=200)
    client.set_key(OTHER_KEY)
    await heard.until(SnapshotLoaded)

    release.set()
    await in_use(heard)

    assert controller.connections == [KEY, OTHER_KEY, stored[0].secret]
    assert client.connected


async def test_a_key_set_before_the_store_gives_the_renewal_up(
    controller: FakeController, clients: MakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=10), store)
    a_key(controller, OTHER_KEY, lifetime=365, left=200)
    original = Connection.rotate_key

    async def set_as_it_answers(self: Connection) -> Key:
        new = await original(self)
        # Lands between the controller's answer and the call of on_new_key.
        client.set_key(OTHER_KEY)
        return new

    monkeypatch.setattr(Connection, "rotate_key", set_as_it_answers)

    heard = await started(client)
    await heard.until(SnapshotLoaded)
    await client.command(COVER, "open")

    assert renewals(controller) == 1
    assert store.keys == []
    assert controller.connections == [KEY, OTHER_KEY]


async def test_a_stop_while_the_key_is_stored_keeps_the_old_key(
    controller: FakeController, clients: MakeClient
) -> None:
    asked, cancelled = asyncio.Event(), asyncio.Event()

    async def store_never(key: Key) -> None:
        asked.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    client = clients(a_key(controller, KEY, lifetime=365, left=10), store_never)
    await started(client)
    async with asyncio.timeout(5):
        await asked.wait()

    await client.stop()
    await client.start()

    assert cancelled.is_set()
    assert controller.connections == [KEY, KEY]


async def test_a_key_stored_as_the_client_stops_is_used_at_the_next_start(
    controller: FakeController, clients: MakeClient
) -> None:
    stored: list[Key] = []
    stopping: list[asyncio.Task[None]] = []
    asked = asyncio.Event()

    async def store_as_it_stops(key: Key) -> None:
        stored.append(key)
        stopping.append(asyncio.create_task(client.stop()))
        asked.set()
        # The stop begins before this returns, and cancels the renewal only after.
        await asyncio.sleep(0)

    client = clients(a_key(controller, KEY, lifetime=365, left=10), store_as_it_stops)
    await started(client)
    async with asyncio.timeout(5):
        await asked.wait()
        await stopping[0]

    await client.start()

    assert controller.connections == [KEY, stored[0].secret]


async def test_without_somewhere_to_store_it_the_key_is_not_renewed(
    controller: FakeController, clients: MakeClient
) -> None:
    nowhere = clients(a_key(controller, KEY, lifetime=365, left=10), None)
    await started(nowhere)
    await nowhere.command(COVER, "open")
    await nowhere.stop()

    store = Store(controller)
    bare = clients(KEY, store)
    await started(bare)
    await bare.command(COVER, "open")

    assert renewals(controller) == 0
    assert store.keys == []


async def test_a_failed_store_keeps_the_old_key(
    controller: FakeController,
    session: aiohttp.ClientSession,
    clients: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(aioboneio.client, "ROTATE_CHECK_SECONDS", 0.05)
    store = Store(controller)
    failures = [OSError("the disk is full")]

    async def fails_once(key: Key) -> None:
        if failures:
            raise failures.pop()
        await store(key)

    client = clients(a_key(controller, KEY, lifetime=365, left=10), fails_once)
    heard = await started(client)
    new = await store.wait()
    await in_use(heard)

    assert store.connections_then == [[KEY]]
    assert [(type(event), getattr(event, "error", None)) for event in heard.events] == [
        (Disconnected, None),
        (Connected, None),
        (SnapshotLoaded, None),
    ]
    assert [renewed["secret"] for renewed in controller.renewed] == [controller.renewed[0]["secret"], new.secret]
    assert controller.connections == [KEY, new.secret]
    assert await refused(session, controller, controller.renewed[0]["secret"])
    assert any(record.levelno == logging.WARNING and "OSError" in record.getMessage() for record in caplog.records)
    for secret in (KEY, *(renewed["secret"] for renewed in controller.renewed)):
        assert secret not in caplog.text


async def test_a_failed_store_never_logs_the_new_secret(
    controller: FakeController, clients: MakeClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(aioboneio.client, "ROTATE_CHECK_SECONDS", 0.05)
    store = Store(controller)
    failures = 0

    async def echoes_the_secret(key: Key) -> None:
        nonlocal failures
        if not failures:
            failures += 1
            raise ValueError(f"cannot store {key.secret}")
        await store(key)

    client = clients(a_key(controller, KEY, lifetime=365, left=10), echoes_the_secret)
    heard = await started(client)
    await store.wait()
    await in_use(heard)

    refused_secret = controller.renewed[0]["secret"]
    assert refused_secret not in caplog.text
    assert all(refused_secret not in (record.exc_text or "") for record in caplog.records)
    assert all(record.exc_info is None for record in caplog.records)


async def test_a_key_with_dates_without_a_time_zone_is_read_as_utc(
    controller: FakeController, clients: MakeClient
) -> None:
    store = Store(controller)
    near = a_key(controller, KEY, lifetime=365, left=10)
    naive = Key(
        id=near.id,
        secret=KEY,
        created_at=near.created_at.replace(tzinfo=None),
        expires_at=near.expires_at.replace(tzinfo=None),
    )
    client = clients(naive, store)

    heard = await started(client)
    new = await store.wait()
    await in_use(heard)

    assert store.connections_then == [[KEY]]
    assert [type(event) for event in heard.events] == [Disconnected, Connected, SnapshotLoaded]
    assert controller.connections == [KEY, new.secret]


async def test_a_check_that_fails_leaves_the_connection(
    controller: FakeController, clients: MakeClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken() -> datetime:
        raise RuntimeError("no clock")

    monkeypatch.setattr(aioboneio.client, "_now", broken)
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=10), store)

    heard = await started(client)
    await client.command(COVER, "open")

    assert client.connected
    assert heard.events == []
    assert controller.connections == [KEY]
    assert renewals(controller) == 0
    warnings = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert len(warnings) == 1 and "RuntimeError" in warnings[0].getMessage()


async def test_a_lost_answer_is_asked_for_again(
    controller: FakeController,
    session: aiohttp.ClientSession,
    clients: MakeClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    controller.lose_renewals = 1
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=10), store)

    heard = await started(client)
    new = await store.wait()
    await heard.until(SnapshotLoaded)
    await in_use(heard)

    assert renewals(controller) == 2
    assert store.connections_then == [[KEY, KEY]]
    assert controller.connections == [KEY, KEY, new.secret]
    assert new.secret == controller.renewed[1]["secret"]
    assert await refused(session, controller, controller.renewed[0]["secret"])
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert any("NotConnected" in record.getMessage() for record in warnings)
    for secret in (KEY, *(renewed["secret"] for renewed in controller.renewed)):
        assert secret not in caplog.text


async def test_a_long_connection_is_checked_again(
    controller: FakeController, clients: MakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aioboneio.client, "ROTATE_CHECK_SECONDS", 0.05)
    store = Store(controller)
    client = clients(a_key(controller, KEY, lifetime=365, left=31), store)

    heard = await started(client)
    await client.command(COVER, "open")
    assert renewals(controller) == 0

    later = datetime.now(UTC) + timedelta(days=2)
    monkeypatch.setattr(aioboneio.client, "_now", lambda: later)
    new = await store.wait()
    await in_use(heard)

    assert store.connections_then == [[KEY]]
    assert controller.connections == [KEY, new.secret]
