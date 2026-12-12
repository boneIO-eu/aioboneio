"""The client against the controller's own test server: its application, socket, native API bus and key store.

The server is ``scripts/native_api_test_server.py`` of an app_black checkout, run on that checkout's own
interpreter, on 127.0.0.1 without TLS.
"""

import asyncio
import logging
import os
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import pytest

import aioboneio.client
from aioboneio import (
    STATE_SHAPES,
    AreasChanged,
    Client,
    CommandError,
    ControllerReady,
    DeviceUpdated,
    Disconnected,
    InvalidAuth,
    Key,
    Message,
    SnapshotLoaded,
    StateChanged,
)

APP = os.environ.get("BONEIO_APP")
APP_PYTHON = os.environ.get("BONEIO_APP_PYTHON")

pytestmark = pytest.mark.skipif(
    not (APP and APP_PYTHON),
    reason="set BONEIO_APP to an app_black checkout and BONEIO_APP_PYTHON to the python of its environment",
)

HOST = "127.0.0.1"
# Seconds a server has to print its key and start listening.
START_SECONDS = 30


@dataclass
class Server:
    """One test server process: the controller ``serial`` on ``port``, its accounts and keys in ``workdir``."""

    serial: str
    port: int
    workdir: Path
    log: Path
    process: asyncio.subprocess.Process
    log_copy: asyncio.Task[None]
    key: str = field(default="", repr=False)

    async def stop(self) -> None:
        """End the process with SIGTERM, or kill it if it has not ended in 10 s; safe to call again."""
        if self.process.returncode is None:
            self.process.terminate()
            try:
                async with asyncio.timeout(10):
                    await self.process.wait()
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        await self.log_copy


type StartServer = Callable[..., Awaitable[Server]]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port: int = probe.getsockname()[1]
        return port


async def _copy_log(stream: asyncio.StreamReader, log: Path, listening: asyncio.Future[bool]) -> None:
    """Write the server's log to ``log``; ``listening`` is true once it listens, false if it ended before."""
    with log.open("ab") as file:
        while line := await stream.readline():
            file.write(line)
            file.flush()
            if not listening.done() and b"Running on http://" in line:
                listening.set_result(True)
    if not listening.done():
        listening.set_result(False)


@pytest.fixture
async def start_server(tmp_path: Path) -> AsyncIterator[StartServer]:
    """``await start_server(serial, port=..., workdir=...)`` runs a test server and returns it once it listens.

    Every server started is stopped after the test, whatever its outcome.
    """
    assert APP is not None and APP_PYTHON is not None
    script = Path(APP) / "scripts" / "native_api_test_server.py"
    servers: list[Server] = []

    async def start(serial: str = "blk_c1", *, port: int | None = None, workdir: Path | None = None) -> Server:
        port = port or free_port()
        workdir = workdir or tmp_path / serial
        log = tmp_path / f"{serial}-{len(servers)}.log"
        process = await asyncio.create_subprocess_exec(
            APP_PYTHON,
            str(script),
            *("--serial", serial, "--port", str(port), "--workdir", str(workdir)),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert process.stdout is not None and process.stderr is not None
        listening: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        server = Server(
            serial, port, workdir, log, process, asyncio.create_task(_copy_log(process.stderr, log, listening))
        )
        servers.append(server)
        try:
            async with asyncio.timeout(START_SECONDS):
                while line := await process.stdout.readline():
                    if line.startswith(b"Integration key: "):
                        server.key = line.decode().removeprefix("Integration key: ").strip()
                        break
                started = bool(server.key) and await listening
        except TimeoutError:
            started = False
        if not started:
            pytest.fail(f"the test server {serial} did not start; its log is {log}")
        return server

    yield start
    for server in servers:
        await server.stop()


class Events:
    """A listener that keeps a client's events, to wait for one that matches whatever else comes meanwhile."""

    def __init__(self) -> None:
        self.events: list[Message] = []
        self._new = asyncio.Event()

    def __call__(self, event: Message) -> None:
        self.events.append(event)
        self._new.set()

    async def first[T](self, kind: type[T], match: Callable[[T], bool] = lambda _: True, seconds: float = 5) -> T:
        """The first event in ``events`` of ``kind`` for which ``match`` holds, waiting up to ``seconds`` for it."""
        async with asyncio.timeout(seconds):
            while True:
                for event in self.events:
                    if isinstance(event, kind) and match(event):
                        return event
                self._new.clear()
                await self._new.wait()


type Connect = Callable[..., Awaitable[tuple[Client, Events]]]


@pytest.fixture
async def connect(start_server: StartServer, session: aiohttp.ClientSession) -> AsyncIterator[Connect]:
    """``await connect(server, key=...)`` is a started client of ``server``, once the controller is ready.

    Every client is stopped after the test, before the servers.
    """
    clients: list[Client] = []

    async def connect(server: Server, key: Key | str | None = None) -> tuple[Client, Events]:
        client = Client(session, HOST, key or server.key, tls=None, port=server.port)
        events = Events()
        client.listen(events)
        clients.append(client)
        await client.start()
        if not client.ready:
            # The test server is ready 2 s after it started.
            await events.first(ControllerReady)
        return client, events

    yield connect
    for client in clients:
        await client.stop()


async def test_the_whole_profile_reads(
    start_server: StartServer, connect: Connect, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="aioboneio")
    server = await start_server("blk_c1")
    client, _ = await connect(server)

    assert client.hello is not None and client.hello.serial == "blk_c1"
    assert client.entities
    assert {
        entity.id: entity.platform
        for entity in client.entities.values()
        if entity.platform not in STATE_SHAPES and entity.platform not in ("event", "button")
    } == {}
    assert [
        record.getMessage()
        for record in caplog.records
        if record.name.startswith("aioboneio")
        and (record.levelno >= logging.WARNING or "unreadable" in record.getMessage())
    ] == []
    assert {
        entity.id: entity.device for entity in client.entities.values() if entity.device not in client.devices
    } == {}
    assert {
        device.id: device.parent
        for device in client.devices.values()
        if (device.kind != "controller" or device.parent is not None) and device.parent not in client.devices
    } == {}


async def test_a_command_comes_back_as_a_state(start_server: StartServer, connect: Connect) -> None:
    client, events = await connect(await start_server("blk_c1"))
    output = next(e for e in client.entities.values() if e.platform == "switch" and e.source == "output")
    assert output.state == {"on": False}
    events.events.clear()

    await client.command(output.id, "turn_on")

    changed = await events.first(
        StateChanged, lambda e: e.entity.id == output.id and e.entity.state is not None and e.entity.state["on"] is True
    )
    assert client.entities[output.id].state == changed.entity.state


async def test_areas_are_saved(start_server: StartServer, connect: Connect) -> None:
    client, events = await connect(await start_server("blk_c1"))
    output = next(e for e in client.entities.values() if e.platform == "switch" and e.source == "output")
    device = output.device
    assert client.devices[device].area is None

    await client.set_area(device, "Kitchen")

    areas = await events.first(AreasChanged, lambda e: any(area.name == "Kitchen" for area in e.areas))
    kitchen = next(area.id for area in areas.areas if area.name == "Kitchen")
    await events.first(DeviceUpdated, lambda e: e.device.id == device and e.device.area == kitchen)

    events.events.clear()
    await client.rename_area("Kitchen", "Kuchnia")

    await events.first(AreasChanged, lambda e: any(area.id == kitchen and area.name == "Kuchnia" for area in e.areas))
    assert client.areas[kitchen].name == "Kuchnia"

    events.events.clear()
    await client.set_area(device, None)

    await events.first(DeviceUpdated, lambda e: e.device.id == device and e.device.area is None)
    assert client.devices[device].area is None

    controller = next(d.id for d in client.devices.values() if d.kind == "controller")
    with pytest.raises(CommandError) as refused:
        await client.set_area(controller, "Kitchen")
    assert refused.value.code == "area_not_supported"


async def test_a_renewed_key_replaces_the_old_one(start_server: StartServer, connect: Connect) -> None:
    server = await start_server("blk_c1")
    first, first_events = await connect(server)

    output = next(e for e in first.entities.values() if e.platform == "switch" and e.source == "output")

    new = await first.rotate_key()
    # The old key keeps working until the new one is first used.
    await first.command(output.id, "turn_off")
    assert not any(isinstance(event, Disconnected) for event in first_events.events)
    assert first.connected

    second, _ = await connect(server, key=new)
    connected = asyncio.get_running_loop().time()

    dropped = await first_events.first(Disconnected, seconds=10)
    waited = asyncio.get_running_loop().time() - connected
    assert isinstance(dropped.error, InvalidAuth)
    assert dropped.retrying is False
    # Within the document's 5 s, plus 1 s for the test's own scheduling.
    assert waited <= 6, f"the old key's connection closed {waited:.1f} s after the new key was used"
    assert second.connected


async def test_it_survives_a_restart_of_the_server(
    start_server: StartServer, connect: Connect, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aioboneio.client, "BACKOFF_SECONDS", (0.1, 0.2))
    server = await start_server("blk_c1")
    client, events = await connect(server)
    events.events.clear()

    await server.stop()
    dropped = await events.first(Disconnected)
    assert dropped.retrying is True

    await start_server(server.serial, port=server.port, workdir=server.workdir)

    await events.first(SnapshotLoaded)
    assert client.connected


async def test_two_controllers_at_once(start_server: StartServer, connect: Connect) -> None:
    one, two = await asyncio.gather(start_server("blk_c1"), start_server("blk_c2"))

    (first, _), (second, _) = await asyncio.gather(connect(one), connect(two))

    assert first.hello is not None and first.hello.serial == "blk_c1"
    assert second.hello is not None and second.hello.serial == "blk_c2"
    assert first.entities and second.entities
    assert set(first.entities) & set(second.entities) == set()
