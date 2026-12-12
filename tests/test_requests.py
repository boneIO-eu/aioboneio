import asyncio
import gc
from datetime import datetime
from typing import Any

import aiohttp
import pytest
from conftest import url
from fake import KEY, FakeController

from aioboneio import CannotConnect, CommandError, InvalidAuth, NotConnected
from aioboneio.connection import Connection

COVER = "boneio_blk_test01_coverc2"


def without_id(message: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in message.items() if name != "id"}


async def test_the_messages_are_the_documents(
    controller: FakeController, connection: Connection, examples: dict[str, dict[str, Any]]
) -> None:
    await connection.command(COVER, "set_tilt", {"tilt": 70})
    await connection.set_area("blk_test01_output_out1", "Kitchen")
    await connection.rename_area("Salon", "Living room")
    await connection.rotate_key()
    await connection.command(COVER, "open")
    await connection.set_area("blk_test01_output_out1", None)

    sent = controller.received
    for message, kind in zip(sent, ["command", "set_area", "rename_area", "rotate_key"], strict=False):
        assert without_id(message) == without_id(examples[kind])
    assert without_id(sent[4]) == {"type": "command", "entity": COVER, "command": "open"}
    assert without_id(sent[5]) == {"type": "set_area", "device": "blk_test01_output_out1", "area_name": None}
    ids = [message["id"] for message in sent]
    assert all(type(request_id) is int for request_id in ids)
    assert ids == sorted(set(ids))


async def test_a_refused_command_carries_the_controllers_code(
    controller: FakeController, connection: Connection
) -> None:
    controller.errors = {"open": "unsupported_command"}

    with pytest.raises(CommandError) as caught:
        await connection.command(COVER, "open")

    assert caught.value.code == "unsupported_command"


async def test_answers_find_their_own_request(controller: FakeController, connection: Connection) -> None:
    controller.hold = 2
    controller.errors = {"close": "unknown_entity"}

    async with asyncio.timeout(5):
        opened, closed = await asyncio.gather(
            connection.command(COVER, "open"), connection.command(COVER, "close"), return_exceptions=True
        )

    assert opened is None
    assert isinstance(closed, CommandError)
    assert closed.code == "unknown_entity"


async def test_rotate_key_returns_the_new_key(controller: FakeController, connection: Connection) -> None:
    key = await connection.rotate_key()

    (expected,) = controller.renewed
    assert (key.id, key.secret, key.expires_at) == (
        expected["id"],
        expected["secret"],
        datetime.fromisoformat(expected["expires_at"]),
    )
    assert expected["secret"] not in repr(key)


async def test_no_answer_in_time_is_cannot_connect(controller: FakeController, connection: Connection) -> None:
    controller.silent = True

    with pytest.raises(CannotConnect):
        await connection.request({"type": "command", "entity": COVER, "command": "open"}, timeout=0.05)

    assert connection._waiting == {}
    # A late answer and an id no request could have are passed over; the connection goes on.
    await controller.send({"type": "result", "id": controller.received[-1]["id"], "ok": True})
    await controller.send({"type": "result", "id": [1], "ok": True})
    controller.silent = False
    await connection.command(COVER, "open")


async def test_a_request_waiting_when_the_socket_closes_fails_at_once(
    controller: FakeController, connection: Connection
) -> None:
    controller.silent = True
    waiting = asyncio.create_task(
        connection.request({"type": "command", "entity": COVER, "command": "open"}, timeout=10)
    )
    async with asyncio.timeout(5):
        await controller.heard.wait()
    loop = asyncio.get_running_loop()
    started = loop.time()

    await controller.close(1001)

    with pytest.raises(NotConnected) as caught:
        await waiting
    assert loop.time() - started < 1
    assert caught.value.code == 1001
    assert connection._waiting == {}


@pytest.mark.parametrize(
    ("code", "error"), [(None, NotConnected), (4001, InvalidAuth)], ids=["closed by the client", "key revoked"]
)
async def test_a_request_on_a_closed_connection_is_not_connected(
    controller: FakeController, session: aiohttp.ClientSession, code: int | None, error: type[Exception]
) -> None:
    connection = await Connection.open(session, url(controller), KEY, None)
    if code is None:
        await connection.close()
    else:
        await controller.close(code)
        with pytest.raises(error):
            async with asyncio.timeout(5):
                await connection.receive()

    with pytest.raises(error):
        await connection.command(COVER, "open")
    await connection.close()


async def test_a_send_that_blocks_is_bounded_by_the_timeout(
    connection: Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def blocked(message: dict[str, Any]) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(connection._ws, "send_json", blocked)

    with pytest.raises(CannotConnect):
        async with asyncio.timeout(5):
            await connection.request({"type": "command", "entity": COVER, "command": "open"}, timeout=0.05)

    assert connection._waiting == {}


async def test_a_connection_that_ends_during_a_blocked_send_leaves_nothing_unretrieved(
    controller: FakeController, session: aiohttp.ClientSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    loop = asyncio.get_running_loop()
    reported: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda loop, context: reported.append(context))
    connection = await Connection.open(session, url(controller), KEY, None)
    sending, released = asyncio.Event(), asyncio.Event()

    async def blocked(message: dict[str, Any]) -> None:
        sending.set()
        await released.wait()
        raise ConnectionResetError("Cannot write to closing transport")

    monkeypatch.setattr(connection._ws, "send_json", blocked)
    waiting = asyncio.create_task(
        connection.request({"type": "command", "entity": COVER, "command": "open"}, timeout=10)
    )
    async with asyncio.timeout(5):
        await sending.wait()
        await controller.close(1001)
        with pytest.raises(NotConnected):
            await connection.receive()
    released.set()

    with pytest.raises(NotConnected) as caught:
        await waiting
    assert caught.value.code == 1001
    assert connection._waiting == {}

    await connection.close()
    del connection, waiting, caught
    gc.collect()
    loop.set_exception_handler(None)
    assert [context["message"] for context in reported] == []
