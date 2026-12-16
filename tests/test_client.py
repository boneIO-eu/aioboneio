import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp
import pytest
from conftest import Authority, Heard, MakeLeaf, ServerContext, client_side_tasks, make_client
from fake import KEY, FakeController

import aioboneio
from aioboneio import (
    AreasChanged,
    CannotConnect,
    Cause,
    Client,
    Connected,
    ControllerReady,
    DeviceUpdated,
    Disconnected,
    EntityAdded,
    EntityRemoved,
    EntityUpdated,
    EventFired,
    InvalidAuth,
    Key,
    Message,
    NotConnected,
    SnapshotLoaded,
    StateChanged,
    pinned_context,
)
from aioboneio.connection import Connection
from aioboneio.models import Snapshot

COVER = "boneio_blk_test01_coverc2"
LAMP = "boneio_blk_test01_can_outputcan_s1_led1"
OUT1 = "boneio_blk_test01_outputout1"


async def test_start_loads_the_snapshot(client: Client) -> None:
    heard = Heard()
    client.listen(heard)

    await client.start()

    assert client.hello is not None
    assert client.hello.serial == "blk_test01"
    assert (len(client.areas), len(client.devices), len(client.entities)) == (1, 4, 2)
    assert client.entities[COVER].state == {"state": "open", "position": 40, "tilt": 70}
    assert [type(event) for event in heard.events] == [Connected, SnapshotLoaded]
    assert heard.events[0] == Connected(hello=client.hello)
    assert client.connected and client.ready
    with pytest.raises(TypeError):
        client.entities[COVER] = client.entities[LAMP]  # type: ignore[index]


async def test_a_failed_start_leaves_nothing_running(controller: FakeController, client: Client) -> None:
    controller.refuse = (401, "api_key_invalid", {})
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()

    with pytest.raises(InvalidAuth):
        await client.start()

    assert client.connected is False
    assert client_side_tasks() == tasks
    assert heard.events == []


async def test_a_start_that_fails_after_hello_tells_disconnected(
    controller: FakeController, client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    refused = CannotConnect("no snapshot came in time")

    async def no_snapshot(self: Connection, entities: Any = None) -> Snapshot:
        raise refused

    monkeypatch.setattr(Connection, "subscribe", no_snapshot)
    heard = Heard()
    client.listen(heard)
    tasks = client_side_tasks()

    with pytest.raises(CannotConnect):
        await client.start()

    assert heard.events[1:] == [Disconnected(error=refused, retrying=False)]
    assert client.connected is False
    assert client_side_tasks() == tasks
    async with asyncio.timeout(5):
        await controller.idle.wait()


async def test_it_goes_over_wss_with_the_secret_of_a_key(
    controller: FakeController,
    session: aiohttp.ClientSession,
    ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
) -> None:
    await controller.stop()
    await controller.start(port=controller.port, tls=server_context(make_leaf(ca.cert, ca.key)))
    now = datetime.now(UTC)
    key = Key(id="5e0c19a7", secret=KEY, created_at=now, expires_at=now + timedelta(days=365))
    client = Client(session, "127.0.0.1", key, tls=pinned_context(ca.der), port=controller.port)

    await client.start()
    await client.stop()

    assert controller.connections == [KEY]


@pytest.mark.parametrize("host", ["192.0.2.50", "controller.local", "2001:db8::50", "[2001:db8::50]", "0.0.0.0"])
async def test_without_a_context_only_the_loopback_is_taken(
    controller: FakeController, session: aiohttp.ClientSession, client: Client, host: str
) -> None:
    with pytest.raises(ValueError, match="needs a TLS context"):
        Client(session, host, KEY, tls=None)
    with pytest.raises(ValueError, match="needs a TLS context"):
        client.set_address(host)

    await client.start()
    assert controller.connections == [KEY]


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.8.9.10", "::1", "[::1]"])
async def test_without_a_context_the_loopback_is_taken(session: aiohttp.ClientSession, host: str) -> None:
    Client(session, host, KEY, tls=None).set_address(host, 8444)


@pytest.mark.parametrize(
    ("host", "port"),
    [("127.0.0.1/x", 8443), ("127.0.0.1:80", 8443), ("a b", 8443), ("", 8443), ("127.0.0.1", 70000)],
)
async def test_an_address_that_is_no_address_is_refused(
    controller: FakeController, session: aiohttp.ClientSession, client: Client, ca: Authority, host: str, port: int
) -> None:
    with pytest.raises(ValueError):
        Client(session, host, KEY, tls=pinned_context(ca.der), port=port)
    with pytest.raises(ValueError):
        Client(session, host, KEY, tls=None, port=port)
    with pytest.raises(ValueError):
        client.set_address(host, port)

    await client.start()
    assert controller.connections == [KEY]


async def test_a_key_that_cannot_be_a_header_is_invalid_auth(
    controller: FakeController, session: aiohttp.ClientSession, caplog: pytest.LogCaptureFixture
) -> None:
    client = Client(session, "127.0.0.1", f"{KEY}\n", tls=None, port=controller.port)

    with pytest.raises(InvalidAuth):
        await client.start()

    assert controller.connections == []
    assert [record for record in caplog.records if record.exc_info is not None] == []
    assert KEY not in caplog.text


def picture(client: Client) -> dict[str, Any]:
    return {"areas": dict(client.areas), "devices": dict(client.devices), "entities": dict(client.entities)}


async def test_each_message_changes_the_picture_state(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    before = client.entities[COVER]

    await controller.send(examples["state"])

    assert await heard.next() == StateChanged(entity=client.entities[COVER])
    after = client.entities[COVER]
    assert after.state is not None
    assert after.state["position"] == 35
    assert after.available is True
    assert (after.name, after.commands) == (before.name, before.commands)


async def test_each_message_changes_the_picture_event(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    before = picture(client)
    without_attributes = {name: value for name, value in examples["event"].items() if name != "attributes"}

    await controller.send(examples["event"])
    await controller.send(without_attributes)
    await controller.send({**examples["event"], "attributes": None})

    assert await heard.next() == EventFired(
        entity_id="boneio_blk_test01_inputin1", event_type="long", attributes={"duration": 1.2}
    )
    assert await heard.next() == EventFired(entity_id="boneio_blk_test01_inputin1", event_type="long", attributes={})
    assert await heard.next() == EventFired(entity_id="boneio_blk_test01_inputin1", event_type="long", attributes={})
    assert picture(client) == before


async def test_each_message_changes_the_picture_entity_added(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    await controller.send(examples["entity_added"])

    event = await heard.next()
    entity = client.entities[OUT1]
    assert event == EntityAdded(entity=entity)
    assert (entity.name, entity.platform, entity.state, entity.available) == ("Out 1", "switch", None, True)


async def test_each_message_changes_the_picture_entity_updated(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    await controller.send(examples["entity_added"])
    await controller.send({"type": "state", "entity": OUT1, "state": {"on": True}, "available": False})
    await controller.send(examples["entity_updated"])

    event = await heard.until(EntityUpdated)
    entity = client.entities[OUT1]
    assert event == EntityUpdated(entity=entity)
    assert (entity.name, entity.area) == ("Hall light", "salon")
    assert (entity.state, entity.available) == ({"on": True}, False)


async def test_each_message_changes_the_picture_entity_updated_for_an_unknown_one(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    await controller.send(examples["entity_updated"])

    event = await heard.next()
    entity = client.entities[OUT1]
    assert event == EntityUpdated(entity=entity)
    assert (entity.name, entity.state, entity.available) == ("Hall light", None, True)


async def test_each_message_changes_the_picture_entity_removed(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    await controller.send(examples["entity_added"])
    await controller.send(examples["entity_removed"])

    assert await heard.until(EntityRemoved) == EntityRemoved(entity_id=OUT1)
    assert OUT1 not in client.entities
    assert len(client.entities) == 2


async def test_each_message_changes_the_picture_device_updated(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    lamp = {**examples["snapshot"]["devices"][3], "name": "Reading lamp"}

    await controller.send(examples["device_updated"])
    await controller.send({"type": "device_updated", "device": lamp})

    added, replaced = await heard.next(), await heard.next()
    assert added == DeviceUpdated(device=client.devices["blk_test01_output_out1"])
    assert client.devices["blk_test01_output_out1"].name == "Hall light"
    assert replaced == DeviceUpdated(device=client.devices["blk_test01_can_s1_led1"])
    assert client.devices["blk_test01_can_s1_led1"].name == "Reading lamp"
    assert len(client.devices) == 5


async def test_each_message_changes_the_picture_areas(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    await controller.send({"type": "areas", "areas": [{"id": "kuchnia", "name": "Kitchen"}]})
    await controller.send(examples["areas"])

    await heard.next()
    event = await heard.next()
    assert isinstance(event, AreasChanged)
    assert [(area.id, area.name) for area in event.areas] == [("salon", "Living room")]
    assert list(client.areas) == ["salon"]
    assert client.areas["salon"].name == "Living room"


async def test_ready_arriving_later(
    controller: FakeController, client: Client, examples: dict[str, dict[str, Any]]
) -> None:
    controller.hello = {**controller.hello, "ready": False}
    heard = Heard()
    client.listen(heard)
    await client.start()
    assert client.connected is True
    assert client.ready is False

    await controller.send(examples["ready"])

    assert await heard.until(ControllerReady) == ControllerReady()
    assert client.ready is True


@pytest.mark.parametrize(
    "message",
    [
        {"type": "state", "entity": "boneio_blk_test01_unknown", "state": {"on": True}, "available": True},
        {"type": "entity_removed", "entity": "boneio_blk_test01_unknown"},
        {"type": "from_the_future", "entity": COVER},
        {"type": "state", "state": {"position": 1}, "available": True},
        {"type": "state", "entity": [COVER], "state": {"position": 1}, "available": True},
        {"type": "state", "entity": COVER, "state": "open", "available": True},
        {"type": "state", "entity": COVER, "state": {"position": 1}, "available": "yes"},
        {"type": "event", "entity": COVER, "event_type": "long", "attributes": [1]},
        {"type": "entity_added", "entity": {"id": OUT1}},
        {"type": "device_updated", "device": None},
        {"type": "areas", "areas": None},
        {"type": "areas", "areas": [{"id": "salon"}]},
        {"type": ["state"]},
    ],
)
async def test_messages_out_of_place_are_passed_over(
    controller: FakeController,
    client: Client,
    heard: Heard,
    examples: dict[str, dict[str, Any]],
    message: dict[str, Any],
) -> None:
    before = picture(client)

    await controller.send(message)
    await controller.send(examples["state"])

    assert isinstance(await heard.next(), StateChanged)
    assert heard.events == [StateChanged(entity=client.entities[COVER])]
    assert picture(client) == {**before, "entities": {**before["entities"], COVER: client.entities[COVER]}}


async def test_a_listener_that_raises_stops_nothing(
    controller: FakeController, client: Client, examples: dict[str, dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    def broken(event: Message) -> None:
        raise RuntimeError("a broken listener")

    client.listen(broken)
    heard = Heard()
    client.listen(heard)
    await client.start()

    await controller.send(examples["state"])
    await controller.send(examples["ready"])

    assert [type(await heard.next()) for _ in range(4)] == [Connected, SnapshotLoaded, StateChanged, ControllerReady]
    failures = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(failures) == 4
    assert all(record.exc_info is not None for record in failures)


async def test_a_listener_can_leave(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    gone = Heard()
    leave = client.listen(gone)

    await controller.send(examples["ready"])
    await heard.next()
    leave()
    await controller.send(examples["state"])
    await heard.next()

    assert gone.events == [ControllerReady()]


async def test_a_listener_added_by_a_listener_hears_from_the_next_message(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    late = Heard()
    leave: list[Callable[[], None]] = []

    def adds(event: Message) -> None:
        if not leave:
            leave.append(client.listen(late))

    client.listen(adds)
    await controller.send(examples["ready"])
    await controller.send(examples["state"])
    await heard.next()
    await heard.next()

    assert late.events == [StateChanged(entity=client.entities[COVER])]


async def test_the_filter_goes_into_subscribe(controller: FakeController, session: aiohttp.ClientSession) -> None:
    client = make_client(controller, session, entity_ids=["a"])

    await client.start()
    await client.stop()

    assert controller.received == [{"type": "subscribe", "version": 1, "entities": ["a"]}]


async def test_without_a_filter_subscribe_asks_for_everything(controller: FakeController, client: Client) -> None:
    await client.start()

    assert controller.received == [{"type": "subscribe", "version": 1}]


async def test_commands_go_through_the_open_connection(controller: FakeController, client: Client) -> None:
    await client.start()

    await client.command(COVER, "set_tilt", {"tilt": 70})
    await client.set_area("blk_test01_output_out1", "Kitchen")
    await client.rename_area("Salon", "Living room")
    key = await client.rotate_key()

    assert [message["type"] for message in controller.received] == [
        "subscribe",
        "command",
        "set_area",
        "rename_area",
        "rotate_key",
    ]
    assert controller.received[1]["args"] == {"tilt": 70}
    assert key.secret == controller.renewed[0]["secret"]


async def test_a_command_without_a_connection_is_not_connected(controller: FakeController, client: Client) -> None:
    async def every_request() -> None:
        for request in (
            client.command(COVER, "open"),
            client.set_area("blk_test01_output_out1", None),
            client.rename_area("Salon", "Living room"),
            client.rotate_key(),
        ):
            with pytest.raises(NotConnected):
                await request

    await every_request()
    await client.start()
    await client.stop()
    await every_request()
    assert controller.received == [{"type": "subscribe", "version": 1}]


async def test_stop_tells_disconnected_once_and_start_works_again(
    controller: FakeController, client: Client, heard: Heard
) -> None:
    await client.stop()
    await client.stop()

    assert heard.events == [Disconnected(error=None, retrying=False)]
    assert (client.connected, client.ready) == (False, False)

    await client.start()

    assert [type(event) for event in heard.events[1:]] == [Connected, SnapshotLoaded]
    assert client.connected and len(client.entities) == 2
    assert len(controller.connections) == 2
    with pytest.raises(RuntimeError):
        await client.start()


async def test_a_dropped_connection_is_told_once(controller: FakeController, client: Client, heard: Heard) -> None:
    await controller.close(4001)

    event = await heard.next()
    assert isinstance(event, Disconnected)
    assert isinstance(event.error, InvalidAuth)
    assert event.retrying is False
    assert (client.connected, client.ready) == (False, False)
    with pytest.raises(NotConnected):
        await client.command(COVER, "open")

    await client.stop()

    assert len(heard.events) == 1
    assert len(client.entities) == 2


async def test_two_clients_share_nothing(
    controller: FakeController, session: aiohttp.ClientSession, examples: dict[str, dict[str, Any]]
) -> None:
    other = FakeController()
    other.hello = {**other.hello, "serial": "blk_other02"}
    await other.start()
    first, second = make_client(controller, session), make_client(other, session)
    heard_first, heard_second = Heard(), Heard()
    first.listen(heard_first)
    second.listen(heard_second)
    try:
        await first.start()
        await second.start()
        assert first.hello is not None and second.hello is not None
        assert (first.hello.serial, second.hello.serial) == ("blk_test01", "blk_other02")

        await controller.send(examples["state"])
        await heard_first.until(StateChanged)
        await other.send(examples["ready"])
        await heard_second.until(ControllerReady)

        assert first.entities[COVER].state == {"state": "closing", "position": 35, "tilt": 70}
        assert second.entities[COVER].state == {"state": "open", "position": 40, "tilt": 70}
        assert [type(event) for event in heard_second.events] == [Connected, SnapshotLoaded, ControllerReady]
        assert [type(event) for event in heard_first.events] == [Connected, SnapshotLoaded, StateChanged]
    finally:
        await first.stop()
        await second.stop()
        await other.stop()


async def test_views_kept_by_a_caller_stay_current(
    controller: FakeController, client: Client, heard: Heard, examples: dict[str, dict[str, Any]]
) -> None:
    areas, devices, entities = client.areas, client.devices, client.entities

    await controller.send({"type": "areas", "areas": [{"id": "kuchnia", "name": "Kitchen"}]})
    await controller.send(examples["entity_added"])
    await controller.send(examples["device_updated"])
    await heard.until(DeviceUpdated)

    assert list(areas) == ["kuchnia"]
    assert OUT1 in entities
    assert "blk_test01_output_out1" in devices

    await client.stop()
    controller.snapshot = {**controller.snapshot, "entities": controller.snapshot["entities"][:1]}
    await client.start()

    assert list(areas) == ["salon"]
    assert list(entities) == [COVER]
    assert len(devices) == 4
    assert (areas, devices, entities) == (client.areas, client.devices, client.entities)


def test_the_package_offers_the_client_not_its_parts() -> None:
    assert {"Client", "PROTOCOL_VERSION"} <= set(aioboneio.__all__)
    assert {"Connection", "Snapshot"} & set(aioboneio.__all__) == set()
    assert not hasattr(aioboneio, "Connection") and not hasattr(aioboneio, "Snapshot")


async def test_a_state_carries_its_cause(
    controller: FakeController,
    client: Client,
    heard: Heard,
    examples: dict[str, dict[str, Any]],
    labelled: dict[str, dict[str, Any]],
) -> None:
    state = examples["state"]
    caused = {**labelled["state-caused"], "entity": state["entity"]}
    bad_causes: list[Any] = ["input", 3, {}, {"kind": 5, "seq": 1}, None]

    await controller.send(state)
    await controller.send(caused)
    await controller.send({**state, "cause": {"kind": "future", "seq": True, "id": 7, "extra": 1}})
    for bad in bad_causes:
        await controller.send({**state, "state": {"position": 50}, "cause": bad})

    events = [await heard.next() for _ in range(3 + len(bad_causes))]
    assert [e.cause for e in events if isinstance(e, StateChanged)] == [
        None,
        Cause(kind="input", seq=17, id="in1", name="Kitchen button", event_type="single"),
        Cause(kind="future"),
        *[None] * len(bad_causes),
    ]
    assert client.entities[state["entity"]].state == {"position": 50}


async def test_an_event_carries_its_sequence_number(
    controller: FakeController,
    client: Client,
    heard: Heard,
    examples: dict[str, dict[str, Any]],
    labelled: dict[str, dict[str, Any]],
) -> None:
    await controller.send(labelled["event-caused"])
    await controller.send(examples["event"])
    await controller.send({**examples["event"], "seq": True})
    await controller.send({**examples["event"], "seq": "17"})

    assert [(await heard.next()).seq for _ in range(4)] == [17, None, None, None]  # type: ignore[attr-defined]


ALL = {"control": True, "alarm": True, "system": True, "areas": True, "area_names": True, "names": True}
OLD = {"control": True, "alarm": True, "system": True, "areas": True, "area_names": True, "names": False}


async def test_permissions_come_from_hello(controller: FakeController, client: Client) -> None:
    controller.hello = {**controller.hello, "permissions": {**ALL, "system": False}}
    await client.start()

    assert client.permissions == {**ALL, "system": False}
    assert client.hello is not None
    assert client.hello.permissions == client.permissions


async def test_permissions_default_to_an_old_controllers(controller: FakeController, client: Client) -> None:
    controller.hello = {k: v for k, v in controller.hello.items() if k not in ("permissions", "accepts")}
    await client.start()

    assert client.hello is not None
    assert client.hello.permissions is None
    assert client.permissions == OLD


async def test_a_permissions_message_updates_them_and_is_told(
    controller: FakeController, client: Client, heard: Heard
) -> None:
    await controller.send({"type": "permissions", "permissions": ALL})

    event = await heard.until(aioboneio.PermissionsChanged)

    assert event == aioboneio.PermissionsChanged(permissions=ALL)
    assert client.permissions == ALL
    client.permissions["names"] = False
    assert client.permissions == ALL


async def test_rename_is_sent_when_names_is_granted(controller: FakeController, client: Client) -> None:
    controller.hello = {**controller.hello, "permissions": ALL}
    await client.start()

    await client.rename("blk_test01_output_out1", "Hall light")

    sent = controller.received[-1]
    assert {k: v for k, v in sent.items() if k != "id"} == {
        "type": "rename",
        "device": "blk_test01_output_out1",
        "name": "Hall light",
    }


@pytest.mark.parametrize("permissions", [None, {**ALL, "names": False}])
async def test_rename_is_refused_without_sending(
    controller: FakeController, client: Client, permissions: dict[str, bool] | None
) -> None:
    if permissions is not None:
        controller.hello = {**controller.hello, "permissions": permissions}
    await client.start()
    before = len(controller.received)

    with pytest.raises(aioboneio.RenameNotPermitted):
        await client.rename("blk_test01_output_out1", "Hall light")

    assert len(controller.received) == before


async def test_not_permitted_is_a_command_error_for_every_request(controller: FakeController, client: Client) -> None:
    controller.hello = {**controller.hello, "permissions": ALL}
    controller.errors = {"rename": "not_permitted", "set_area": "not_permitted", "open": "not_permitted"}
    await client.start()

    for call in (
        lambda: client.rename("blk_test01_output_out1", "x"),
        lambda: client.set_area("blk_test01_output_out1", "Kitchen"),
        lambda: client.command("boneio_blk_test01_coverc2", "open"),
    ):
        with pytest.raises(aioboneio.NotPermitted) as caught:
            await call()
        assert isinstance(caught.value, aioboneio.CommandError)
        assert caught.value.code == "not_permitted"


async def _heard_type(controller: FakeController, kind: str) -> dict[str, Any]:
    while True:
        found = [m for m in controller.received if m.get("type") == kind]
        if found:
            return found[-1]
        controller.heard.clear()
        await asyncio.wait_for(controller.heard.wait(), 5)


async def test_areas_are_sent_to_a_controller_that_accepts_them(controller: FakeController, client: Client) -> None:
    await client.start()
    assert client.hello is not None and client.hello.accepts == ("client_areas",)

    assert await client.send_areas(["Salon", "Pokój dziecka"]) is True

    assert await _heard_type(controller, "client_areas") == {
        "type": "client_areas",
        "areas": ["Salon", "Pokój dziecka"],
    }


async def test_areas_are_not_sent_to_a_controller_from_before_them(controller: FakeController, client: Client) -> None:
    controller.hello = {k: v for k, v in controller.hello.items() if k != "accepts"}
    await client.start()
    before = len(controller.received)

    assert client.hello is not None and client.hello.accepts == ()
    assert await client.send_areas(["Salon"]) is False
    assert len(controller.received) == before


async def test_areas_need_a_connection(client: Client) -> None:
    with pytest.raises(aioboneio.NotConnected):
        await client.send_areas(["Salon"])
