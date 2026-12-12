"""The client an application holds for one boneIO Black controller: its picture, kept up to date, and listeners."""

from __future__ import annotations

import asyncio
import logging
import ssl
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import replace
from types import MappingProxyType
from typing import Any

import aiohttp

from .connection import Connection
from .errors import BoneIOError, NotConnected, ProtocolError
from .models import (
    Area,
    AreasChanged,
    Connected,
    ControllerReady,
    Device,
    DeviceUpdated,
    Disconnected,
    Entity,
    EntityAdded,
    EntityRemoved,
    EntityUpdated,
    EventFired,
    Hello,
    Key,
    Message,
    SnapshotLoaded,
    StateChanged,
    _bool,
    _list,
    _str,
    _value,
)

_LOGGER = logging.getLogger(__name__)


class Client:
    """One controller's areas, devices and entities, kept up to date from an open connection.

    Listeners are called synchronously, in the order they were added, with each
    ``Message``. ``connected`` is true from ``Connected`` until ``Disconnected``;
    ``ready`` is never true while ``connected`` is false.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        key: Key | str,
        *,
        tls: ssl.SSLContext | None,
        port: int = 8443,
        entities: Sequence[str] | None = None,
        on_new_key: Callable[[Key], Awaitable[None]] | None = None,
    ) -> None:
        self._session = session
        self._url = f"{'ws' if tls is None else 'wss'}://{host}:{port}/api/native/ws"
        self._tls = tls
        # A bare secret has no dates, so only a Key is ever renewed on its own.
        self._secret = key.secret if isinstance(key, Key) else key
        self._key = key if isinstance(key, Key) else None
        self._on_new_key = on_new_key
        self._filter = list(entities) if entities is not None else None
        self._listeners: list[Callable[[Message], None]] = []
        self._connection: Connection | None = None
        self._reader: asyncio.Task[None] | None = None
        self._ready = False
        self.hello: Hello | None = None
        self._areas: dict[str, Area] = {}
        self._devices: dict[str, Device] = {}
        self._entities: dict[str, Entity] = {}
        # One view per collection for the life of the client; the dicts are only ever updated in place.
        self._areas_view = MappingProxyType(self._areas)
        self._devices_view = MappingProxyType(self._devices)
        self._entities_view = MappingProxyType(self._entities)

    @property
    def areas(self) -> Mapping[str, Area]:
        return self._areas_view

    @property
    def devices(self) -> Mapping[str, Device]:
        return self._devices_view

    @property
    def entities(self) -> Mapping[str, Entity]:
        return self._entities_view

    @property
    def connected(self) -> bool:
        return self._connection is not None

    @property
    def ready(self) -> bool:
        return self.connected and self._ready

    def listen(self, listener: Callable[[Message], None]) -> Callable[[], None]:
        """Call ``listener`` with every message from now on; the function returned stops that."""
        self._listeners.append(listener)

        def leave() -> None:
            with suppress(ValueError):
                self._listeners.remove(listener)

        return leave

    async def start(self) -> None:
        """Connect, load the picture and start reading; on failure raise and leave nothing running."""
        if self._connection is not None:
            raise RuntimeError("the client is started already")
        connection = await Connection.open(self._session, self._url, self._secret, self._tls)
        self._connection = connection
        self.hello = connection.hello
        self._ready = connection.hello.ready
        self._tell(Connected(hello=connection.hello))
        try:
            snapshot = await connection.subscribe(self._filter)
        except BaseException as err:
            self._connection = None
            await connection.close()
            self._tell(Disconnected(error=err if isinstance(err, BoneIOError) else None, retrying=False))
            raise
        _refill(self._areas, {area.id: area for area in snapshot.areas})
        _refill(self._devices, {device.id: device for device in snapshot.devices})
        _refill(self._entities, {entity.id: entity for entity in snapshot.entities})
        self._tell(SnapshotLoaded())
        self._reader = asyncio.create_task(self._read(connection))

    async def stop(self) -> None:
        """Close the connection and end the reader; tells ``Disconnected`` only if the connection was open."""
        connection, reader = self._connection, self._reader
        self._connection = self._reader = None
        if reader is not None:
            reader.cancel()
            await asyncio.wait([reader])
        if connection is not None:
            await connection.close()
            self._tell(Disconnected(error=None, retrying=False))

    async def command(self, entity_id: str, command: str, args: Mapping[str, Any] | None = None) -> None:
        """Tell an entity to do one of its ``commands``; the effect comes later as a ``StateChanged``."""
        await self._open().command(entity_id, command, args)

    async def set_area(self, device_id: str, area_name: str | None) -> None:
        """Put a device in the area named ``area_name``, or in none for ``None``."""
        await self._open().set_area(device_id, area_name)

    async def rename_area(self, area_name: str, new_name: str) -> None:
        """Give the area named ``area_name`` the name ``new_name``."""
        await self._open().rename_area(area_name, new_name)

    async def rotate_key(self) -> Key:
        """Renew the key the connection was opened with and return the new one."""
        return await self._open().rotate_key()

    def _open(self) -> Connection:
        if self._connection is None:
            raise NotConnected()
        return self._connection

    async def _read(self, connection: Connection) -> None:
        try:
            while True:
                self._apply(await connection.receive())
        except BoneIOError as err:
            await connection.close()
            self._connection = None
            self._tell(Disconnected(error=err, retrying=False))

    def _apply(self, message: dict[str, Any]) -> None:
        kind = message.get("type")
        try:
            event = self._change(kind, message)
        except ProtocolError as err:
            _LOGGER.debug("Passing over an unreadable %r message: %s", kind, err)
            return
        if event is not None:
            self._tell(event)

    def _change(self, kind: Any, message: dict[str, Any]) -> Message | None:
        """Apply ``message`` to the picture and return the event to tell, if any."""
        if kind == "state":
            entity_id = _str(message, "entity")
            state = _value(message, "state")
            if state is not None and not isinstance(state, Mapping):
                raise ProtocolError("field 'state' is not an object")
            available = _bool(message, "available")
            old = self._entities.get(entity_id)
            if old is None:
                return None
            entity = self._entities[entity_id] = replace(old, state=state, available=available)
            return StateChanged(entity=entity)
        if kind == "event":
            attributes = message.get("attributes", {})
            if not isinstance(attributes, Mapping):
                raise ProtocolError("field 'attributes' is not an object")
            return EventFired(
                entity_id=_str(message, "entity"), event_type=_str(message, "event_type"), attributes=attributes
            )
        if kind in ("entity_added", "entity_updated"):
            entity = Entity.from_dict(_value(message, "entity"))
            old = self._entities.get(entity.id) if kind == "entity_updated" else None
            if old is None:
                entity = replace(entity, state=None, available=True)
            else:
                entity = replace(entity, state=old.state, available=old.available)
            self._entities[entity.id] = entity
            return EntityAdded(entity=entity) if kind == "entity_added" else EntityUpdated(entity=entity)
        if kind == "entity_removed":
            entity_id = _str(message, "entity")
            if self._entities.pop(entity_id, None) is None:
                return None
            return EntityRemoved(entity_id=entity_id)
        if kind == "device_updated":
            device = Device.from_dict(_value(message, "device"))
            self._devices[device.id] = device
            return DeviceUpdated(device=device)
        if kind == "areas":
            areas = tuple(Area.from_dict(item) for item in _list(message, "areas"))
            _refill(self._areas, {area.id: area for area in areas})
            return AreasChanged(areas=areas)
        if kind == "ready":
            self._ready = True
            return ControllerReady()
        raise ProtocolError("unknown message type")

    def _tell(self, event: Message) -> None:
        # A copy: a listener added or removed by a listener counts from the next message.
        for listener in list(self._listeners):
            try:
                listener(event)
            except Exception:
                _LOGGER.exception("A listener failed on %s", type(event).__name__)


def _refill[T](items: dict[str, T], new: Mapping[str, T]) -> None:
    """Replace the content of ``items`` in place, so every view of it stays current."""
    items.clear()
    items.update(new)
