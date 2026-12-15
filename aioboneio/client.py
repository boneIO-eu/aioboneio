"""The client an application holds for one boneIO Black controller: its picture, kept up to date, and listeners."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import ssl
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

import aiohttp

from .connection import SOCKET_PATH, Connection, _url
from .errors import (
    BoneIOError,
    CertificateError,
    CommandError,
    Forbidden,
    InvalidAuth,
    NotConnected,
    ProtocolError,
    RateLimited,
    RenameNotPermitted,
    UnsupportedVersion,
)
from .models import (
    DEFAULT_PERMISSIONS,
    Area,
    AreasChanged,
    Cause,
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
    PermissionsChanged,
    SnapshotLoaded,
    StateChanged,
    _bool,
    _list,
    _str,
    _utc,
    _value,
    parse_permissions,
)

_LOGGER = logging.getLogger(__name__)

# Seconds between attempts to connect again, one after another; the last is repeated.
BACKOFF_SECONDS = (1, 2, 4, 8, 16, 32, 60)
# Errors a new attempt with the same address and key cannot mend.
_FINAL = (InvalidAuth, UnsupportedVersion)
# A key is renewed once less than this, or a third of its lifetime if that is shorter, is left.
ROTATE_BEFORE = timedelta(days=30)
# Seconds between checks of the key while a connection stays open; one also follows every snapshot.
ROTATE_CHECK_SECONDS = 86400.0
# The longest wait a controller's Retry-After is followed for.
MAX_RETRY_AFTER_SECONDS = 3600.0


def _now() -> datetime:
    return datetime.now(UTC)


def _due(key: Key) -> bool:
    """Whether ``key`` has less than ``ROTATE_BEFORE``, or a third of its lifetime if that is shorter, left."""
    created, expires = _utc(key.created_at), _utc(key.expires_at)
    lifetime = expires - created
    return lifetime > timedelta(0) and expires - _now() < min(ROTATE_BEFORE, lifetime / 3)


class Client:
    """One controller's areas, devices and entities, kept up to date from an open connection.

    With ``entity_ids``, the controller streams only those entities.

    ``tls=None`` speaks plain ``ws://`` and is taken only for a host on the
    loopback; for any other host, and for a host or port that is not one, the
    constructor and ``set_address`` raise ``ValueError`` before anything is sent.

    Listeners are called synchronously, in the order they were added, with each
    ``Message``. ``connected`` is true from ``Connected`` until ``Disconnected``;
    ``ready`` is never true while ``connected`` is false.

    From ``start()`` to ``stop()`` one task owns the connection: it connects
    again after a loss, waiting ``BACKOFF_SECONDS`` between attempts, until an
    error a retry cannot mend (``InvalidAuth``, ``UnsupportedVersion``) halts it;
    after ``Forbidden`` or ``CertificateError`` it waits the last of
    ``BACKOFF_SECONDS``, and a certificate that does not check never gets the
    key. Every loss is told once; a failed attempt
    is told only when its error class or ``retrying`` differs from what was told
    last. The picture stays as it was until the next snapshot replaces it.

    With ``on_new_key``, a ``Key`` near its end is renewed on the open connection:
    the new key goes to ``on_new_key`` first and is used once that returned, even
    if the key was changed while it ran. A ``stop()`` while it still awaits cancels
    it and the old key stays; if it returned before that cancellation reached it,
    the stopped client keeps the new key for its next ``start()``. A renewal that
    finds the key changed or the client stopped before ``on_new_key`` is called is
    given up. One renewal runs at
    a time, and none after ``stop()`` returned. ``on_new_key`` must store the key
    and return, or leave its store untouched and raise; it must not call ``stop()``,
    which cancels the renewal it runs in, and must let cancellation through.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        key: Key | str,
        *,
        tls: ssl.SSLContext | None,
        port: int = 8443,
        entity_ids: Sequence[str] | None = None,
        on_new_key: Callable[[Key], Awaitable[None]] | None = None,
    ) -> None:
        self._session = session
        self._tls = tls
        # The one task that holds the connection from start() to stop(); only stop() cancels it.
        self._task: asyncio.Task[None] | None = None
        # True from start() to stop(), also while halted.
        self._running = False
        # True once the run gave up on an error a retry cannot mend, from before that is told.
        self._halted = False
        # How many times stop() was called; a start() that sees it change was overtaken by a stop().
        self._stops = 0
        # Set to end the run's wait between attempts, or its park while halted, at once.
        self._wake = asyncio.Event()
        # What start() waits for until the first snapshot is loaded.
        self._started: asyncio.Future[None] | None = None
        # The error class and ``retrying`` of the last Disconnected told since the last Connected.
        self._told: tuple[type[BoneIOError] | None, bool] | None = None
        # The renewal of the key under way, if any; only the run starts it, and it ends it before the run ends.
        self._renewal: asyncio.Task[None] | None = None
        # How many times set_key was called; a renewal that sees it change was overtaken.
        self._key_changes = 0
        self._port = port
        self._url = self._address(host, port)
        self.set_key(key)
        self._on_new_key = on_new_key
        self._filter = list(entity_ids) if entity_ids is not None else None
        self._listeners: list[Callable[[Message], None]] = []
        self._connection: Connection | None = None
        self._ready = False
        self.hello: Hello | None = None
        self._permissions: dict[str, bool] = dict(DEFAULT_PERMISSIONS)
        self._areas: dict[str, Area] = {}
        self._devices: dict[str, Device] = {}
        self._entities: dict[str, Entity] = {}
        # One view per collection for the life of the client; the dicts are only ever updated in place.
        self._areas_view = MappingProxyType(self._areas)
        self._devices_view = MappingProxyType(self._devices)
        self._entities_view = MappingProxyType(self._entities)

    @property
    def permissions(self) -> dict[str, bool]:
        """What the controller lets this client do, as a copy; the old-controller default until ``hello`` says."""
        return dict(self._permissions)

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

    def set_address(self, host: str, port: int | None = None) -> None:
        """Connect to ``host`` and ``port`` (the present one for ``None``) from now on, at once if running.

        Raises:
            ValueError: ``host`` and ``port`` are not an address, or need a TLS context the client was not given.
        """
        port = self._port if port is None else port
        self._url = self._address(host, port)
        self._port = port
        self._restart()

    def set_key(self, key: Key | str) -> None:
        """Connect with ``key`` from now on, at once if running."""
        # A bare secret has no dates, so only a Key is ever renewed on its own.
        self._secret = key.secret if isinstance(key, Key) else key
        self._key = key if isinstance(key, Key) else None
        self._key_changes += 1
        self._restart()

    async def start(self) -> None:
        """Connect and load the picture, then keep connected until ``stop()``.

        A failure of this first connection is raised, never retried. Whenever ``start()`` raises,
        or is cancelled, the client is left stopped, unless a later ``start()`` has taken over.
        """
        stops = self._stops
        while not self._running and self._task is not None and not self._task.done():
            # A stop() is still ending the run; the next one starts only once it has.
            await asyncio.wait([self._task])
        if self._stops != stops:
            raise NotConnected()
        if self._running and not self._halted:
            raise RuntimeError("the client is started already")
        self._running, self._halted = True, False
        self._started = started = asyncio.get_running_loop().create_future()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run())
        else:
            self._wake.set()
        try:
            await started
        except BaseException:
            if self._stops == stops:
                await self.stop()
            raise

    async def stop(self) -> None:
        """End the connection and the client's task before returning, however often it is called.

        Tells ``Disconnected`` only if the connection was open. A ``start()`` still waiting raises
        ``NotConnected``.
        """
        self._stops += 1
        task = self._task
        if self._running:
            self._running = False
            self._settle_start(NotConnected())
            if task is not None:
                # The only cancel the task ever gets, so its clean-up always runs to the end.
                task.cancel()
        if task is not None:
            await asyncio.wait([task])

    async def command(self, entity_id: str, command: str, args: Mapping[str, Any] | None = None) -> None:
        """Tell an entity to do one of its ``commands``; the effect comes later as a ``StateChanged``."""
        await self._open().command(entity_id, command, args)

    async def set_area(self, device_id: str, area_name: str | None) -> None:
        """Put a device in the area named ``area_name``, or in none for ``None``."""
        await self._open().set_area(device_id, area_name)

    async def rename(self, device_id: str, name: str) -> None:
        """Give a device the name ``name``.

        Raises:
            RenameNotPermitted: nothing was sent, because ``permissions["names"]`` is false (an old controller's
                is, as it closes the connection on a request it does not know).
        """
        if not self._permissions["names"]:
            raise RenameNotPermitted("the controller does not let this client rename devices")
        await self._open().rename(device_id, name)

    async def rename_area(self, area_name: str, new_name: str) -> None:
        """Give the area named ``area_name`` the name ``new_name``."""
        await self._open().rename_area(area_name, new_name)

    async def send_areas(self, names: Sequence[str]) -> bool:
        """Tell the controller this client's areas by name, the whole list, which it offers for import in its panel.

        Returns False, having sent nothing, to a controller whose ``hello`` does not accept ``client_areas``: it
        would close the connection on it.

        Raises:
            NotConnected: there is no connection.
        """
        connection = self._open()
        if "client_areas" not in connection.hello.accepts:
            return False
        await connection.send_areas(names)
        return True

    async def rotate_key(self) -> Key:
        """Renew the key the connection was opened with and return the new one."""
        return await self._open().rotate_key()

    def _address(self, host: str, port: int) -> str:
        """The socket's URL at ``host`` and ``port``; without a TLS context only the loopback is taken."""
        url = _url("ws" if self._tls is None else "wss", host, port, SOCKET_PATH)
        if self._tls is None and not _loopback(url.host or ""):
            raise ValueError("a boneIO Black controller needs a TLS context; tls=None is only for the loopback")
        return str(url)

    def _open(self) -> Connection:
        if self._connection is None:
            raise NotConnected()
        return self._connection

    def _restart(self) -> None:
        """Connect again at once with the present address and key, if the client is running."""
        if not self._running:
            return
        self._wake.set()
        if self._connection is not None:
            self._connection.end()

    async def _run(self) -> None:
        """Hold a connection from start() to stop(): reconnect after a loss, park on an error a retry cannot mend."""
        connection: Connection | None = None
        try:
            failures = 0
            while self._running:
                self._wake.clear()
                try:
                    connection = await Connection.open(self._session, self._url, self._secret, self._tls)
                    if self._wake.is_set():
                        # The address or the key changed while it opened.
                        await connection.close()
                        connection = None
                        continue
                    self._connection = connection
                    self.hello = connection.hello
                    self._permissions = dict(connection.hello.permissions or DEFAULT_PERMISSIONS)
                    self._ready = connection.hello.ready
                    self._told = None
                    self._tell(Connected(hello=connection.hello))
                    snapshot = await connection.subscribe(self._filter)
                    _refill(self._areas, {area.id: area for area in snapshot.areas})
                    _refill(self._devices, {device.id: device for device in snapshot.devices})
                    _refill(self._entities, {entity.id: entity for entity in snapshot.entities})
                    # Before SnapshotLoaded is told, so a renewal goes out ahead of what a listener sends then.
                    self._renew_if_due(connection)
                    self._tell(SnapshotLoaded())
                    failures = 0
                    self._settle_start(None)
                    while True:
                        with suppress(TimeoutError):
                            async with asyncio.timeout(ROTATE_CHECK_SECONDS):
                                while True:
                                    self._apply(await connection.receive())
                        self._renew_if_due(connection)
                except BoneIOError as err:
                    error = err
                except Exception as err:
                    # Whatever breaks the run still ends the connection, is told, and is tried again.
                    _LOGGER.exception("The client failed; ending the connection")
                    error = ProtocolError("the client failed")
                    error.__cause__ = err
                if not self._running:
                    # Stopped, though a timeout turned the cancel into an error.
                    return
                if self._wake.is_set():
                    # set_address or set_key ended this attempt: try the new values at once.
                    if connection is not None:
                        await self._drop(connection, None, retrying=True)
                        connection = None
                    continue
                first = self._started is not None
                retrying = not first and not isinstance(error, _FINAL)
                halted = self._halted = not first and not retrying
                if connection is not None:
                    await self._drop(connection, error, retrying=retrying)
                    connection = None
                elif not first and self._told != (type(error), retrying):
                    self._lost(error, retrying=retrying)
                if first:
                    self._running = False
                    self._settle_start(error)
                    return
                if halted:
                    await self._wake.wait()
                    # Woken by start(), set_key or set_address: what comes next is news to the listeners.
                    self._halted = False
                    self._told = None
                else:
                    with suppress(TimeoutError):
                        async with asyncio.timeout(_delay(error, failures)):
                            await self._wake.wait()
                    failures += 1
        finally:
            # However the run ended, it leaves the client stopped, no start() waiting and no connection open.
            self._running = False
            self._settle_start(NotConnected())
            try:
                if self._renewal is not None:
                    self._renewal.cancel()
                    await asyncio.wait([self._renewal])
                if connection is not None and self._connection is connection:
                    self._connection = None
                    self._lost(None, retrying=False)
            finally:
                if connection is not None:
                    await connection.close()

    def _renew_if_due(self, connection: Connection) -> None:
        """Start renewing the key on ``connection`` if it ends soon, it can be stored, and no renewal is under way.

        Never raises: a check that fails is logged and leaves the connection as it is.
        """
        key, on_new_key = self._key, self._on_new_key
        if key is None or on_new_key is None or (self._renewal is not None and not self._renewal.done()):
            return
        try:
            due = _due(key)
        except Exception as err:
            _LOGGER.warning("Keeping the key: checking whether it is due failed with %s", type(err).__name__)
            return
        if not due:
            return
        self._renewal = asyncio.create_task(self._renew(connection, on_new_key, self._key_changes))

    async def _renew(self, connection: Connection, on_new_key: Callable[[Key], Awaitable[None]], changes: int) -> None:
        """Renew the key, hand the new one to ``on_new_key``, then use it from then on.

        ``changes`` is the count of ``set_key`` calls when the renewal was decided. If it moved, or the client
        stopped, before ``on_new_key`` is called, the renewal is given up: nothing was stored. Once ``on_new_key``
        returned, the new key is used whatever happened meanwhile, so the client never parts from what the
        application stored. A failure, or a cancelled ``on_new_key``, leaves the old key; the next check tries again.
        """
        try:
            new = await connection.rotate_key()
        except CommandError as err:
            _LOGGER.warning("Keeping the old key: the controller refused to renew it (%s)", err.code)
            return
        except BoneIOError as err:
            _LOGGER.warning("Keeping the old key: renewing it failed with %s", type(err).__name__)
            return
        if self._key_changes != changes or not self._running:
            return
        try:
            await on_new_key(new)
        except Exception as err:
            # Only the class: the application's error may carry the new secret it was just handed.
            _LOGGER.warning("Keeping the old key: on_new_key failed with %s", type(err).__name__)
            return
        # On a stopped client this only keeps it for the next start().
        self.set_key(new)

    async def _drop(self, connection: Connection, error: BoneIOError | None, *, retrying: bool) -> None:
        """Tell the loss of ``connection`` once nothing can use it any more, then close it."""
        self._connection = None
        self._lost(error, retrying=retrying)
        await connection.close()

    def _lost(self, error: BoneIOError | None, *, retrying: bool) -> None:
        """Tell ``Disconnected`` with ``error`` and ``retrying``, and keep what was told."""
        self._told = (None if error is None else type(error), retrying)
        self._tell(Disconnected(error=error, retrying=retrying))

    def _settle_start(self, error: BoneIOError | None) -> None:
        """End the wait of ``start()``, if it still waits, with ``error`` or with success."""
        started, self._started = self._started, None
        if started is None or started.done():
            return
        if error is None:
            started.set_result(None)
        else:
            started.set_exception(error)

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
            return StateChanged(entity=entity, cause=_cause(message.get("cause")))
        if kind == "event":
            attributes = message.get("attributes")
            if attributes is None:
                attributes = {}
            elif not isinstance(attributes, Mapping):
                raise ProtocolError("field 'attributes' is not an object")
            return EventFired(
                entity_id=_str(message, "entity"),
                event_type=_str(message, "event_type"),
                attributes=attributes,
                seq=_int(message.get("seq")),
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
        if kind == "permissions":
            self._permissions = parse_permissions(_value(message, "permissions"))
            return PermissionsChanged(permissions=dict(self._permissions))
        if kind == "ready":
            self._ready = True
            return ControllerReady()
        raise ProtocolError("unknown message type")

    def _tell(self, event: Message) -> None:
        # A copy: a listener added or removed by a listener counts from the next message.
        for listener in list(self._listeners):
            try:
                listener(event)
            except (Exception, asyncio.CancelledError):
                # Called synchronously, a listener cannot be cancelled: its CancelledError is a failure like any other.
                _LOGGER.exception("A listener failed on %s", type(event).__name__)


def _delay(error: BoneIOError, failures: int) -> float:
    """Seconds to wait after ``error`` that followed ``failures`` failed attempts in a row."""
    if isinstance(error, Forbidden | CertificateError):
        # A controller whose native API is turned off, or whose certificate does not check (until its clock is
        # set, after a power cut): ask now and then. A certificate that does not check gets no key.
        backoff = BACKOFF_SECONDS[-1]
    else:
        backoff = BACKOFF_SECONDS[min(failures, len(BACKOFF_SECONDS) - 1)]
    delay = backoff * random.uniform(0.8, 1.2)
    if isinstance(error, RateLimited) and error.retry_after is not None:
        delay = max(delay, min(error.retry_after, MAX_RETRY_AFTER_SECONDS))
    return delay


def _loopback(host: str) -> bool:
    """Whether ``host`` is ``localhost`` or a loopback address."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _cause(value: Any) -> Cause | None:
    """The cause of a state change, or ``None`` when it is absent or unreadable."""
    if not isinstance(value, Mapping) or not isinstance(value.get("kind"), str):
        return None
    return Cause(
        kind=value["kind"],
        seq=_int(value.get("seq")),
        id=_text(value.get("id")),
        name=_text(value.get("name")),
        event_type=_text(value.get("event_type")),
    )


def _refill[T](items: dict[str, T], new: Mapping[str, T]) -> None:
    """Replace the content of ``items`` in place, so every view of it stays current."""
    items.clear()
    items.update(new)
