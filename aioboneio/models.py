"""The objects of protocol version 1, read from the controller's messages, and the client's events."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Self, TypedDict

from .errors import BoneIOError, ProtocolError

_LOGGER = logging.getLogger(__name__)


def _value(data: Mapping[str, Any], key: str) -> Any:
    """The field ``key`` of ``data``; ``ProtocolError`` when ``data`` is not an object or lacks it."""
    if not isinstance(data, Mapping):
        raise ProtocolError(f"expected an object holding {key!r}")
    if key not in data:
        raise ProtocolError(f"missing field {key!r}")
    return data[key]


def _wrong(key: str, kind: str) -> ProtocolError:
    # The value is left out on purpose: the field may be a key's secret.
    return ProtocolError(f"field {key!r} is not {kind}")


def _str(data: Mapping[str, Any], key: str) -> str:
    value = _value(data, key)
    if not isinstance(value, str):
        raise _wrong(key, "a string")
    return value


def _int(data: Mapping[str, Any], key: str) -> int:
    value = _value(data, key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise _wrong(key, "an integer")
    return value


def _bool(data: Mapping[str, Any], key: str, default: bool | None = None) -> bool:
    """The boolean ``key``; with a ``default``, that is what an absent or null field reads as."""
    if default is not None and data.get(key) is None:
        return default
    value = _value(data, key)
    if not isinstance(value, bool):
        raise _wrong(key, "a boolean")
    return value


def _opt_str(data: Mapping[str, Any], key: str) -> str | None:
    value = data.get(key)
    if value is not None and not isinstance(value, str):
        raise _wrong(key, "a string")
    return value


def _opt_float(data: Mapping[str, Any], key: str) -> float | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise _wrong(key, "a number")
    return float(value)


def _strs(data: Mapping[str, Any], key: str) -> tuple[str, ...]:
    """The list of strings ``key``; empty when the field is absent or null."""
    value = data.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _wrong(key, "a list of strings")
    return tuple(value)


def _time(data: Mapping[str, Any], key: str) -> datetime:
    """An ISO 8601 time; one without a time zone is taken as UTC."""
    try:
        value = datetime.fromisoformat(_str(data, key))
    except ValueError:
        raise _wrong(key, "an ISO 8601 time") from None
    return _utc(value)


def _utc(value: datetime) -> datetime:
    """``value``, read as UTC when it has no time zone."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _list(data: Mapping[str, Any], key: str) -> list[Any]:
    value = _value(data, key)
    if not isinstance(value, list):
        raise _wrong(key, "a list")
    return value


PERMISSION_NAMES = ("control", "alarm", "system", "areas", "area_names", "names")
# What a controller that sends no permissions allows; it does not know ``rename``.
DEFAULT_PERMISSIONS: Mapping[str, bool] = MappingProxyType(
    {"control": True, "alarm": True, "system": True, "areas": True, "area_names": True, "names": False}
)


def parse_permissions(value: Any) -> dict[str, bool]:
    """The six permissions of a ``hello`` or ``permissions`` message; a name left out reads as ``False``.

    Raises:
        ProtocolError: ``value`` is not an object, or a permission is not a boolean.
    """
    if not isinstance(value, Mapping):
        raise _wrong("permissions", "an object")
    return {name: _bool(value, name, False) for name in PERMISSION_NAMES}


@dataclass(frozen=True, slots=True, kw_only=True)
class Hello:
    """The first message of every connection: who the controller is and which versions it serves."""

    version: int
    min_version: int
    serial: str
    name: str
    model: str
    device_type: str
    app_version: str
    ready: bool
    # ``None`` when the controller sent none: an old controller, which closes the socket on a ``rename``.
    permissions: Mapping[str, bool] | None = None
    # The client messages the controller takes beyond those of every version-1 controller; one it does not name
    # closes the socket.
    accepts: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        permissions = data.get("permissions")
        return cls(
            permissions=None if permissions is None else parse_permissions(permissions),
            version=_int(data, "version"),
            min_version=_int(data, "min_version"),
            serial=_str(data, "serial"),
            name=_str(data, "name"),
            model=_str(data, "model"),
            device_type=_str(data, "device_type"),
            app_version=_str(data, "app_version"),
            ready=_bool(data, "ready"),
            accepts=_strs(data, "accepts"),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Area:
    id: str
    name: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(id=_str(data, "id"), name=_str(data, "name"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Device:
    """A device; ``kind`` is kept as sent, so a kind this version does not know is no error."""

    id: str
    name: str
    kind: str
    parent: str | None
    area: str | None
    model: str | None
    manufacturer: str | None
    sw_version: str | None
    serial: str | None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            id=_str(data, "id"),
            name=_opt_str(data, "name") or "",
            kind=_str(data, "kind"),
            parent=_opt_str(data, "parent"),
            area=_opt_str(data, "area"),
            model=_opt_str(data, "model"),
            manufacturer=_opt_str(data, "manufacturer"),
            sw_version=_opt_str(data, "sw_version"),
            serial=_opt_str(data, "serial"),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Entity:
    """An entity with the fields of every platform; a field its platform lacks is empty, false or None.

    Fields this version does not know are kept in ``extra``. ``state`` is None until a state arrives.
    """

    id: str
    platform: str
    device: str
    name: str | None
    source: str
    dynamic: bool
    area: str | None
    commands: frozenset[str]
    device_class: str | None
    unit: str | None
    state_class: str | None
    entity_category: str | None
    icon: str | None
    brightness: bool
    position: bool
    tilt: bool
    members: tuple[str, ...]
    event_types: tuple[str, ...]
    options: tuple[str, ...]
    modes: tuple[str, ...]
    supported_features: tuple[str, ...]
    min: float | None
    max: float | None
    step: float | None
    mode: str | None
    min_temp: float | None
    max_temp: float | None
    temp_step: float | None
    code_required: bool
    code_arm_required: bool
    code_disarm_required: bool
    extra: Mapping[str, Any]
    state: Mapping[str, Any] | None = None
    available: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        entity_id = _str(data, "id")
        state = data.get("state")
        if state is not None and not isinstance(state, Mapping):
            raise _wrong("state", "an object")
        known = {item.name for item in fields(cls)} - {"extra"}
        return cls(
            id=entity_id,
            platform=_str(data, "platform"),
            device=_str(data, "device"),
            name=_opt_str(data, "name"),
            source=_opt_str(data, "source") or "",
            dynamic=_bool(data, "dynamic", False),
            area=_opt_str(data, "area"),
            commands=frozenset(_strs(data, "commands")),
            device_class=_opt_str(data, "device_class"),
            unit=_opt_str(data, "unit"),
            state_class=_opt_str(data, "state_class"),
            entity_category=_opt_str(data, "entity_category"),
            icon=_opt_str(data, "icon"),
            brightness=_bool(data, "brightness", False),
            position=_bool(data, "position", False),
            tilt=_bool(data, "tilt", False),
            members=_strs(data, "members"),
            event_types=_strs(data, "event_types"),
            options=_strs(data, "options"),
            modes=_strs(data, "modes"),
            supported_features=_strs(data, "supported_features"),
            min=_opt_float(data, "min"),
            max=_opt_float(data, "max"),
            step=_opt_float(data, "step"),
            mode=_opt_str(data, "mode"),
            min_temp=_opt_float(data, "min_temp"),
            max_temp=_opt_float(data, "max_temp"),
            temp_step=_opt_float(data, "temp_step"),
            code_required=_bool(data, "code_required", False),
            code_arm_required=_bool(data, "code_arm_required", False),
            code_disarm_required=_bool(data, "code_disarm_required", False),
            extra={key: value for key, value in data.items() if key not in known},
            state=state,
            available=_bool(data, "available", True),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Key:
    """An API key; its secret never shows in ``repr``."""

    id: str
    secret: str = field(repr=False)
    created_at: datetime
    expires_at: datetime

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        """Reads the answer to ``POST /api/api-keys``, the ``key`` of a ``rotate_key`` result, or ``to_dict()``.

        The ``key`` of a ``rotate_key`` result has no ``created_at``: the key is taken as made now.
        """
        inner = data.get("key") if isinstance(data, Mapping) else None
        if isinstance(inner, Mapping):
            data = {**inner, "secret": data["secret"]} if "secret" in data else inner
        return cls(
            id=_str(data, "id"),
            secret=_str(data, "secret"),
            created_at=_time(data, "created_at") if "created_at" in data else datetime.now(UTC),
            expires_at=_time(data, "expires_at"),
        )

    def to_dict(self) -> dict[str, str]:
        """What ``from_dict`` reads back: ``id``, ``secret``, and both times in ISO 8601 with a time zone.

        It holds the secret: keep it where the key itself would be kept.
        """
        return {
            "id": self.id,
            "secret": self.secret,
            "created_at": _utc(self.created_at).isoformat(),
            "expires_at": _utc(self.expires_at).isoformat(),
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class Snapshot:
    """Every area, device and entity; one that cannot be read is left out with a warning in the log."""

    areas: tuple[Area, ...]
    devices: tuple[Device, ...]
    entities: tuple[Entity, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            areas=_each(Area, _list(data, "areas")),
            devices=_each(Device, _list(data, "devices")),
            entities=_each(Entity, _list(data, "entities")),
        )


def _each[T: (Area, Device, Entity)](model: type[T], items: list[Any]) -> tuple[T, ...]:
    read = []
    for item in items:
        try:
            read.append(model.from_dict(item))
        except ProtocolError as err:
            _LOGGER.warning("Skipping an unreadable %s of the snapshot: %s", model.__name__.lower(), err)
    return tuple(read)


class SwitchState(TypedDict, total=False):
    on: bool | None


class LightState(TypedDict, total=False):
    on: bool | None
    brightness: int | None


class CoverState(TypedDict, total=False):
    state: str | None
    position: int | None
    tilt: int | None


class ValveState(TypedDict, total=False):
    open: bool | None


class BinarySensorState(TypedDict, total=False):
    on: bool | None


class SensorState(TypedDict, total=False):
    value: float | str | None


class NumberState(TypedDict, total=False):
    value: float | None


class SelectState(TypedDict, total=False):
    value: str | None


class UpdateState(TypedDict, total=False):
    installed_version: str | None
    latest_version: str | None
    in_progress: bool | None
    update_percentage: float | None
    title: str | None
    release_url: str | None
    release_summary: str | None


class ClimateState(TypedDict, total=False):
    mode: str | None
    target_temperature: float | None
    current_temperature: float | None
    action: str | None


class WaterHeaterState(TypedDict, total=False):
    mode: str | None
    target_temperature: float | None
    current_temperature: float | None


class AlarmState(TypedDict, total=False):
    state: str | None


STATE_SHAPES: dict[str, type] = {
    "switch": SwitchState,
    "light": LightState,
    "cover": CoverState,
    "valve": ValveState,
    "binary_sensor": BinarySensorState,
    "sensor": SensorState,
    "number": NumberState,
    "select": SelectState,
    "update": UpdateState,
    "climate": ClimateState,
    "water_heater": WaterHeaterState,
    "alarm_control_panel": AlarmState,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class Connected:
    hello: Hello


@dataclass(frozen=True, slots=True, kw_only=True)
class Disconnected:
    error: BoneIOError | None
    retrying: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class SnapshotLoaded:
    pass


@dataclass(frozen=True, slots=True, kw_only=True)
class ControllerReady:
    pass


@dataclass(frozen=True, slots=True, kw_only=True)
class Cause:
    """What started a state change; a ``kind`` this library does not know passes through."""

    kind: str
    seq: int | None = None
    id: str | None = None
    name: str | None = None
    event_type: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class StateChanged:
    entity: Entity
    cause: Cause | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class EventFired:
    entity_id: str
    event_type: str
    attributes: Mapping[str, Any]
    seq: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class EntityAdded:
    entity: Entity


@dataclass(frozen=True, slots=True, kw_only=True)
class EntityUpdated:
    entity: Entity


@dataclass(frozen=True, slots=True, kw_only=True)
class EntityRemoved:
    entity_id: str


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceUpdated:
    device: Device


@dataclass(frozen=True, slots=True, kw_only=True)
class AreasChanged:
    areas: tuple[Area, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class PermissionsChanged:
    permissions: Mapping[str, bool]


type Message = (
    Connected
    | Disconnected
    | SnapshotLoaded
    | ControllerReady
    | StateChanged
    | EventFired
    | EntityAdded
    | EntityUpdated
    | EntityRemoved
    | DeviceUpdated
    | AreasChanged
    | PermissionsChanged
)
