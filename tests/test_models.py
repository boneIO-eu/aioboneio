import logging
import re
from datetime import UTC, datetime
from typing import Any

import pytest
from conftest import DOC

from aioboneio import STATE_SHAPES, Entity, Hello, Key, ProtocolError
from aioboneio.models import Snapshot


def test_the_document_holds_every_message_this_client_reads(
    examples: dict[str, dict[str, Any]], labelled: dict[str, dict[str, Any]]
) -> None:
    assert set(examples) >= {
        "hello",
        "snapshot",
        "state",
        "event",
        "entity_added",
        "entity_updated",
        "entity_removed",
        "device_updated",
        "areas",
        "ready",
        "result",
        "subscribe",
        "command",
        "rotate_key",
        "set_area",
        "rename_area",
    }
    assert set(labelled) >= {
        "pairing",
        "pairing-two-authorities",
        "comparison-code",
        "login",
        "login-result",
        "api-keys",
        "api-keys-result",
        "rotate_key-result",
    }


def test_hello_reads_the_documents_example(examples: dict[str, dict[str, Any]]) -> None:
    hello = Hello.from_dict(examples["hello"])

    assert hello == Hello(
        version=1,
        min_version=1,
        serial="blk_test01",
        name="black",
        model="boneIO Black",
        device_type="32x10A",
        app_version="1.7.0",
        ready=True,
        permissions={"control": True, "alarm": True, "system": True, "areas": True, "area_names": True, "names": False},
        accepts=("client_areas",),
    )


def test_hello_without_accepts_or_with_fields_unknown_reads(examples: dict[str, dict[str, Any]]) -> None:
    hello = {k: v for k, v in examples["hello"].items() if k != "accepts"} | {"later": {"x": 1}}

    assert Hello.from_dict(hello).accepts == ()


def test_the_snapshot_example_reads_whole(examples: dict[str, dict[str, Any]]) -> None:
    snapshot = Snapshot.from_dict(examples["snapshot"])

    assert len(snapshot.areas) == 1
    assert len(snapshot.devices) == 4
    assert len(snapshot.entities) == 2
    cover, light = snapshot.entities
    assert cover.position is True
    assert cover.tilt is True
    assert "set_tilt" in cover.commands
    assert cover.state == {"state": "open", "position": 40, "tilt": 70}
    assert cover.available is True
    assert light.brightness is True
    assert light.dynamic is True
    assert light.source == "can"
    via = next(device for device in snapshot.devices if device.id == "blk_test01_can_s1")
    assert via.kind == "via"
    assert via.manufacturer == "boneIO"


def test_an_added_entity_has_no_state_yet(examples: dict[str, dict[str, Any]]) -> None:
    entity = Entity.from_dict(examples["entity_added"]["entity"])

    assert entity.state is None
    assert entity.available is True


def test_fields_this_version_does_not_know_are_kept_aside(examples: dict[str, dict[str, Any]]) -> None:
    entity = Entity.from_dict({**examples["entity_added"]["entity"], "glow": 3})

    assert entity.extra == {"glow": 3}


def test_a_null_flag_is_read_as_absent(examples: dict[str, dict[str, Any]]) -> None:
    light = examples["snapshot"]["entities"][1]
    flags = ("dynamic", "brightness", "position", "tilt", "code_required", "available")

    snapshot = Snapshot.from_dict({**examples["snapshot"], "entities": [{**light, **dict.fromkeys(flags)}]})

    assert len(snapshot.entities) == 1
    entity = snapshot.entities[0]
    assert (entity.dynamic, entity.brightness, entity.position, entity.tilt, entity.code_required) == (False,) * 5
    assert entity.available is True


def test_a_null_list_is_read_as_absent(examples: dict[str, dict[str, Any]]) -> None:
    lists = ("commands", "members", "event_types", "options", "modes", "supported_features")

    entity = Entity.from_dict({**examples["entity_added"]["entity"], **dict.fromkeys(lists)})

    assert entity.commands == frozenset()
    assert (entity.members, entity.event_types, entity.options, entity.modes, entity.supported_features) == ((),) * 5


def test_an_entity_without_an_id_is_a_protocol_error(examples: dict[str, dict[str, Any]]) -> None:
    data = dict(examples["entity_added"]["entity"])
    del data["id"]

    with pytest.raises(ProtocolError, match="id"):
        Entity.from_dict(data)


def test_a_snapshot_skips_what_it_cannot_read(
    examples: dict[str, dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    good = examples["snapshot"]["entities"]
    broken = {key: value for key, value in good[0].items() if key != "platform"}
    message = {**examples["snapshot"], "entities": [good[0], broken, good[1]]}

    with caplog.at_level(logging.WARNING):
        snapshot = Snapshot.from_dict(message)

    assert [entity.id for entity in snapshot.entities] == [good[0]["id"], good[1]["id"]]
    assert len([record for record in caplog.records if record.levelno == logging.WARNING]) == 1


def test_a_key_does_not_show_its_secret(labelled: dict[str, dict[str, Any]]) -> None:
    before = datetime.now(UTC)
    rotated = Key.from_dict(labelled["rotate_key-result"]["key"])
    after = datetime.now(UTC)
    made = Key.from_dict(labelled["api-keys-result"])

    assert "boneio_pat_" not in repr(rotated)
    assert "boneio_pat_" not in repr(made)
    assert rotated.secret == made.secret == "boneio_pat_..."
    assert rotated.expires_at.tzinfo is not None
    assert before <= rotated.created_at <= after
    assert made.created_at == datetime.fromisoformat(labelled["api-keys-result"]["key"]["created_at"])
    assert made.id == "5e0c19a7"


def test_a_key_reads_back_what_it_gives(labelled: dict[str, dict[str, Any]]) -> None:
    made = Key.from_dict(labelled["api-keys-result"])
    naive = Key(id="5e0c19a7", secret="boneio_pat_x", created_at=datetime(2026, 1, 2), expires_at=datetime(2027, 1, 2))

    stored = made.to_dict()

    assert set(stored) == {"id", "secret", "created_at", "expires_at"}
    assert Key.from_dict(stored) == made
    assert datetime.fromisoformat(naive.to_dict()["expires_at"]) == datetime(2027, 1, 2, tzinfo=UTC)
    assert Key.from_dict(naive.to_dict()).created_at == datetime(2026, 1, 2, tzinfo=UTC)


def test_every_platform_of_the_document_has_a_state_shape() -> None:
    text = DOC.read_text(encoding="utf-8")
    platforms = text[text.index("## Platforms") : text.index("## Availability")]
    names = set(re.findall(r"^\| `(\w+)` \|", platforms, re.MULTILINE))

    assert names - {"event", "button"} == set(STATE_SHAPES)
