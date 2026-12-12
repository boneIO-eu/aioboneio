from typing import Any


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
