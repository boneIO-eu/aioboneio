"""The protocol document's examples, as fixtures."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

DOC = Path(__file__).parent / "protocol" / "NATIVE_API.md"
_JSON_BLOCK = re.compile(r"^```json\n(.*?)^```", re.MULTILINE | re.DOTALL)
_LABELLED_BLOCK = re.compile(r"^```json ([\w-]+)\n(.*?)^```", re.MULTILINE | re.DOTALL)


def load_examples() -> dict[str, dict[str, Any]]:
    """Every ```json block of the protocol document, keyed by its message ``type``.

    Each block is one complete message; a second example of the same type is
    an error, so the document cannot hold two answers to "what does it look like".
    """
    examples: dict[str, dict[str, Any]] = {}
    for block in _JSON_BLOCK.findall(DOC.read_text(encoding="utf-8")):
        message = json.loads(block)
        kind = message["type"]
        assert kind not in examples, f"two examples of {kind!r}"
        examples[kind] = message
    return examples


def load_labelled() -> dict[str, dict[str, Any]]:
    """Every ```json block of the protocol document with a label after ``json``, keyed by that label.

    These are second examples of a message type, such as the ``result`` of a
    particular request; ``load_examples`` leaves them out.
    """
    examples: dict[str, dict[str, Any]] = {}
    for label, block in _LABELLED_BLOCK.findall(DOC.read_text(encoding="utf-8")):
        assert label not in examples, f"two examples labelled {label!r}"
        examples[label] = json.loads(block)
    return examples


@pytest.fixture
def examples() -> dict[str, dict[str, Any]]:
    return load_examples()


@pytest.fixture
def labelled() -> dict[str, dict[str, Any]]:
    return load_labelled()
