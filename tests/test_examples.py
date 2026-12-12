"""The examples, run as a person runs them, against the fake controller."""

import asyncio
import os
import signal
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import Authority, MakeLeaf, ServerContext
from fake import KEY, FakeController

from aioboneio import comparison_code

EXAMPLES = Path(__file__).parent.parent / "examples"
SECOND_KEY = "boneio_pat_second_test_key"


@asynccontextmanager
async def example(name: str, *args: str, **options: Any) -> AsyncIterator[asyncio.subprocess.Process]:
    """The example ``name`` running with ``args``; killed on the way out if it has not ended by then."""
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        str(EXAMPLES / name),
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **options,
    )
    try:
        yield process
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()


@pytest.fixture
async def second() -> AsyncIterator[FakeController]:
    """A second fake controller, with its own serial and key."""
    fake = FakeController()
    fake.hello = {**fake.hello, "serial": "blk_w2"}
    fake.keys = {SECOND_KEY: datetime.now(UTC) + timedelta(days=365)}
    await fake.start()
    yield fake
    await fake.stop()


async def test_watch_prints_every_controller_and_no_key(controller: FakeController, second: FakeController) -> None:
    controller.hello = {**controller.hello, "serial": "blk_w1"}
    serials = ("blk_w1", "blk_w2")
    lines: list[str] = []

    async with example(
        "watch.py",
        *("--controller", f"ws://127.0.0.1:{controller.port}", "KEY_ONE"),
        *("--controller", f"ws://127.0.0.1:{second.port}", "KEY_TWO"),
        env={**os.environ, "KEY_ONE": KEY, "KEY_TWO": SECOND_KEY, "PYTHONUNBUFFERED": "1"},
    ) as process:
        assert process.stdout is not None
        async with asyncio.timeout(10):
            while not all(f"{serial}: SnapshotLoaded()" in lines for serial in serials):
                line = await process.stdout.readline()
                assert line, "watch.py ended before both controllers were loaded"
                lines.append(line.decode().rstrip("\n"))
            process.send_signal(signal.SIGINT)
            rest, errors = await process.communicate()

    output = "\n".join(lines) + rest.decode() + errors.decode()
    assert process.returncode == 0, output
    for serial in serials:
        assert f"{serial}: Disconnected(error=None, retrying=False)" in rest.decode().splitlines()
    assert KEY not in output
    assert SECOND_KEY not in output


async def test_pair_without_yes_sends_no_password(
    controller: FakeController, ca: Authority, make_leaf: MakeLeaf, server_context: ServerContext, tmp_path: Path
) -> None:
    await controller.stop()
    await controller.start(tls=server_context(make_leaf(ca.cert, ca.key)), authority=ca.pem)

    async with example(
        "pair.py",
        *("127.0.0.1", "--port", str(controller.port), "--ca-out", str(tmp_path / "root.crt")),
        stdin=asyncio.subprocess.PIPE,
    ) as process:
        async with asyncio.timeout(10):
            shown, errors = await process.communicate(b"no\n")

    assert process.returncode == 1
    assert errors == b""
    assert comparison_code(ca.der) in shown.decode()
    assert controller.logins == 0
    assert not (tmp_path / "root.crt").exists()
