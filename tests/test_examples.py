"""The examples, run as a person runs them, against the fake controller."""

import asyncio
import os
import signal
import ssl
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import Authority, MakeLeaf, ServerContext
from fake import KEY, PASSWORD, FakeController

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


async def test_pair_with_yes_saves_the_authority_and_makes_a_key(
    controller: FakeController, ca: Authority, make_leaf: MakeLeaf, server_context: ServerContext, tmp_path: Path
) -> None:
    await controller.stop()
    await controller.start(tls=server_context(make_leaf(ca.cert, ca.key)), authority=ca.pem)

    async with example(
        "pair.py",
        *("127.0.0.1", "--port", str(controller.port), "--ca-out", str(tmp_path / "root.crt")),
        stdin=asyncio.subprocess.PIPE,
        # No terminal: getpass reads the password from stdin.
        start_new_session=True,
    ) as process:
        async with asyncio.timeout(10):
            shown, errors = await process.communicate(f"yes\nadmin\n{PASSWORD}\n".encode())

    output = (shown + errors).decode()
    assert process.returncode == 0, output
    assert controller.logins == 1
    assert ssl.PEM_cert_to_DER_cert((tmp_path / "root.crt").read_text()) == ca.der
    assert PASSWORD not in output
    (secret,) = set(controller.keys) - {KEY}
    assert output.count(secret) == 1


async def test_pair_makes_no_key_when_the_authority_cannot_be_saved(
    controller: FakeController, ca: Authority, make_leaf: MakeLeaf, server_context: ServerContext, tmp_path: Path
) -> None:
    await controller.stop()
    await controller.start(tls=server_context(make_leaf(ca.cert, ca.key)), authority=ca.pem)

    async with example(
        "pair.py",
        *("127.0.0.1", "--port", str(controller.port), "--ca-out", str(tmp_path / "missing" / "root.crt")),
        stdin=asyncio.subprocess.PIPE,
        start_new_session=True,
    ) as process:
        async with asyncio.timeout(10):
            shown, errors = await process.communicate(f"yes\nadmin\n{PASSWORD}\n".encode())

    output = (shown + errors).decode()
    assert process.returncode not in (0, None)
    assert controller.logins == 0
    assert "Traceback" not in output
    assert PASSWORD not in output


@pytest.mark.parametrize(
    ("given", "says"),
    [
        (["ws://127.0.0.1:8443", KEY], "give the name of an environment variable that holds the key, not the key"),
        (["ws://127.0.0.1:99999", "BONEIO_KEY"], "give ws://HOST:PORT or wss://HOST:PORT"),
        (["ws://[::1:8443", "BONEIO_KEY"], "give ws://HOST:PORT or wss://HOST:PORT"),
        (["wss://127.0.0.1:8443", "BONEIO_KEY", "{tmp}/missing.crt"], "missing.crt"),
        (["wss://127.0.0.1:8443", "BONEIO_KEY", "{tmp}/not-a.crt"], "not-a.crt"),
        (["ws://192.0.2.50:8443", "BONEIO_KEY"], "needs a TLS context"),
        (["ws://a b:8443", "BONEIO_KEY"], "not an address"),
    ],
    ids=["key for a variable", "bad port", "bad address", "missing authority", "not an authority", "plain", "bad host"],
)
async def test_watch_refuses_what_it_cannot_use_plainly(given: list[str], says: str, tmp_path: Path) -> None:
    (tmp_path / "not-a.crt").write_text("not a certificate")

    async with example(
        "watch.py",
        "--controller",
        *(argument.format(tmp=tmp_path) for argument in given),
        env={**{name: value for name, value in os.environ.items() if name != KEY}, "BONEIO_KEY": KEY},
    ) as process:
        async with asyncio.timeout(10):
            shown, errors = await process.communicate()

    output = (shown + errors).decode()
    assert process.returncode == 2, output
    assert says in errors.decode()
    assert "Traceback" not in output
    assert KEY not in output
