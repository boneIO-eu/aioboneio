"""The protocol document's examples, certificates, a TLS server to test trust with, a fake controller and a client."""

import asyncio
import json
import re
import ssl
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any

import aiohttp
import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aioboneio import Client, Connected, Message, SnapshotLoaded
from aioboneio.connection import Connection

if TYPE_CHECKING:
    from fake import FakeController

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


type MakeCa = Callable[[str], tuple[x509.Certificate, ec.EllipticCurvePrivateKey]]
type MakeLeaf = Callable[..., tuple[bytes, bytes]]
type ServerContext = Callable[[tuple[bytes, bytes]], ssl.SSLContext]
type TlsSite = Callable[[ssl.SSLContext], Awaitable[int]]


@dataclass(frozen=True)
class Authority:
    """A certificate authority with its key, and its certificate as DER and as PEM text."""

    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    der: bytes
    pem: str


def _certificate(
    subject: x509.Name,
    issuer: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    signing_key: ec.EllipticCurvePrivateKey,
    extensions: list[tuple[x509.ExtensionType, bool]],
) -> x509.Certificate:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(signing_key, hashes.SHA256())


@pytest.fixture(scope="session")
def make_ca() -> MakeCa:
    """``make_ca(name)`` is a new self-signed certificate authority named ``name`` and its key.

    It and its leaves carry the extensions the strict check of ``ssl.create_default_context`` wants.
    """

    def make(name: str) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert = _certificate(
            subject,
            subject,
            key.public_key(),
            key,
            [
                (x509.BasicConstraints(ca=True, path_length=None), True),
                (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
                (
                    x509.KeyUsage(
                        digital_signature=False,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    True,
                ),
            ],
        )
        return cert, key

    return make


@pytest.fixture(scope="session")
def make_leaf() -> MakeLeaf:
    """``make_leaf(ca, ca_key, ip)`` is a server certificate signed by ``ca`` and its key, both PEM.

    The certificate names the IP address ``ip`` and the DNS name ``localhost``, and no other.
    """

    def make(ca: x509.Certificate, ca_key: ec.EllipticCurvePrivateKey, ip: str = "127.0.0.1") -> tuple[bytes, bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        names = x509.SubjectAlternativeName([x509.IPAddress(ip_address(ip)), x509.DNSName("localhost")])
        cert = _certificate(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]),
            ca.subject,
            key.public_key(),
            ca_key,
            [
                (x509.BasicConstraints(ca=False, path_length=None), True),
                (names, False),
                (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False),
            ],
        )
        key_pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        return cert.public_bytes(serialization.Encoding.PEM), key_pem

    return make


@pytest.fixture(scope="session")
def server_context() -> ServerContext:
    """``server_context(leaf)`` is a server TLS context serving ``leaf``, a pair from ``make_leaf``."""

    def make(leaf: tuple[bytes, bytes]) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as directory:
            cert_file, key_file = Path(directory) / "cert.pem", Path(directory) / "key.pem"
            cert_file.write_bytes(leaf[0])
            key_file.write_bytes(leaf[1])
            context.load_cert_chain(cert_file, key_file)
        return context

    return make


def _authority(make_ca: MakeCa, name: str) -> Authority:
    cert, key = make_ca(name)
    der = cert.public_bytes(serialization.Encoding.DER)
    return Authority(cert, key, der, cert.public_bytes(serialization.Encoding.PEM).decode())


@pytest.fixture(scope="session")
def ca(make_ca: MakeCa) -> Authority:
    return _authority(make_ca, "boneIO Black test root")


@pytest.fixture(scope="session")
def other_ca(make_ca: MakeCa) -> Authority:
    return _authority(make_ca, "Other test root")


@pytest.fixture
async def tls_site() -> AsyncIterator[TlsSite]:
    """``await tls_site(context)`` serves ``GET /`` over TLS with ``context`` on 127.0.0.1 and gives the port."""
    runners: list[web.AppRunner] = []

    async def hello(request: web.Request) -> web.Response:
        return web.Response(text="boneIO Black")

    async def start(context: ssl.SSLContext) -> int:
        app = web.Application()
        app.router.add_get("/", hello)
        runner = web.AppRunner(app, shutdown_timeout=0)
        await runner.setup()
        runners.append(runner)
        await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
        port: int = runner.addresses[0][1]
        return port

    yield start
    for runner in runners:
        await runner.cleanup()


@pytest.fixture
async def controller() -> AsyncIterator["FakeController"]:
    """A fake controller listening on 127.0.0.1 over plain WebSocket; ``controller.port`` is its port."""
    from fake import FakeController  # fake imports this module, so not at the top

    fake = FakeController()
    await fake.start()
    yield fake
    await fake.stop()


@pytest.fixture
async def session() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


def url(controller: "FakeController", scheme: str = "ws") -> str:
    return f"{scheme}://127.0.0.1:{controller.port}/api/native/ws"


@pytest.fixture
async def connection(controller: "FakeController", session: aiohttp.ClientSession) -> AsyncIterator[Connection]:
    """A connection to ``controller`` opened with its key, closed after the test."""
    from fake import KEY

    connection = await Connection.open(session, url(controller), KEY, None)
    yield connection
    await connection.close()


class Heard:
    """A listener that keeps every event and lets a test wait for the next one."""

    def __init__(self) -> None:
        self.events: list[Message] = []
        self._queue: asyncio.Queue[Message] = asyncio.Queue()

    def __call__(self, event: Message) -> None:
        self.events.append(event)
        self._queue.put_nowait(event)

    async def next(self) -> Message:
        async with asyncio.timeout(5):
            return await self._queue.get()

    async def until(self, kind: type[Message]) -> Message:
        while not isinstance(event := await self.next(), kind):
            pass
        return event


def make_client(controller: "FakeController", session: aiohttp.ClientSession, **options: Any) -> Client:
    from fake import KEY

    return Client(session, "127.0.0.1", KEY, tls=None, port=controller.port, **options)


@pytest.fixture
async def client(controller: "FakeController", session: aiohttp.ClientSession) -> AsyncIterator[Client]:
    client = make_client(controller, session)
    yield client
    await client.stop()


@pytest.fixture
async def heard(client: Client) -> Heard:
    """A listener of ``client``, which is started with it; the start's two events are taken already."""
    heard = Heard()
    client.listen(heard)
    await client.start()
    assert [type(await heard.next()) for _ in range(2)] == [Connected, SnapshotLoaded]
    heard.events.clear()
    return heard


def client_side_tasks() -> int:
    """The running tasks but those of the fake controller's HTTP server."""
    return sum(
        not getattr(task.get_coro(), "__qualname__", "").startswith("RequestHandler.") for task in asyncio.all_tasks()
    )
