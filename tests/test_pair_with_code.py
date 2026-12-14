"""Pairing with a code: the vector of the specification, the code's forms, and what each answer stands for."""

import asyncio
import hashlib
import ssl
from dataclasses import replace

import aiohttp
import pytest
from conftest import Authority
from fake import FakeController

import aioboneio.pairing as pairing
from aioboneio import (
    BoneIOError,
    Forbidden,
    Key,
    NoPairingCode,
    PairingError,
    PairingNotSupported,
    PairingOffer,
    RateLimited,
    WrongCode,
    fetch_pairing,
    format_code,
    normalize_code,
    pair_with_code,
)

HOST = "127.0.0.1"
R = bytes.fromhex("0102030405060708090a")
CODE = "HA-04106-1050r-3gg28a"
NONCE = bytes(range(32))
NONCE_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
SECRET = "bk_example_secret"
DER = bytes.fromhex("3003020101")
# trust, CA_DER, answer, proof
VECTORS = [
    ("pinned", DER, "ecYtedkb-yvjAnHvp2NfdkTKhU1texXgHNbjYE9hcmQ", "7sj6zida4zwsZnIl3mWk5viKEEtk69ml6u39-rxjlvg"),
    ("hostname", b"", "L8T0C-7XCWTqPeSNE8EFD0FRZz0sZ3hEp_evbhmcbGc", "r1Q9pH6VNumRLFeGD0pNdXah95GF-e3zpTlMeKUvf9s"),
]


def test_the_code_of_the_vector() -> None:
    assert format_code(R) == "HA-04106-1050r-3gg28a"
    assert normalize_code(CODE) == R


@pytest.mark.parametrize(
    "text",
    [
        "HA-04106-1050r-3gg28a",
        "ha-04106-1050r-3gg28a",
        "HA-04106-1050R-3GG28A",
        "  HA 04106 1050r 3gg28a  ",
        "041061050r3gg28a",
        "04106-1050r-3gg28a",
        "HA041061050r3gg28a",
        "HA-O4lO6-lO5Or-3gg28a",
        "ha-04i06-1050r-3gg28a",
    ],
)
def test_a_code_is_read_in_the_forms_a_person_pastes_it(text: str) -> None:
    assert normalize_code(text) == R


@pytest.mark.parametrize(
    "text",
    [
        "",
        "HA-04106-1050r-3gg28",  # one short
        "HA-04106-1050r-3gg28ab",  # one long
        "HA-04106-1050u-3gg28a",  # u is not in the alphabet
        "HA-04106-1050r-3gg28!",
        "NX2C-GNYZ-NIHU-PP4F",  # the comparison code's shape, with a u
        "KX2C-GNYZ-NIHS-PP4F-ABCD",
    ],
)
def test_what_is_no_code_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        normalize_code(text)


def test_a_comparison_code_without_a_u_reads_as_a_code() -> None:
    # Its alphabet is RFC 4648's, which Crockford's covers but for u: the application compares with offer.code.
    assert len(normalize_code("NX2C-GNYZ-NIHS-PP4F")) == 10


def test_format_round_trips() -> None:
    for r in (bytes(10), b"\xff" * 10, R):
        assert normalize_code(format_code(r)) == r
    with pytest.raises(ValueError):
        format_code(b"short")


@pytest.fixture
def fixed_nonce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pairing.secrets, "token_bytes", lambda n: NONCE)


@pytest.fixture
async def offer(controller: FakeController, session: aiohttp.ClientSession) -> PairingOffer:
    """An offer checked against ``controller`` (over TLS, naming ``ca``), whose controller accepts ``CODE``."""
    controller.pairing_code = R
    async with asyncio.timeout(5):
        return await fetch_pairing(session, HOST, controller.port)


@pytest.fixture
async def controller(
    controller: FakeController,
    ca: Authority,
    make_leaf,
    server_context,  # type: ignore[no-untyped-def]
) -> FakeController:
    await controller.stop()
    await controller.start(tls=server_context(make_leaf(ca.cert, ca.key)), authority=ca.pem)
    return controller


async def test_pairing_makes_a_key(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    async with asyncio.timeout(5):
        key = await pair_with_code(session, offer, "ha-04106-1050r-3gg28a", name="Home Assistant")

    assert isinstance(key, Key)
    assert key.secret in controller.keys
    assert controller.pair_requests[0]["name"] == "Home Assistant"
    assert controller.logins == 0


@pytest.mark.parametrize(("trust", "der", "answer", "proof"), VECTORS)
async def test_the_vector_of_the_specification(
    trust: str,
    der: bytes,
    answer: str,
    proof: str,
    controller: FakeController,
    session: aiohttp.ClientSession,
    offer: PairingOffer,
    fixed_nonce: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fake computes the controller's side from its own pairing answer: make that the vector's authority.
    vector_offer = replace(offer, trust=trust, ca=der or None)  # type: ignore[arg-type]
    controller.pairing = {"trust": trust, "ca": _pem(der) if der else None, "code": None}
    real = controller._api_keys_made

    async def made(name: str, *args: str) -> dict[str, object]:
        return {**await real(name, *args), "secret": SECRET}

    monkeypatch.setattr(controller, "_api_keys_made", made)

    async with asyncio.timeout(5):
        key = await pair_with_code(session, vector_offer, CODE, name="HA")

    body = controller.pair_requests[0]
    assert body["client_nonce"] == NONCE_B64
    assert body["answer"] == answer
    assert key.secret == SECRET
    # The proof the fake answered with was accepted; it is the vector's.
    message = b"controller" + trust.encode() + b"\x00" + der + NONCE + hashlib.sha256(SECRET.encode()).digest()
    assert pairing._b64(pairing._hmac(pairing._hmac(R, b"boneio-pair-v1 key"), message)) == proof


def _pem(der: bytes) -> str:
    return ssl.DER_cert_to_PEM_cert(der)


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, WrongCode),
        (409, NoPairingCode),
        (404, PairingNotSupported),
        (403, Forbidden),
        (500, BoneIOError),
        (422, BoneIOError),
    ],
)
async def test_every_status_is_its_error(
    status: int,
    error: type[BoneIOError],
    controller: FakeController,
    session: aiohttp.ClientSession,
    offer: PairingOffer,
) -> None:
    controller.route_refusals["/api/native/pair"] = (status, {"code": "https_required"}, {})

    with pytest.raises(error) as raised:
        await pair_with_code(session, offer, CODE, name="HA")

    assert type(raised.value) is error


async def test_too_many_attempts_is_rate_limited(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    controller.route_refusals["/api/native/pair"] = (429, {}, {"Retry-After": "7"})

    with pytest.raises(RateLimited) as raised:
        await pair_with_code(session, offer, CODE, name="HA")

    assert raised.value.retry_after == 7


async def test_a_wrong_code_is_refused_by_the_controller(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    with pytest.raises(WrongCode):
        await pair_with_code(session, offer, format_code(bytes(10)), name="HA")

    assert controller.keys.keys() == {"boneio_pat_test_key"}


async def test_no_code_issued_is_no_pairing_code(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    controller.pairing_code = None

    with pytest.raises(NoPairingCode):
        await pair_with_code(session, offer, CODE, name="HA")


async def test_an_authority_swapped_in_the_offer_is_refused_by_the_controller(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer, other_ca: Authority
) -> None:
    # The answer is made for the offer's authority; the controller makes it for its own.
    with pytest.raises(WrongCode):
        await pair_with_code(session, replace(offer, ca=other_ca.der), CODE, name="HA")


async def test_a_wrong_proof_is_no_key(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    controller.bad_proof = True

    with pytest.raises(PairingError):
        await pair_with_code(session, offer, CODE, name="HA")


@pytest.mark.parametrize("answer", [{"key": {}, "secret": "s"}, {"secret": 1, "proof": "p"}])
async def test_an_answer_without_a_proof_is_no_key(
    answer: dict[str, object], controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    controller.route_refusals["/api/native/pair"] = (200, answer, {})

    with pytest.raises(BoneIOError):
        await pair_with_code(session, offer, CODE, name="HA")


async def test_a_bad_code_sends_nothing(
    controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    with pytest.raises(ValueError):
        await pair_with_code(session, offer, "NOT-A-CODE", name="HA")

    assert controller.pair_requests == []


@pytest.mark.parametrize("proof", ["pröof-ünïcode", "not base64!!", "", "A" * 100_000])
async def test_a_proof_that_is_not_base64url_is_no_key(
    proof: str, controller: FakeController, session: aiohttp.ClientSession, offer: PairingOffer
) -> None:
    controller.route_refusals["/api/native/pair"] = (200, {"key": {}, "secret": "s", "proof": proof}, {})

    with pytest.raises(PairingError):
        await pair_with_code(session, offer, CODE, name="HA")
