import hashlib
from collections.abc import Callable
from typing import Any

import aiohttp
import pytest
from conftest import Authority, MakeLeaf, ServerContext, TlsSite

from aioboneio import PairingError, authority, comparison_code, pinned_context


def test_the_documents_code_vector(labelled: dict[str, dict[str, Any]]) -> None:
    der = authority(labelled["pairing"]["ca"])

    assert hashlib.sha256(der).hexdigest() == labelled["comparison-code"]["sha256"]
    assert comparison_code(der) == labelled["comparison-code"]["code"] == labelled["pairing"]["code"]


def test_two_authorities_are_refused(labelled: dict[str, dict[str, Any]]) -> None:
    with pytest.raises(PairingError):
        authority(labelled["pairing-two-authorities"]["ca"])


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda pem, leaf: None, "not a string"),
        (lambda pem, leaf: "", "not exactly one PEM certificate"),
        (lambda pem, leaf: "subject=boneIO Black\n" + pem, "not exactly one PEM certificate"),
        (lambda pem, leaf: leaf, "not exactly one certificate authority"),
        (lambda pem, leaf: pem.replace("MIIB", "MIB", 1), "not base64"),
    ],
    ids=["none", "empty", "text before the certificate", "end-entity certificate", "damaged base64"],
)
def test_what_is_not_one_authority_is_refused(
    make: Callable[[str, str], object],
    reason: str,
    labelled: dict[str, dict[str, Any]],
    ca: Authority,
    make_leaf: MakeLeaf,
) -> None:
    leaf_pem, _ = make_leaf(ca.cert, ca.key)

    with pytest.raises(PairingError, match=reason) as refused:
        authority(make(labelled["pairing"]["ca"], leaf_pem.decode()))

    assert "MII" not in str(refused.value)


async def test_a_pinned_context_accepts_its_authoritys_server_and_no_other(
    ca: Authority,
    other_ca: Authority,
    make_leaf: MakeLeaf,
    server_context: ServerContext,
    tls_site: TlsSite,
) -> None:
    port = await tls_site(server_context(make_leaf(ca.cert, ca.key)))
    url = f"https://127.0.0.1:{port}/"

    async with aiohttp.ClientSession() as session:
        async with session.get(url, ssl=pinned_context(ca.der)) as response:
            assert await response.text() == "boneIO Black"
        async with session.get(url, ssl=pinned_context(ca.der), server_hostname="controller.invalid") as response:
            assert await response.text() == "boneIO Black"
        with pytest.raises(aiohttp.ClientConnectorCertificateError):
            async with session.get(url, ssl=pinned_context(other_ca.der)):
                pass
