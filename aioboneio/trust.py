"""Trust in a controller's own certificate authority: taking it out of a pairing answer, its code, its TLS context."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import ssl

from .errors import PairingError

#: One PEM certificate and nothing else: its base64 body is group 1.
_PEM_CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----")


def authority(ca: object) -> bytes:
    """The DER of the one certificate authority a pairing answer's ``ca`` holds.

    ``ca`` is exactly one PEM certificate, with nothing but white space around
    it, of a certificate that may sign others. A TLS context trusts every
    certificate it is given while the code names one, so a second one would
    be trusted without the person ever comparing it.

    Raises:
        PairingError: For anything else; its message never holds the certificate.
    """
    if not isinstance(ca, str):
        raise PairingError("ca is not a string")
    match = _PEM_CERTIFICATE.fullmatch(ca.strip())
    if match is None:
        raise PairingError("ca is not exactly one PEM certificate")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except binascii.Error:
        raise PairingError("ca is not base64") from None
    store = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        store.load_verify_locations(cadata=der)
    except (ssl.SSLError, ValueError) as err:
        raise PairingError(f"ca does not load: {err}") from None
    stats = store.cert_store_stats()
    if stats["x509"] != 1 or stats["x509_ca"] != 1:
        raise PairingError("ca is not exactly one certificate authority")
    return der


def comparison_code(der: bytes) -> str:
    """The code of a certificate authority: the first 80 bits of its SHA-256 fingerprint, in base32."""
    code = base64.b32encode(hashlib.sha256(der).digest()[:10]).decode()
    return "-".join(code[i : i + 4] for i in range(0, len(code), 4))


def pinned_context(der: bytes) -> ssl.SSLContext:
    """A client TLS context that trusts the authority ``der`` and no other, and does not check the host name.

    It loads nothing from the system, so building it does no file I/O.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=der)
    return context
