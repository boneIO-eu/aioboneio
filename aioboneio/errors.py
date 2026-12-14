"""Exceptions of the client; none of them ever carries a password, a token or a key's secret."""

from __future__ import annotations


class BoneIOError(Exception):
    """Base of every error this library raises."""


class CannotConnect(BoneIOError):
    """The controller could not be reached or could not serve the request right now."""


class CertificateError(BoneIOError):
    """The controller's certificate does not check against the trusted authority."""


class InvalidAuth(BoneIOError):
    """The key or the sign-in was refused."""


class Forbidden(BoneIOError):
    """The controller refused the request (HTTP 403); ``code`` is its reason, when it gave one."""

    def __init__(self, code: str | None = None) -> None:
        self.code = code
        super().__init__(f"forbidden: {code}" if code else "forbidden")


class RateLimited(BoneIOError):
    """Too many attempts (HTTP 429); ``retry_after`` is the wait in seconds, when the controller gave one."""

    def __init__(self, retry_after: float | None = None) -> None:
        self.retry_after = retry_after
        super().__init__(f"rate limited, retry after {retry_after:g} s" if retry_after is not None else "rate limited")


class UnsupportedVersion(BoneIOError):
    """The controller does not serve the protocol version this client speaks."""

    def __init__(self, version: int | None, min_version: int | None) -> None:
        self.version = version
        self.min_version = min_version
        if version is None or min_version is None:
            message = "the controller does not serve this client's protocol version"
        else:
            message = f"the controller serves protocol versions {min_version} to {version}, not this client's"
        super().__init__(message)


class ProtocolError(BoneIOError):
    """The controller sent something that cannot be read."""


class PairingError(BoneIOError):
    """The pairing answer cannot be trusted."""


class WrongCode(BoneIOError):
    """The controller refused the pairing code (HTTP 401)."""


class NoPairingCode(BoneIOError):
    """The controller has no pairing code issued, or it has expired (HTTP 409)."""


class PairingNotSupported(BoneIOError):
    """The controller does not pair with a code (HTTP 404); its application is older than that."""


class NotEnabled(BoneIOError):
    """The native API is turned off on the controller."""


class NotReady(BoneIOError):
    """The controller has no certificate authority yet; ask again in a minute."""


class CommandError(BoneIOError):
    """The controller answered a request with ``ok: false``; ``code`` is its error code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"command failed: {code}")


class NotPermitted(CommandError):
    """The controller refused a request because this client's permissions do not cover it (``not_permitted``)."""

    def __init__(self) -> None:
        super().__init__("not_permitted")


class RenameNotPermitted(BoneIOError):
    """``rename`` was not sent: the controller did not grant ``names``, or is too old to know the request."""


class NotConnected(BoneIOError):
    """There is no connection, or it closed; ``code`` is the WebSocket close code, when there was one."""

    def __init__(self, code: int | None = None) -> None:
        self.code = code
        super().__init__(f"connection closed with code {code}" if code is not None else "not connected")
