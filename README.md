# aioboneio

aioboneio is an asyncio client for the native API of boneIO Black controllers.
It pairs with a controller over a checked TLS connection, keeps a WebSocket open to follow the state of its entities, and sends commands to them.
It is built on aiohttp and has no other runtime dependency.

## Requirements

- Python 3.13 or newer, and aiohttp 3.14.3 or newer.
- A controller running the boneIO Black application 1.7 or newer, with the native API turned on in its configuration
  (it comes on at the next restart):

  ```yaml
  native_api:
    enabled: true
  ```

- The controller reached over its own HTTPS port, 8443 unless its owner changed it, by its IP address or `.local` name.
  A host that is an IPv6 literal may be written with or without brackets, `"[2001:db8::50]"` or `"2001:db8::50"`.

```sh
pip install aioboneio
```

## Pairing

Pairing makes the library trust the controller's certificate, then makes a key with an administrator's user name and
password. No password and no key is sent to the controller before its certificate has been checked; `create_key` and
`exchange_key` send only to the address the offer was checked at, `offer.host` and `offer.port`.

```python
import getpass

import aiohttp

from aioboneio import Key, PairingOffer, create_key, fetch_pairing


async def pair(session: aiohttp.ClientSession, host: str) -> tuple[PairingOffer, Key] | None:
    offer = await fetch_pairing(session, host)
    if offer.code is not None and input(f"Is the panel's code {offer.code}? ") != "yes":
        return None  # someone may be in the middle: send nothing
    username, password = input("User name: "), getpass.getpass()
    key = await create_key(session, offer, username, password, name="My application")
    return offer, key
```

With `trust == "pinned"` the controller vouches for itself with its own certificate authority, and `offer.code` is
a code for a person to compare with the one the controller's panel shows under Settings → Home Assistant. The library
cannot make that comparison for them: show the code, and ask for the password only once the person said it is the
same. With `trust == "hostname"` the controller serves a certificate its owner installed, it is checked against the
system's authorities, and there is no code.

### Pairing with a code

Instead of a password, the person can paste the one-time pairing code the controller's panel shows under
Settings → Home Assistant (`HA-xxxxx-xxxxx-xxxxxx`, valid for 10 minutes). Case, spaces, dashes and the `HA-` prefix
are ignored.

```python
from aioboneio import Key, NoPairingCode, WrongCode, fetch_pairing, pair_with_code


async def pair_with(session: aiohttp.ClientSession, host: str, code: str) -> Key:
    offer = await fetch_pairing(session, host)
    # ValueError when `code` is not a pairing code (nothing was sent); WrongCode, NoPairingCode, RateLimited,
    # PairingNotSupported (an older controller) or PairingError when the controller's proof does not check.
    return await pair_with_code(session, offer, code, name="My application")
```

The code is never sent: both sides prove they know it over the authority the offer was checked against, so a key is
returned only by the controller the person got the code from. The password path above (`create_key`) is still
supported. A code is not the comparison code of `offer.code`; compare what was pasted with `offer.code` to tell them
apart before pairing.

Keep `offer.ca` (the authority's DER, `None` with `hostname` trust) and the key: `key.to_dict()` gives what
`Key.from_dict()` reads back, the secret included (see Keeping the key). `key.secret` is given this once; the
controller keeps no copy it could show again. To use a key someone pasted instead of a password,
`exchange_key(session, offer, pasted)` checks it by connecting with `offer.tls` and returns the controller's
`Hello` and a renewed key to keep in its place.

When pairing again while the application still holds an authority, compare `offer.ca` with the one it holds. When
they differ, show the person both codes, the old one (`comparison_code(stored)`) and the new one (`offer.code`), and go
on only once they said the new one is the panel's: the controller made a new authority, or something else answers at
its address.

## Connecting

```python
import asyncio

import aiohttp

from aioboneio import Client, Key, Message, StateChanged, pinned_context


async def run(host: str, ca: bytes, key: Key) -> None:
    async with aiohttp.ClientSession() as session:
        # store_key is under Keeping the key, below.
        client = Client(session, host, key, tls=pinned_context(ca), on_new_key=store_key)

        def on_message(message: Message) -> None:
            if isinstance(message, StateChanged):
                print(message.entity.id, message.entity.state)

        client.listen(on_message)
        await client.start()  # connected, and every area, device and entity loaded
        try:
            print(f"{len(client.entities)} entities")
            await client.command("boneio_blk_test01_outputout1", "toggle")
            await asyncio.Event().wait()
        finally:
            await client.stop()
```

`tls` is `pinned_context(offer.ca)` with `pinned` trust, and `ssl.create_default_context()` with `hostname` trust, built
off the event loop since it reads files (right after pairing, `offer.tls` is either). `tls=None` makes the client
speak plain `ws://`, for a test server on the loopback only: for any other host the client raises `ValueError`. Pass
`entity_ids` to have the controller stream only those entities; `client.entities` is the picture either way.

`client.areas`, `client.devices` and `client.entities` are live read-only views: keep them, they stay current.
`client.hello` says who the controller is. `Entity.commands` lists what an entity obeys, and the protocol document
lists each command's arguments. `command()` returns once the controller passed the command on; its effect comes later
as a `StateChanged`.

Listeners are called synchronously from the client's task, in the order they were added; a slow listener delays the
next message, so hand long work to a task of your own. `listen()` returns a function that removes the listener. The
messages are:

| Message | |
|---|---|
| `Connected(hello)` | a connection is open; the picture follows |
| `SnapshotLoaded()` | every area, device and entity is loaded, replacing what was there |
| `ControllerReady()` | the controller finished starting; until then entities may still be added |
| `StateChanged(entity, cause)` | an entity's `state` or `available` changed |
| `EventFired(entity_id, event_type, attributes, seq)` | an `event` entity fired |
| `EntityAdded`, `EntityUpdated`, `EntityRemoved`, `DeviceUpdated`, `AreasChanged` | the picture changed |
| `Disconnected(error, retrying)` | the connection is gone |

A newer controller says what started a state change: `StateChanged.cause` is a `Cause(kind, seq, id, name, event_type)`
(`kind` is for example `input`, `api`, `panel`, `schedule`; a kind this library does not know passes through). An
input event carries the same `seq` as the states it caused, and `EventFired.seq` is that number. Against a controller
that sends neither, both are `None`.

`start()` raises when its first connection fails, and leaves the client stopped. After that the client connects
again by itself. `Disconnected(retrying=True)` means it is reconnecting, and `areas`, `devices` and `entities` are
kept meanwhile; the next snapshot replaces them. `Disconnected(retrying=False)` with an error means it has stopped
trying, and what to do depends on the error (the table below): pair again for `InvalidAuth`, upgrade for
`UnsupportedVersion`. Then `set_key()`, `set_address()` or `start()` bring it back.

## Errors

Every error a controller or the network can cause is a `BoneIOError`, and none ever carries a password, a token or a
key's secret. Wrong arguments are `ValueError`: a host or port that is not one, or `tls=None` for a controller.

A started client tells a lost connection as `Disconnected(error, retrying)`. The last column says whether it then
tries again by itself or stops; a dash marks an error only pairing or a request raises.

| Error | Means | What to do | A started client |
|---|---|---|---|
| `CannotConnect` | the controller could not be reached, or did not answer in time | try again later | retries |
| `RateLimited` | too many attempts; `retry_after` is the wait in seconds, when given | wait, then try again | retries after `retry_after`, an hour at most |
| `NotReady` | the controller has no certificate authority yet, just after its first start | ask again in a minute | — |
| `NotEnabled` | the native API is turned off | turn on `native_api` and restart the controller | — |
| `Forbidden` | the controller refused; `code` is its reason, when it gave one | show the code; in pairing, `https_required` means use the HTTPS port | retries now and then: the native API was turned off on the controller |
| `InvalidAuth` | the key, or the user name or password, was refused | pair again, or ask for the password again | stops |
| `CertificateError` | the certificate does not check: the controller's clock is not set yet after a power cut, it made a new authority, or it is not the controller | send nothing; if it lasts, pair again and compare the old code (`comparison_code(ca)`) with the new one | retries now and then, sending no key |
| `PairingError` | the pairing answer cannot be trusted | stop; do not trust this controller | — |
| `UnsupportedVersion` | the controller does not serve this client's protocol version | upgrade this library or the controller | stops |
| `ProtocolError` | the controller sent something that cannot be read | try again | retries |
| `CommandError` | the controller refused a request; `code` says why, such as `unknown_entity` | show the code | — |
| `NotConnected` | there is no open connection for the request, or the connection closed | wait for `SnapshotLoaded`, then send again | retries |

## Keeping the key

A key made in pairing lasts a year. Given a `Key` and `on_new_key`, the client renews it on the open connection once
fewer than 30 days, or a third of its lifetime if that is shorter, are left. It checks after every snapshot and once
a day. The order is: the client asks for a new key, awaits `on_new_key(key)`, and uses the new key only after that
call returned normally. If it raises, the old key stays in use and the client tries again at the next check. The old
key keeps working until the new one is first used.

`on_new_key` must store the key durably and return, or leave its store untouched and raise: once the client connects
with the new key, the old one is refused. Once it returned, the client uses the new key even if `set_key()` was called
while it ran. A `stop()` while it still awaits cancels it, so `CancelledError` is raised inside the callback and the
old key stays; if it returned before that cancellation reached it, the stopped client keeps the new key for its next
`start()`. It must not call `client.stop()` itself, since that cancels the renewal running `on_new_key`; schedule the
stop instead. And it must let cancellation through.

`key.to_dict()` holds the secret: keep it where the key itself would be kept, as below.

```python
import asyncio
import json
import os
from pathlib import Path

from aioboneio import Key

KEY_FILE = Path("boneio-key.json")


def write_key(key: Key) -> None:
    temporary = KEY_FILE.with_suffix(".tmp")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        json.dump(key.to_dict(), file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, KEY_FILE)


async def store_key(key: Key) -> None:
    await asyncio.to_thread(write_key, key)


def load_key() -> Key:
    return Key.from_dict(json.loads(KEY_FILE.read_text()))
```

A key given as a bare secret string, or without `on_new_key`, is never renewed by the client. `client.rotate_key()`
called by the application returns the new key and does not start using it; `client.set_key(key)` does, and connects
again with it at once. Renewal is judged on the client's clock, and a `Key`'s times without a time zone are read as
UTC.

## Changing the address

When the controller's address changes, `client.set_address(host)` (or `set_address(host, port)`) makes the client
connect there from now on, at once if it is running. With `pinned` trust connect by the IP address or `.local` name,
not by the controller's cloud name, which is served with another certificate.

## Protocol

The [native API protocol document](https://github.com/boneIO-eu/aioboneio/blob/main/tests/protocol/NATIVE_API.md)
describes every message, platform, command and error code this library speaks, protocol version 1.

## Licence

Apache-2.0
