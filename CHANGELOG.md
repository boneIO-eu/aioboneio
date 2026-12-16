# Changelog

## 0.4.0

- `Hello.accepts`: the client messages the controller takes beyond those of
  every version-1 controller; empty for a controller that sends none.
- `Client.send_areas(names)` tells the controller the client's areas by name,
  for its panel to offer for import. It returns False without sending anything
  to a controller whose `hello.accepts` lacks `client_areas`, because an old
  controller closes the connection on a message it does not know.
- Permissions: `alarm` (arming, disarming and triggering an alarm panel) is
  read too, allowed for a controller that sends no permissions.

## 0.3.0

- Permissions: the controller's `hello` may carry `permissions` (`control`,
  `system`, `areas`, `area_names`, `names`). `Client.permissions` returns them;
  a controller that sends none is read as `control`, `system`, `areas` and
  `area_names` allowed, `names` not. The controller's `permissions` message
  updates them and is told to listeners as `PermissionsChanged`.
- `Client.rename(device_id, name)` renames a device. It raises
  `RenameNotPermitted` without sending anything when `names` is not granted,
  because an old controller closes the connection on a request it does not know.
- `NotPermitted`, a `CommandError`, is raised for the error `not_permitted` of
  any request; `except CommandError` still catches it.

## 0.2.0

- Pairing with a code: `pair_with_code(session, offer, code, *, name)` makes
  the key with the one-time code the controller's panel shows, instead of an
  administrator's password. The code proves the client to the controller and
  the controller to the client: a key is returned only when the controller's
  proof checks, otherwise `PairingError`. `normalize_code` reads a code as a
  person pastes it, `format_code` writes one.
- New errors: `WrongCode`, `NoPairingCode` and `PairingNotSupported` (a
  controller whose application is older than the code).
- `create_key` and the password path are unchanged and still supported.

## 0.1.0

First release. A client for the native API of the boneIO Black controller
(app 1.7 and newer), protocol version 1.

- Pairing with a controller: the comparison code, the administrator's
  password, an API key of the integration kind and the controller's
  certificate authority, pinned for every later connection.
- One connection per controller over a secure WebSocket: the full picture
  after connecting, then changes as they happen. Several controllers can be
  connected in one process.
- Reconnecting with a growing pause, keep-alive, and a new address taken at
  the next attempt.
- Typed models for devices, entities, areas, states and input events
  (`py.typed`, strict typing).
- Commands for every entity kind the controller exposes, with the controller's
  answer or its refusal.
- Areas: moving a device to an area and renaming an area.
- What caused a state change (`StateChanged.cause`) and the sequence number
  that ties an input event to the changes it started (`EventFired.seq`).
- Key rotation before the key expires.
- Errors that tell apart wrong credentials, no connection, a certificate that
  does not match and an unsupported protocol version.
