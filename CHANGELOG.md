# Changelog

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
