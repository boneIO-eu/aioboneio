# aioboneio

aioboneio is an asyncio client for the native API of boneIO Black controllers.
It pairs with a controller over a checked TLS connection, keeps a WebSocket open to follow the state of its entities, and sends commands to them.
It is built on aiohttp and has no other runtime dependency.
