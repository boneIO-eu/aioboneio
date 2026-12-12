"""Pair with a boneIO Black controller: check its certificate authority, then make a key with a password.

    python examples/pair.py 192.168.1.50 --name "My script" --ca-out root.crt

Nothing is sent before you typed yes, after comparing the code shown with the
one under Settings → Home Assistant in the controller's panel. The key's secret
is printed once; examples/watch.py takes it from an environment variable.
"""

import argparse
import asyncio
import getpass
import logging
import ssl
import sys
from pathlib import Path

import aiohttp

from aioboneio import BoneIOError, create_key, fetch_pairing


async def pair(host: str, port: int, name: str, ca_out: Path) -> None:
    async with aiohttp.ClientSession() as session:
        offer = await fetch_pairing(session, host, port)
        if offer.code is not None:
            print(f"Code: {offer.code}")
            print("Compare it with the code under Settings → Home Assistant in the controller's panel.")
        else:
            print("The controller's certificate was checked against the system's authorities.")
        if input("Type yes to go on: ") != "yes":
            sys.exit(1)
        username = input("User name: ")
        password = getpass.getpass()
        key = await create_key(session, host, port, offer, username, password, name=name)
    if offer.ca is not None:
        ca_out.write_text(ssl.DER_cert_to_PEM_cert(offer.ca))
        print(f"Certificate authority saved to {ca_out}")
    print(f"Key {key.id}, valid until {key.expires_at:%Y-%m-%d}")
    print(f"Secret, shown this once: {key.secret}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Pair with a boneIO Black controller and make a key.")
    parser.add_argument("host", help="the controller's IP address or .local name")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--name", default="aioboneio", help="the key's name, as the panel lists it")
    parser.add_argument("--ca-out", type=Path, default=Path("root.crt"), help="where to save the authority")
    args = parser.parse_args()
    logging.basicConfig()
    try:
        asyncio.run(pair(args.host, args.port, args.name, args.ca_out))
    except BoneIOError as err:
        sys.exit(f"Pairing failed: {err!r}")


if __name__ == "__main__":
    main()
