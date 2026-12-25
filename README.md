# async-imessage

An async Python client for iMessage, with Apple's PQ3 encryption and a sign-up of its own.
Derived from [`imsg`](https://github.com/ehmo/imsg) under its `MIT + NO CLAUDE` license.

It sends and receives texts, to one person or several, with delivered and read receipts. It writes only to devices that
support PQ3, and raises `UnsupportedDeviceError` for any other. It has no attachments, reactions, edits, typing, group
names or iCloud history.

> Use a spare Apple ID. Apple blocks accounts that use unofficial clients.

## Sign up

You need two things that only Apple hardware gives you:

1. **A push certificate and its key**, PEM or DER, that no running client uses.
2. **A hardware signer**, as a command in `ASYNC_IMESSAGE_SIGNER_COMMAND` or as a server in `ASYNC_IMESSAGE_SIGNER_URL`,
   with an optional `ASYNC_IMESSAGE_SIGNER_TOKEN`. [docs/protocol.md](docs/protocol.md#hardware-signer) says what it
   must answer.

```bash
uv run python -m scripts.sign_up \
  --email you@example.com \
  --handle you@example.com \
  --push-certificate push.pem \
  --push-key push-key.pem
```

It asks for the password and the two-factor code, and fills `~/.local/share/async-imessage`. Run it again and the device
keeps its keys.

## Use

```python
import asyncio

from async_imessage.client import IMessageClient
from async_imessage.configuration import Settings


async def main() -> None:
    async with IMessageClient(Settings()) as client:
        await client.send_text("hello", handles=["friend@example.com"])
        async for event in client.receive_events():
            print(event)


asyncio.run(main())
```

Delivered receipts go out by themselves. `client.send_receipt` tells a sender you read their message.

`ASYNC_IMESSAGE_STATE_DIRECTORY` names another folder. `ASYNC_IMESSAGE_PROXY` sends everything through an HTTP or HTTPS
proxy, such as `http://user:password@host:port`.

## Develop

```bash
uv run pytest
uv run ruff check && uv run ruff format --check
uv run ty check
```

No test talks to Apple.

## License

`MIT + NO CLAUDE` (MITNC-1.0). See [LICENSE](LICENSE).
