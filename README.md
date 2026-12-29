# async-imessage

An async Python 3.15+ library for iMessage, with Apple's PQ3 encryption and one-time device sign-up.
Derived from [`imsg`](https://github.com/ehmo/imsg) under its `MIT + NO CLAUDE` license.

> Use a spare Apple ID. Apple blocks accounts that use unofficial clients.

## Sign up (once)

You need two things from Apple hardware:

1. **A push certificate and its key**, PEM or DER, that no running client uses.
2. **A hardware signer** (`SignerCommand` or `SignerServer`). See [docs/protocol.md](docs/protocol.md#hardware-signer).

```python
from pathlib import Path

from pydantic import SecretBytes, SecretStr

from async_imessage.client import open_httpx_client
from async_imessage.configuration import Settings
from async_imessage.registration.command_signer import SignerCommand
from async_imessage.registration.service import RegistrationService


async def ask_code() -> str:
    return input("Two-factor code: ")


async def sign_up() -> None:
    settings = Settings()
    async with open_httpx_client(proxy=settings.proxy) as httpx_client:
        service = RegistrationService(settings, httpx_client=httpx_client, signer=SignerCommand("my-signer"))
        account = await service.sign_up(
            "you@example.com",
            password=SecretStr("your-password"),
            push_certificate=Path("push.pem").read_bytes(),
            push_key=SecretBytes(Path("push-key.pem").read_bytes()),
            handle="you@example.com",
            ask_two_factor_code=ask_code,
        )
    Path("account.json").write_bytes(account.model_dump_json(indent=2).encode())
```

## Send and receive

```python
from pathlib import Path

from async_imessage.client import IMessageClient
from async_imessage.models import AccountState


async def main() -> None:
    account = AccountState.model_validate_json(Path("account.json").read_bytes())
    async with IMessageClient(account) as client:
        await client.send_text("hello", handles=["friend@example.com"])
        async for event in client.receive():
            print(event)
```

## Develop

```bash
uv run python -m unittest discover -s tests
uv run ruff check && uv run ruff format --check
uv run ty check
uv run lint-imports
uv run deptry .
```

## License

`MIT + NO CLAUDE` (MITNC-1.0). See [LICENSE](LICENSE).
