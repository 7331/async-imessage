from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from async_imessage.client import IMessageClient
from tests.stand_in_apple import StandInApple, create_account


@pytest.fixture
def anyio_backend() -> tuple[str, dict[str, bool]]:
    return "asyncio", {"use_uvloop": True}


@pytest.fixture
async def apple() -> AsyncIterator[StandInApple]:
    async with StandInApple() as apple:
        yield apple


@pytest.fixture
async def alice(apple: StandInApple, tmp_path: Path) -> AsyncIterator[IMessageClient]:
    settings = create_account(apple, directory=tmp_path / "alice", handle="mailto:alice@example.com")
    async with IMessageClient(settings, open_courier=apple.open_courier) as client:
        yield client


@pytest.fixture
async def bob(apple: StandInApple, tmp_path: Path) -> AsyncIterator[IMessageClient]:
    settings = create_account(apple, directory=tmp_path / "bob", handle="tel:+15550100002")
    async with IMessageClient(settings, open_courier=apple.open_courier) as client:
        yield client
