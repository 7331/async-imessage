import asyncio
from pathlib import Path

import pytest

from async_imessage.client import IMessageClient
from async_imessage.courier.messages import normalize_handle
from async_imessage.enums import ReceiptKind, UnsupportedReason
from async_imessage.errors import ProtocolError, UnsupportedDeviceError
from async_imessage.models import ReceiptEvent, ReceivedEvent, TextMessage, UnsupportedEvent
from tests.stand_in_apple import ACCEPTED, KEYS_CHANGED, StandInApple, create_account


async def receive_event[Event: ReceivedEvent](client: IMessageClient, *, event_class: type[Event]) -> Event:
    """The next event of one kind."""
    async with asyncio.timeout(10):
        async for event in client.receive_events():
            if isinstance(event, event_class):
                return event
    raise AssertionError("the client stopped")


async def receive_text(client: IMessageClient) -> str:
    return (await receive_event(client, event_class=TextMessage)).text


async def test_two_people_write_to_each_other(alice: IMessageClient, bob: IMessageClient) -> None:
    guid = await alice.send_text("hello", handles=[bob.handle], subject="greeting")
    message = await receive_event(bob, event_class=TextMessage)
    assert (message.text, message.subject, message.sender) == ("hello", "greeting", alice.handle)
    receipt = await receive_event(alice, event_class=ReceiptEvent)
    assert (receipt.kind, receipt.message_guid) == (ReceiptKind.DELIVERED, guid)
    await bob.send_receipt(ReceiptKind.READ, message_guid=guid, sender=message.sender)
    receipt = await receive_event(alice, event_class=ReceiptEvent)
    assert (receipt.kind, receipt.message_guid) == (ReceiptKind.READ, guid)
    await bob.send_text("hi", handles=[message.sender])
    assert await receive_text(alice) == "hi"


async def test_a_conversation_goes_on_after_a_restart(
    apple: StandInApple, alice: IMessageClient, bob: IMessageClient
) -> None:
    await alice.send_text("before", handles=[bob.handle])
    assert await receive_text(bob) == "before"
    await alice.close()
    await bob.send_text("while you were away", handles=[alice.handle])
    async with IMessageClient(alice.settings, open_courier=apple.open_courier) as restarted:
        assert await receive_text(restarted) == "while you were away"
        await restarted.send_text("after", handles=[bob.handle])
    assert await receive_text(bob) == "after"


async def test_first_texts_arrive_out_of_order(apple: StandInApple, alice: IMessageClient, bob: IMessageClient) -> None:
    apple.held = []
    for text in ("one", "two", "three"):
        await alice.send_text(text, handles=[bob.handle])
    for push_token, envelope in reversed(apple.held):
        apple.deliver(push_token, envelope=envelope)
    apple.held = None
    assert [await receive_text(bob) for _ in range(3)] == ["three", "two", "one"]
    await bob.send_text("got them", handles=[alice.handle])
    assert await receive_text(alice) == "got them"


async def test_copied_and_changed_messages_do_no_harm(
    apple: StandInApple, alice: IMessageClient, bob: IMessageClient
) -> None:
    apple.held = []
    await alice.send_text("first", handles=[bob.handle])
    [(push_token, first)] = apple.held
    apple.held = None
    payload = first["P"]
    assert isinstance(payload, bytes)
    changed = {**first, "U": bytes(16), "P": payload[:100] + bytes([payload[100] ^ 1]) + payload[101:]}
    copied = {**first, "U": bytes([1] * 16)}
    for envelope in (changed, first, first, copied):
        apple.deliver(push_token, envelope=envelope)
    await alice.send_text("second", handles=[bob.handle])
    async with asyncio.timeout(10):
        events = [await anext(bob.receive_events()) for _ in range(4)]
    outcomes = [event.text if isinstance(event, TextMessage) else type(event) for event in events]
    assert outcomes == [UnsupportedEvent, "first", UnsupportedEvent, "second"]


async def test_a_text_is_sent_again_when_keys_changed(
    apple: StandInApple, alice: IMessageClient, bob: IMessageClient, tmp_path: Path
) -> None:
    await alice.send_text("to the old device", handles=[bob.handle])
    apple.devices[bob.handle].clear()
    settings = create_account(apple, directory=tmp_path / "new device", handle=bob.handle)
    # Two old devices reject the text, and the second one says so after we sent it again.
    apple.statuses = [(KEYS_CHANGED,), (KEYS_CHANGED, ACCEPTED)]
    async with IMessageClient(settings, open_courier=apple.open_courier) as new_device:
        await alice.send_text("to the new device", handles=[bob.handle])
        assert await receive_text(new_device) == "to the new device"


async def test_a_lost_connection_comes_back(apple: StandInApple, alice: IMessageClient, bob: IMessageClient) -> None:
    apple.connections[bob.setup.push.token].close()
    await alice.send_text("are you there?", handles=[bob.handle])
    assert await receive_text(bob) == "are you there?"


async def test_a_message_we_cannot_read_names_its_sender(apple: StandInApple, bob: IMessageClient) -> None:
    apple.deliver(
        bob.setup.push.token,
        envelope={"c": 100, "U": bytes(16), "sP": "mailto:someone@example.com", "t": b"token", "E": "new", "P": b""},
    )
    event = await receive_event(bob, event_class=UnsupportedEvent)
    assert (event.reason, event.sender) == (UnsupportedReason.OLDER_ENCRYPTION, "mailto:someone@example.com")


async def test_nothing_goes_to_a_device_without_pq3(
    apple: StandInApple, alice: IMessageClient, bob: IMessageClient
) -> None:
    apple.list_device(bob.handle, push_token=b"old phone", client_data={}, identity=b"")
    with pytest.raises(UnsupportedDeviceError):
        await alice.send_text("secret", handles=[bob.handle])
    assert not alice.sessions


async def test_nothing_goes_to_a_device_with_keys_somebody_else_signed(
    apple: StandInApple, alice: IMessageClient, bob: IMessageClient
) -> None:
    [device] = apple.devices[bob.handle]
    device["kt-loggable-data"] = alice.setup.identity.build_key_transparency_data()
    with pytest.raises(UnsupportedDeviceError):
        await alice.send_text("secret", handles=[bob.handle])
    assert not alice.sessions


async def test_a_second_client_stays_out_of_the_folder(apple: StandInApple, alice: IMessageClient) -> None:
    with pytest.raises(ProtocolError):
        await IMessageClient(alice.settings, open_courier=apple.open_courier).connect()


def test_a_number_with_letters_is_no_handle() -> None:
    with pytest.raises(ValueError, match="FLOWERS"):
        normalize_handle("1-800-FLOWERS")
