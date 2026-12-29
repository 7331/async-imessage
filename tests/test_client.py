import asyncio
import unittest

from async_imessage.client import IMessageClient
from async_imessage.courier.service import MadridService
from async_imessage.enums import ReceiptKind
from async_imessage.models import ReceiptEvent, TextMessage
from tests.stand_in_apple import StandInApple, create_account, create_registration_service


class IMessageClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_two_people_write_to_each_other(self) -> None:
        async with StandInApple() as apple:
            alice_account = create_account(apple, handle="mailto:alice@example.com")
            bob_account = create_account(apple, handle="tel:+15550100002")
            async with (
                IMessageClient(alice_account, courier_opener=apple.open_courier) as alice,
                IMessageClient(bob_account, courier_opener=apple.open_courier) as bob,
            ):
                guid = await alice.send_text("hello", handles=[bob.handle], subject="greeting")
                async with asyncio.timeout(5):
                    received = await anext(bob.receive())
                assert isinstance(received, TextMessage)
                self.assertEqual(
                    (received.text, received.subject, received.sender), ("hello", "greeting", alice.handle)
                )

                await bob.send_receipt(ReceiptKind.READ, message_guid=guid, sender=received.sender)
                async with asyncio.timeout(5):
                    receipt = await anext(alice.receive())
                assert isinstance(receipt, ReceiptEvent)
                self.assertEqual((receipt.kind, receipt.message_guid), (ReceiptKind.READ, guid))

                await bob.send_text("hi", handles=[received.sender])
                async with asyncio.timeout(5):
                    reply = await anext(alice.receive())
                assert isinstance(reply, TextMessage)
                self.assertEqual(reply.text, "hi")

                alice.sessions.clear()
                await alice.send_text("after restart", handles=[bob.handle])
                async with asyncio.timeout(5):
                    restarted = await anext(bob.receive())
                assert isinstance(restarted, TextMessage)
                self.assertEqual(restarted.text, "after restart")

                saved_sessions = dict(bob.sessions)
            async with (
                IMessageClient(alice_account, courier_opener=apple.open_courier, sessions=alice.sessions) as alice,
                IMessageClient(bob_account, courier_opener=apple.open_courier, sessions=saved_sessions) as bob,
            ):
                await alice.send_text("follow-up on saved ratchet", handles=[bob.handle])
                async with asyncio.timeout(5):
                    resumed = await anext(bob.receive())
                assert isinstance(resumed, TextMessage)
                self.assertEqual(resumed.text, "follow-up on saved ratchet")

    async def test_nothing_goes_to_a_device_without_pq3(self) -> None:
        async with StandInApple() as apple:
            alice_account = create_account(apple, handle="mailto:alice@example.com")
            bob_account = create_account(apple, handle="tel:+15550100002")
            apple.list_device(bob_account.handle, push_token=b"old phone", client_data={}, identity=b"")
            async with IMessageClient(alice_account, courier_opener=apple.open_courier) as alice:
                with self.assertRaisesRegex(ValueError, "PQ3"):
                    await alice.send_text("secret", handles=[bob_account.handle])
                self.assertFalse(alice.sessions)

    async def test_nothing_goes_to_a_device_with_keys_somebody_else_signed(self) -> None:
        async with StandInApple() as apple:
            alice_account = create_account(apple, handle="mailto:alice@example.com")
            bob_account = create_account(apple, handle="tel:+15550100002")
            [device] = apple.devices[bob_account.handle]
            registration = create_registration_service(apple)
            device["kt-loggable-data"] = registration.build_key_transparency_data(alice_account.ngm_identity)
            async with IMessageClient(alice_account, courier_opener=apple.open_courier) as alice:
                with self.assertRaisesRegex(ValueError, "signature"):
                    await alice.send_text("secret", handles=[bob_account.handle])
                self.assertFalse(alice.sessions)


class HandleNormalizationTests(unittest.TestCase):
    def test_a_number_with_letters_is_no_handle(self) -> None:
        with self.assertRaisesRegex(ValueError, "FLOWERS"):
            MadridService().normalize_handle("1-800-FLOWERS")
