from pathlib import Path
import unittest

from pydantic import Base64Bytes, BaseModel

from async_imessage.models import NGMIdentity
from async_imessage.tetra.models import ConversationParty, TetraSession
from async_imessage.tetra.service import TetraService

SIGNED_WITH = (b"com.apple.madrid",)


class Conversation(BaseModel):
    identity: NGMIdentity
    friend_public_key: Base64Bytes
    first_message: Base64Bytes
    session: TetraSession
    later_message: Base64Bytes


class TetraTests(unittest.TestCase):
    def test_we_open_what_another_program_encrypted(self) -> None:
        tetra = TetraService()
        conversation = Conversation.model_validate_json(
            (Path(__file__).parent / "fixtures" / "conversation.json").read_bytes()
        )
        device_public_key = tetra.public_key_bytes(conversation.identity.device_private_key)
        first = tetra.parse_message(conversation.first_message)
        session = tetra.accept_session(
            first,
            identity=conversation.identity,
            us=ConversationParty(handle="bb", push_token=b"bb" * 8, device_public_key=device_public_key),
            them=ConversationParty(handle="aa", push_token=b"aa" * 8, device_public_key=conversation.friend_public_key),
        )
        self.assertEqual(tetra.open_message(session, message=first, accepted_authenticated_data=SIGNED_WITH), b"hello")
        later = tetra.parse_message(conversation.later_message)
        self.assertEqual(
            tetra.open_message(conversation.session, message=later, accepted_authenticated_data=SIGNED_WITH),
            b"and again",
        )
