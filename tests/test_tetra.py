from pathlib import Path

from pydantic import Base64Bytes, BaseModel

from async_imessage.registration.identity import NGMIdentity
from async_imessage.tetra.session import ConversationParty, TetraSession, accept_session, parse_tetra_message

SIGNED_WITH = (b"com.apple.madrid",)


class Conversation(BaseModel):
    """Two messages another program encrypted for us, and our session in between."""

    identity: NGMIdentity
    friend_public_key: Base64Bytes
    first_message: Base64Bytes
    session: TetraSession
    later_message: Base64Bytes


def test_we_open_what_another_program_encrypted() -> None:
    conversation = Conversation.model_validate_json(
        (Path(__file__).parent / "fixtures" / "conversation.json").read_bytes()
    )
    first = parse_tetra_message(conversation.first_message)
    session = accept_session(
        first,
        identity=conversation.identity,
        us=ConversationParty(
            handle="bb", push_token=b"bb" * 8, device_public_key=conversation.identity.device_public_key
        ),
        them=ConversationParty(handle="aa", push_token=b"aa" * 8, device_public_key=conversation.friend_public_key),
    )
    assert session.open_message(first, accepted_authenticated_data=SIGNED_WITH) == b"hello"
    # By now both sides have new keys.
    later = parse_tetra_message(conversation.later_message)
    assert conversation.session.open_message(later, accepted_authenticated_data=SIGNED_WITH) == b"and again"
