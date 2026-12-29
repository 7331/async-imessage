# Protocol

What Apple's services expect, and where the code for each lives in `async_imessage/`.

## Account state

`RegistrationService.sign_up` returns an `AccountState` (`async_imessage/models.py`) that callers can serialize to JSON:

| Field | Contents |
| --- | --- |
| `handle` | Normalized handle (`mailto:...` or `tel:...`) |
| `device` | Device UUID, client info string, and local user UUID |
| `provisioning` | GrandSlam provisioning secret, metadata, machine ID, and routing info |
| `ngm_identity` | PQ3 (Tetra) P-256 and ML-KEM-1024 private keys |
| `message_identity` | Legacy ECDSA + 1280-bit RSA keys required by `id-register` |
| `push` | Push certificate, private key, and assigned APNs push token |
| `ids` | Registered IDS device certificate and RSA private key |

## Sign-up (one-time)

1. **Provisioning** (`provisioning/`): `midStartProvisioning` returns a challenge (`spim`). We answer it (`cpim`) at
   `midFinishProvisioning` and decrypt `ptm` / `tk` to obtain the device secret used to derive `X-Apple-I-MD` OTPs.
2. **Sign-in** (`sign_in/`): 2048-bit SRP-6a (SHA-256, without the username in `x`) + PBKDF2 (`s2k` / `s2k_fo`),
   followed by two-factor verification and `loginDelegates` for the `com.apple.private.ids` token.
3. **Server bag & account cert** (`registration/`): `getBag` returns the `id-authenticate-ds-id` and `id-register` URLs;
   `id-authenticate-ds-id` signs a CSR for our account key.
4. **Validation data** (`validation/`): builds the 517-byte Mac validation stamp via `cert-1.0.plist` and
   `initializeValidation`.
5. **Registration** (`registration/`): `id-register`, signed by the push key, the account key, and your hardware signer.

### Hardware signer

The signer answers in JSON with base64-encoded DER values (ECDSA P-256 signatures):

| | Command | Server |
| --- | --- | --- |
| Certificates | `<command> certs` | `GET <url>/certs` |
| Signature | `<command> sign <base64 data>` | `POST <url>/sign` with `{"data_b64": "..."}` |

Responses: `{"leaf_der_b64": "...", "intermediate_der_b64": "..."}` and `{"sig_der_b64": "..."}`.

## Runtime messages

- **Push socket** (`courier/client.py`, `courier/codec.py`): TLS with the push certificate to
  `<1-50>-courier.push.apple.com:5223` (or `:443` through an HTTP/SOCKS proxy via `python-socks`). Framing is
  `apns-pack-v1`.
- **Envelopes & lookups** (`courier/service.py`): binary plists over `com.apple.madrid` — command `96`/`97` for handle
  device lookups, `100` for messages, `101`/`102` for delivered/read receipts.
- **PQ3 encryption** (`tetra/`): double ratchet over P-256 + ML-KEM (ML-KEM-1024 on session start, ML-KEM-768 on
  ratchet steps). Devices without valid PQ3 signatures are rejected.
- **Client** (`client.py`): `IMessageClient` opens the socket, looks up recipient devices, seals/opens PQ3 messages, and
  yields `TextMessage` and `ReceiptEvent` objects from `client.receive()`.
