# Protocol

What Apple's services expect, and where the code for each is.

## State folder

| File | Contents |
| --- | --- |
| `device.json` | The device Apple knows this folder as |
| `provisioning.json` | What Apple gave the device to prove itself at the sign-in |
| `push_identity.json` | The push certificate, its key and the push token |
| `ngm_identity.json` | The PQ3 keys |
| `message_identity.json` | The keys for the encryption before PQ3. Apple asks for them; we never use them |
| `registration.json` | The handle, and the certificate and key of the registered device |
| `client.json` | Other people's devices, the PQ3 sessions, and the last GUIDs. `client.lock` keeps a second client out |

## Sign-up

1. **Provisioning** (`provisioning/`): `midStartProvisioning` gives a challenge (`spim`). We answer it (`cpim`) at
   `midFinishProvisioning`, and get the device's secret (`ptm`, `tk`). Every later sign-in request carries a one-time
   password made from it.
2. **Sign-in** (`sign_in/`): SRP-6a with 2048 bits and SHA-256, without the user name in `x`, and PBKDF2 over the
   password (`s2k`, `s2k_fo`). Then the two-factor code, the password again, and `loginDelegates` for the token iMessage
   registers with.
3. **Addresses** (`registration/`): `getBag` returns a signed list of addresses. The chain behind the signature must end
   in one of Apple's roots.
4. **Account certificate** (`registration/`): `id-authenticate-ds-id` signs our key. The request names the SHA-1 of the
   user id.
5. **Validation data** (`validation/`): the 517-byte stamp that says the request comes from a Mac. It takes Apple's
   `cert-1.0.plist` and one exchange with `initializeValidation`.
6. **Registration** (`registration/`): `id-register`, signed by the push key, the account's key and your hardware signer.
   Then we look ourselves up, because Apple can accept a registration and still not list the device.

### Hardware signer

The signer answers in JSON. Binary values are base64, and signatures are ECDSA P-256 in DER.

| | Command | Server |
| --- | --- | --- |
| Certificates | `<command> certs` | `GET <url>/certs` |
| Signature | `<command> sign <base64 data>` | `POST <url>/sign` with `{"data_b64": "…"}` |

The first answers `{"leaf_der_b64": "…", "intermediate_der_b64": "…"}`, the second `{"sig_der_b64": "…"}`.

## Messages

- **Push connection** (`courier/`): TLS with the push certificate to `<1–50>-courier.push.apple.com`, port 5223, or 443
  through a proxy. The packets are `apns-pack-v1`. Apple picks how many keys and values we must remember.
- **Envelopes** (`courier/messages.py`): binary plists with a command `c`, a GUID `U` and a sender `sP`. Ours list one
  encrypted copy per device in `dtl`. Apple's hold only our copy, in `P`.
- **Lookups** (`courier/lookup.py`): command 96 asks for the devices of a handle, and 97 answers. The device's key is in
  `kt-loggable-data`, one message inside another. We check both signatures over its PQ3 keys, and never fall back to the
  older encryption.
- **PQ3** (`tetra/`): a double ratchet over P-256 and ML-KEM. A session starts with ML-KEM-1024 and goes on with
  ML-KEM-768.
- **Confirmations** (`client.py`): we save a session before we send with it, and before we confirm what we received.
  Apple delivers again whatever we did not confirm, and a GUID we know gives no second event.
