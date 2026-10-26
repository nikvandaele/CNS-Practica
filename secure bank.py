import json
import secrets
from Crypto.Cipher import Salsa20
from Crypto.SelfTest.Cipher.test_message_too_long import KEY


def encrypt_transaction(transaction):
    """Encrypt a transaction using Salsa20."""
    nonce = secrets.token_bytes(8)

    cipher = Salsa20.new(key=KEY, nonce=nonce)

    plaintext = json.dumps(
        transaction,
        separators=(",", ":")
    ).encode()
    print(plaintext)

    ciphertext = cipher.encrypt(plaintext)

    # Transmit nonce alongside ciphertext
    return nonce + ciphertext

gekendBericht: bytes = b"{\"from\":\"alice\",\"to\":\"bob\",\"amount\": \"000010\"}"
doelBericht: bytes = b"{\"from\":\"alice\",\"to\":\"bob\",\"amount\": \"001000\"}"

pending: bytearray = bytearray.fromhex("a78642827220a03a32792c9602da39ccca0b04d775ac9355df8dd732bf08da39cadce05bd342162c3f333f040472fb8b8859a07a18")
nonce: bytearray = bytearray()

for i in range(8):
    nonce.append(pending[0])
    pending.pop(0)

oplossing: bytearray = bytearray(p ^ q ^ s for p, q, s in zip(bytes(pending), gekendBericht, doelBericht))

for i in range(8):
    oplossing.insert(i, nonce[i])

print(oplossing.hex())







