"""
Encryption module.

This module implements a custom stream cipher.
"""

# LCG parameters
A = 1103515245
C = 12345
M = 2**31


def next_state(state):
    """Generate the next PRNG state."""
    return (A * state + C) % M


def generate_keystream(seed, length):
    """Generate a pseudorandom keystream."""
    state = seed
    keystream = bytearray()

    for _ in range(length):
        state = next_state(state)
        keystream.append((state >> 16) & 0xff)

    return bytes(keystream)


def encrypt(plaintext, seed):
    """Encrypt plaintext using XOR."""
    keystream = generate_keystream(seed, len(plaintext))
    return bytes(
        p ^ k for p, k in zip(plaintext, keystream)
    )


def decrypt(ciphertext, seed):
    """Decrypt ciphertext using XOR."""
    return encrypt(ciphertext, seed)


gekendeTekst: bytes = b"STATUS: SERVER ONLINE"
gekendeSleutelTekst: bytes = bytes.fromhex("22135cc0b9daa9e717f98a998e6ee5e92655e1a88f")

gekendeSleutel: bytes = bytes(p^k for p, k in zip(gekendeTekst, gekendeSleutelTekst))

print(gekendeSleutel.hex())

sleutelTekst: bytes = bytes.fromhex("12296eef9eece6b42dd2bf90aa63b6d21a7cc98b95c78b4b01d833d628a941b82fb65176b4ed3c3f64")



eersteByte: int = gekendeSleutel[0]

sleutel: int = 0

print(sleutel)

for leidende in range(2**7):
    for volgende in range(2**16):
       kandidaatSleutel: int = (leidende << 24) | (eersteByte << 16) | volgende

       poging: bytearray = bytearray([eersteByte])
       for byte in generate_keystream(kandidaatSleutel, 20):
           poging.append(byte)

       if poging.hex() == gekendeSleutel.hex():
           sleutel = kandidaatSleutel

print(sleutel)

keystreamarray: bytearray = bytearray([eersteByte])
for byte in generate_keystream(sleutel, len(sleutelTekst)-1):
           keystreamarray.append(byte)
keystream: bytes = bytes(keystreamarray)

Tekst: bytes = bytes(p ^ k for p, k in zip(sleutelTekst, keystream))

print(Tekst.decode())