
import json
import math
from sympy import mod_inverse, totient

def vindPriemfactoren(n: int) -> list[int]:
    factoren: list[int] = []
    for i in range(2, math.ceil(math.sqrt(n))):
        if n % i == 0:
            factoren.append(i)
            factoren.append(n // i)
    return factoren

# --------------------------------------------------
# Load challenge   3539306293
# --------------------------------------------------

with open("challenge.json", "r") as f:
    challenge = json.load(f)

n = challenge["n"]
e = challenge["e"]
ciphertext = challenge["ciphertext"]

block_size = challenge["block_size"]
original_length = challenge["original_length"]


# --------------------------------------------------
# Participant input
# --------------------------------------------------

print("RSA Decryption Challenge")
print("------------------------")

print(f"n = {n}")
print(f"e = {e}")
print(math.sqrt(n))
print(n // 3539306293)
print(n // 9794267101)
#factoren: list[int] = vindPriemfactoren(n)
#print(factoren)
factoren: list[int] = [3539306293, 9794267101]

#d = int(input("\nEnter recovered private exponent d: "))

d: int = mod_inverse(e, totient(n))


# --------------------------------------------------
# Decryption
# --------------------------------------------------

def decrypt(ciphertext, d, n):
    plaintext = bytearray()

    for c in ciphertext:
        m = pow(c, d, n)

        block = m.to_bytes(block_size, byteorder="big")

        plaintext.extend(block)

    # Remove padding caused by fixed-size block encoding
    plaintext = plaintext[:original_length]

    return plaintext


# --------------------------------------------------
# Output
# --------------------------------------------------

try:
    result = decrypt(ciphertext, d, n)
    message = result.decode("utf-8")

    print("\n[+] Decrypted message:")
    print("---------------------")
    print(message)

except (ValueError, OverflowError):
    print("[-] Invalid private key or decryption failed.")


