from Crypto.PublicKey import RSA

import math

def fermat_factor(n: int, max_steps: int = 10_000_000):
    a = math.isqrt(n) + 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None

N_hex = "519982aad146d6e9d59c741d744d9215c525cf12b84c38e2da2647429a12d1bb4e8e450daba5fd59485472abd76bcd2ade980eefd15e4ac8498cbc04c4be3ff9"
N = int(N_hex, 16)
e = 65537
temp = fermat_factor(N)
if temp is not None:
    p, q = temp
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    priv_key = RSA.construct((n, e, d, p, q))
    with open("private.pem", "wb") as f:
        f.write(priv_key.export_key("PEM"))