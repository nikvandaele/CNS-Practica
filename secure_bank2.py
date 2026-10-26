import json
import hashlib
import random
import string
from datetime import datetime, timezone

from Crypto.Hash import SHA256


def canonicalize(payment) -> bytes:
    return json.dumps(
        payment,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

huidigeTijd: str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
betalingen: dict[str, dict] = dict()

while True:
    betaling1: dict = {
        "reference": "".join(random.choices(string.ascii_letters + string.digits, k=8)),
        "from_account": "SIM-069",
        "to_account": "SIM-420",
        "amount": 10,
        "currency": "EUR",
        "timestamp": huidigeTijd
    }

    hash1: str = hashlib.sha256(canonicalize(betaling1)).hexdigest()
    hash1 = hash1[:8]
    betalingen[hash1] = betaling1

    betaling2: dict = {
        "reference": "".join(random.choices(string.ascii_letters + string.digits, k=8)),
        "from_account": "SIM-069",
        "to_account": "SIM-420",
        "amount": 10,
        "currency": "EUR",
        "timestamp": huidigeTijd
    }

    hash2: str = hashlib.sha256(canonicalize(betaling2)).hexdigest()
    hash2 = hash2[:8]

    if hash2 in betalingen.keys():
        print(canonicalize(betalingen[hash2]))
        print(canonicalize(betaling2))
        break

    betalingen[hash2] = betaling2