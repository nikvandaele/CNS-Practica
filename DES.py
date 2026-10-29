from Crypto.Cipher import DES

sleutelTekst: bytes = bytes.fromhex("74eb40cf03b84d0bc4cd2c6e0fe97fb4e70546d3e09c530d35b344e530351bac")
namespace: bytes = b"IOTDEV"

for i in range(2**8):
    for j in range(2**8):
        sleutel: bytes = namespace + bytes([i]) + bytes([j])

        cipher = DES.new(sleutel, DES.MODE_ECB)

        tekst = cipher.decrypt(sleutelTekst)

        if tekst.startswith(b"cns"):
            print(tekst)
            break
