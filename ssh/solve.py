import struct
import hashlib
from Crypto.Cipher import AES
from Crypto.Util import Counter
from scapy.all import rdpcap, TCP

def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b

def ssh_mpint(n: int) -> bytes:
    if n == 0:
        return struct.pack(">I", 0)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:  # MSB is 1 -> extra 0x00 byte voor positief getal
        b = b"\x00" + b
    return struct.pack(">I", len(b)) + b

def bsgs_32bit(g: int, f: int, p: int) -> int:
    m = 1 << 16  # sqrt(2^32)
    table = {}
    cur = 1
    for j in range(m):
        table[cur] = j
        cur = (cur * g) % p

    factor = pow(g, -m, p)  # g^(-m) mod p
    gamma = f
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * factor) % p
    raise ValueError("Exponent niet gevonden in 32-bit bereik")

def derive_key(K: int, H: bytes, letter: bytes, session_id: bytes, length: int) -> bytes:
    key = hashlib.sha256(ssh_mpint(K) + H + letter + session_id).digest()
    while len(key) < length:
        key += hashlib.sha256(ssh_mpint(K) + H + key).digest()
    return key[:length]

g = 2
p = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
)

c2s_stream = b""
s2c_stream = b""

for pkt in rdpcap("ssh_capture.pcap"):
    if pkt.haslayer(TCP) and pkt[TCP].payload:
        data = bytes(pkt[TCP].payload)
        if pkt[TCP].dport == 22:
            c2s_stream += data
        elif pkt[TCP].sport == 22:
            s2c_stream += data

line_end = c2s_stream.index(b"\r\n")
V_C = c2s_stream[:line_end]
pos = line_end + 2

while pos < len(c2s_stream):
    pkt_len = struct.unpack(">I", c2s_stream[pos:pos+4])[0]
    pad_len = c2s_stream[pos+4]
    payload = c2s_stream[pos+5 : pos+4+pkt_len-pad_len]
    pos += 4 + pkt_len

    if payload[0] == 20:    # SSH_MSG_KEXINIT
        I_C = payload
    elif payload[0] == 30:  # SSH_MSG_KEXDH_INIT: [1B type][4B len][e]
        e_len = struct.unpack(">I", payload[1:5])[0]
        e = int.from_bytes(payload[5 : 5 + e_len], "big")
    elif payload[0] == 21:  # SSH_MSG_NEWKEYS
        break

# 1. Version string eraf halen (eindigt op \r\n)
line_end = s2c_stream.index(b"\r\n")
V_S = s2c_stream[:line_end]
pos = line_end + 2

# 2. Plaintext SSH-pakketten doorlopen tot en met NEWKEYS (type 21)
while pos < len(s2c_stream):
    pkt_len = struct.unpack(">I", s2c_stream[pos:pos+4])[0]
    pad_len = s2c_stream[pos+4]
    payload = s2c_stream[pos+5 : pos+4+pkt_len-pad_len]

    # Schuif pos door naar het begin van het volgende pakket
    pos += 4 + pkt_len

    msg_type = payload[0]
    if msg_type == 21:  # SSH_MSG_NEWKEYS
        encrypted_s2c_stream = s2c_stream[pos:]
        break
    if msg_type == 20:    # SSH_MSG_KEXINIT
        I_S = payload
    elif msg_type == 31:  # SSH_MSG_KEXDH_REPLY: [1B type][string K_S][mpint f][string sig]
        ks_len = struct.unpack(">I", payload[1:5])[0]
        K_S = payload[5 : 5 + ks_len]

        f_offset = 5 + ks_len
        f_len = struct.unpack(">I", payload[f_offset : f_offset + 4])[0]
        f = int.from_bytes(payload[f_offset + 4 : f_offset + 4 + f_len], "big")


y = bsgs_32bit(g, f, p)

K = pow(e, y, p)

H = hashlib.sha256(
    ssh_string(V_C) +
    ssh_string(V_S) +
    ssh_string(I_C) +
    ssh_string(I_S) +
    ssh_string(K_S) +
    ssh_mpint(e) +
    ssh_mpint(f) +
    ssh_mpint(K)
).digest()



iv_s2c  = derive_key(K, H, b"B", H, 16)  # 16 bytes voor aes128-ctr
key_s2c = derive_key(K, H, b"D", H, 16)

ctr = Counter.new(128, initial_value=int.from_bytes(iv_s2c, "big"))
cipher = AES.new(key_s2c, AES.MODE_CTR, counter=ctr)

pos = 0
while pos < len(encrypted_s2c_stream):
    # 1. Decrypteer eerst alleen de 4-byte packet_length
    pkt_len = struct.unpack(">I", cipher.decrypt(encrypted_s2c_stream[pos:pos+4]))[0]
    pos += 4

    # 2. Decrypteer de rest van het pakket (padding_len + payload + padding)
    pkt_body = cipher.decrypt(encrypted_s2c_stream[pos:pos+pkt_len])
    pos += pkt_len

    # 3. Sla de 32-byte HMAC-SHA2-256 over zonder te decrypteren!
    pos += 32

    pad_len = pkt_body[0]
    payload = pkt_body[1 : pkt_len - pad_len]

    # SSH_MSG_CHANNEL_DATA = 94 (0x5e)
    if payload and payload[0] == 94:
        # payload: [1B type][4B recipient_channel][4B data_len][data]
        data_len = struct.unpack(">I", payload[5:9])[0]
        print(payload[9 : 9 + data_len].decode("utf-8", errors="replace"))