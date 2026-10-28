import hashlib

username: str = "user"
realm: str = "PythonRTSP"
nonce: str = "4874a055c3f4390506d99e6c51a9e3e360cbef8a62abd7079e11faddcb70a38c"
uri: str = "rtsp://cns-test.idlab.uantwerpen.be:50002/video"
method: str = "DESCRIBE"
gezochtAntwoord: str = "b3539154c5b784bba2c47a1a6c7c4ab0"

ha2: str = hashlib.md5(f"{method}:{uri}".encode("utf-8")).hexdigest()

file = open("rockyou.txt", "r", encoding="latin-1")

for line in file.readlines():
    ha1: str = hashlib.md5(f"{username}:{realm}:{line.strip()}".encode("utf-8")).hexdigest()
    antwoord: str = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode("utf-8")).hexdigest()

    if antwoord == gezochtAntwoord:
        print(line)
        break
#RFC 2069
#ffplay rtsp://user:camera123456789@cns-test.idlab.uantwerpen.be:50002/video


