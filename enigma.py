
toNumber: dict[str, int] = {'A': 0, 'B': 1, 'C': 2, 'D': 3, 'E': 4, 'F': 5, 'G': 6, 'H': 7, 'I': 8, 'J': 9, 'K': 10, 'L': 11, 'M': 12, 'N': 13, 'O': 14, 'P': 15, 'Q': 16, 'R': 17, 'S': 18, 'T': 19, 'U': 20, 'V': 21, 'W': 22, 'X': 23, 'Y': 24, 'Z': 25}
toLetter: dict[int, str] = {0: 'A', 1: 'B', 2: 'C', 3: 'D', 4: 'E', 5: 'F', 6: 'G', 7: 'H', 8: 'I', 9: 'J', 10: 'K', 11: 'L', 12: 'M', 13: 'N', 14: 'O', 15: 'P', 16: 'Q', 17: 'R', 18: 'S', 19: 'T', 20: 'U', 21: 'V', 22: 'W', 23: 'X', 24: 'Y', 25: 'Z'}
rotor1: list[str] = ['M','A','C','H','I','N','E','B','D','F','G','J','K','L','O','P','Q','R','S','T','U','V','W','X','Y','Z']
rotor2: list[str] = ['O','R','B','I','T','A','C','D','E','F','G','H','J','K','L','M','N','P','Q','S','U','V','W','X','Y','Z']
rotor3: list[str] = ['C','I','P','H','E','R','A','B','D','F','G','J','K','L','M','N','O','Q','S','T','U','V','W','X','Y','Z']

offset1: int = 0
offset2: int = 0
offset3: int = 0

inputText: str = "CNS{JOHN-F-KENNEDY-SAID-ICH-BIN-EIN-BERLINER}"
encryptedText: str = ""

for ch in inputText:
    if ch == '{' or ch == '}' or ch == '-' or ch == ' ':
        encryptedText += ch
        continue

    if offset1 == 25:
        if offset2 == 25:
            offset3 = (offset3 + 1) % 26
        offset2 = (offset2 + 1) % 26
    offset1 = (offset1 + 1) % 26

    index: int = toNumber[ch]
    tempch: str = rotor1[(index + offset1) % 26]
    index = toNumber[tempch]
    tempch = rotor2[(index + offset2) % 26]
    index = toNumber[tempch]
    encryptedText += rotor3[(index + offset3) % 26]

print(encryptedText)

offset1 = 0
offset2 = 0
offset3 = 0

cyphertext: str = encryptedText
outputText: str = ""

for ch in cyphertext:
    if ch == '{' or ch == '}' or ch == '-' or ch == ' ':
        outputText += ch
        continue

    if offset1 == 25:
        if offset2 == 25:
            offset3 = (offset3 + 1) % 26
        offset2 = (offset2 + 1) % 26
    offset1 = (offset1 + 1) % 26

    index: int = -1
    for i in range(len(rotor3)):
        if ch == rotor3[i]:
            index = (i - offset3) % 26
            break

    tempch: str = toLetter[index]
    index = -1
    for i in range(len(rotor2)):
        if tempch == rotor2[i]:
            index = (i - offset2) % 26
            break

    tempch: str = toLetter[index]
    index = -1
    for i in range(len(rotor1)):
        if tempch == rotor1[i]:
            index = (i - offset1) % 26
            break

    outputText += toLetter[index]

print(outputText)
