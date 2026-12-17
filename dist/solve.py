import os

# os.system('gpg --import keys/*')
# os.system('gpg --check-sigs > result.txt')

id = "221814FD5B868FC9"
file = "keys/woot-level3.asc"

# for i in range(1, 9):
#     print(f"Vault {i}:\n")
#     os.system(f'gpg --list-packets secrets/vault-0{i}.asc')

os.system('gpg --import secrets/vault-03.asc; gpg --decrypt message.asc')