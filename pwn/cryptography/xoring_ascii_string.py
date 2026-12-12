#!/usr/bin/env python3

from Crypto.Util.strxor import strxor

def decrypt(key: str, encrypt_str: str) -> str:
    result = strxor(key.encode(), encrypt_str.encode())
    return result.decode()

if __name__ == "__main__":

    while True:
        key = input('Key: ')
        encrypt = input('Encrypted string: ')
        decrypt_msg = decrypt(key, encrypt)

        print('Decrypt message: ', decrypt_msg)