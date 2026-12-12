#!/usr/bin/env python3

from Crypto.Util.strxor import strxor

def dispatcher() -> str:
    input_cipher = input('Cipher: ')
    cipher = bytes.fromhex(input_cipher)

    key = strxor(b'sleep', cipher)

    return key.hex()

def build(key: str) -> str:
    key_bytes = bytes.fromhex(key)
    return strxor(b'flag!', key_bytes).hex()

if __name__ == '__main__':
    key = dispatcher()
    own_cmd = build(key)

    print("TASK: ", own_cmd)