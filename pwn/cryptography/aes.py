#!/usr/bin/env python3

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

def solve_with_lib(encrypt_key: bytes, cipher_txt: bytes) -> str:
    cipher = AES.new(key=encrypt_key, mode=AES.MODE_ECB)
    plaintext = cipher.decrypt(cipher_txt)

    return plaintext.decode(errors="replace")

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    padding_length = block_size - (len(data) % block_size)

    padding = bytes([padding_length] * padding_length)

    return data + padding

def pkcs7_unpad(data: bytes) -> bytes:
    padding_length = data[-1]
    return data[:-padding_length]

def split_blocks(data: bytes, block_size: int = 16) -> list[bytes]:
    return [
        data[i:i + block_size]
        for i in range(0, len(data), block_size)
    ]

def solve_manually(encrypt_key: bytes, cipher_txt: bytes) -> str:
    plain_text = b''
    cipher = AES.new(key=encrypt_key, mode=AES.MODE_ECB)
    cipher_bytes = cipher_txt

    if len(cipher_txt) % 16 != 0:
        cipher_bytes = pkcs7_pad(cipher_bytes)

    blocks = split_blocks(cipher_bytes)

    for block in blocks:
        decrypted_block = cipher.decrypt(block)
        plain_text += decrypted_block

    plain_text = pkcs7_unpad(plain_text)

    return plain_text.decode(errors="replace")

if __name__ == '__main__':
    encrypt_key = bytes.fromhex(input('AES key: '))
    ciphertext = bytes.fromhex(input('Cipher: '))

    print("Decrypt with lib: ", solve_with_lib(encrypt_key, ciphertext))
    print("Decrypt manually: ", solve_manually(encrypt_key, ciphertext))

