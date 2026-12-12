#!/usr/bin/env python3

from Crypto.Util.strxor import strxor

if __name__ == '__main__':
    input_key = input('Key: ')
    inhput_cipher = input('Cipher: ')

    key = bytes.fromhex(input_key)
    cipher = bytes.fromhex(inhput_cipher)

    flag = strxor(cipher, key)

    print("Flag: ", flag.decode())