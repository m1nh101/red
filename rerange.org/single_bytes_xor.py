#!/usr/bin/env python3

CIPHER = bytes.fromhex(
    "08 3f 08 3b 34 3d 3f 21 "
    "29 6b 34 3d 36 69 38 23 "
    "6d 69 05 6a 38 3c 2f 29 "
    "39 6e 2e 6a 28 05 3e 27"
)
KEY = 0xc3 ^ 0xa6 ^ 0x3f

if __name__ == '__main__':

    plain = bytes(c ^ KEY for c in CIPHER)
    print(plain.decode())