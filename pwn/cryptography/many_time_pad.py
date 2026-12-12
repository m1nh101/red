#!/usr/bin/env python3
"""
Many-Time Pad -- solution & explanation
=======================================

The challenge (`run`)
---------------------
    key        = get_random_bytes(256)
    ciphertext = flag XOR key[:len(flag)]          # printed once
    loop:
        plaintext  = <our hex input>
        ciphertext = plaintext XOR key[:len(plaintext)]   # printed back

A One-Time Pad (OTP) is information-theoretically secure ONLY if the key is
  1. truly random,
  2. at least as long as the message,
  3. used exactly ONE time.

Here rule 3 is broken: the very same key encrypts the flag AND every
plaintext we submit. Re-using the pad turns it into a "many-time pad",
and the program hands us a *chosen-plaintext encryption oracle*.

The math (XOR properties: a^a = 0, a^0 = a, commutative/associative)
--------------------------------------------------------------------
    C_flag = F ^ K
    C_ours = P ^ K          (same K!)

    Choose P = 00 00 00 ... (len(C_flag) zero bytes):
        C_ours = 0 ^ K = K          -> the oracle leaks the key directly

    Then:
        F = C_flag ^ K

    (General form for ANY known P:  F = C_flag ^ C_ours ^ P,
     because K cancels out:  (F^K) ^ (P^K) ^ P = F.)

Lesson
------
Never reuse a key / keystream. This is exactly the same bug as nonce reuse
in stream ciphers and AES-CTR/GCM: two ciphertexts under the same keystream
XOR together into plaintext1 ^ plaintext2, and one known plaintext reveals
the keystream (and therefore every other message).

Usage
-----
    python3 many_time_pad.py [/challenge/run]  # attack the real challenge
"""

import os
import sys

from Crypto.Util.strxor import strxor
from pwn import process, context


def recover_flag(flag_ct: bytes, oracle) -> bytes:
    """Core attack. `oracle(plaintext) -> ciphertext` encrypts with the reused key."""
    # Step 1: ask the oracle to encrypt all-zero bytes -> it returns the keystream.
    keystream = oracle(b"\x00" * len(flag_ct))
    # Step 2: XOR the keystream off the flag ciphertext.
    return strxor(flag_ct, keystream)


def attack(path: str) -> None:
    """Talk to the real challenge process with pwntools."""

    context.log_level = "error"
    io = process([path])

    # "Flag Ciphertext (hex): <hex>"
    io.recvuntil(b"Flag Ciphertext (hex): ")
    flag_ct = bytes.fromhex(io.recvline().strip().decode())

    def oracle(pt: bytes) -> bytes:
        io.sendlineafter(b"Plaintext (hex): ", pt.hex().encode())
        io.recvuntil(b"Ciphertext (hex): ")
        return bytes.fromhex(io.recvline().strip().decode())

    flag = recover_flag(flag_ct, oracle)
    io.close()
    print("Flag:", flag.decode(errors="replace"))


if __name__ == "__main__":
    default = "/challenge/run" if os.path.exists("/challenge/run") else "./run"
    attack(sys.argv[1] if len(sys.argv) > 1 else default)
