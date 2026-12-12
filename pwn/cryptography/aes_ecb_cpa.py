#!/usr/bin/env python3
"""
AES-ECB Chosen-Plaintext Attack (CPA) -- solution & explanation
================================================================

The challenge (`run`)
---------------------
    key    = get_random_bytes(16)                # one secret AES-128 key
    cipher = AES.new(key, AES.MODE_ECB)
    loop:
        1. pt = <our input>                       # chosen plaintext
        2. pt = flag[index:index+length]          # a slice of the flag WE pick
        print(cipher.encrypt(pad(pt, 16)).hex())

We never see the key, and we can't ask for a decryption. We only get two
*encryption oracles* that use the SAME key.

Why ECB leaks
-------------
ECB (Electronic Code Book) splits the padded plaintext into 16-byte blocks and
encrypts every block independently with the same key:

    C_i = AES_K(P_i)

There is no IV / nonce / chaining, so ECB is DETERMINISTIC:

    P == P'   <=>   AES_K(P) == AES_K(P')

Equal plaintext blocks always give equal ciphertext blocks. The ciphertext is
literally a "code book" lookup -- and if we can fill our own copy of that code
book, we can read the secret by matching ciphertexts.

PKCS#7 padding detail
---------------------
`pad(x, 16)` appends N bytes of value N so the length becomes a multiple of 16:

    pad(b"A")  = b"A" + b"\\x0f" * 15      -> exactly ONE block
    pad(b"")   = b"\\x10" * 16              -> also one block (full pad block)

So encrypting a single byte `c` gives one block AES_K(c || 0f*15), and that
block depends only on `c`.

The attack (codebook / dictionary CPA)
--------------------------------------
    1. Build a codebook with oracle 1:
           for every candidate char c:   book[ AES_K(pad(c)) ] = c
    2. Use oracle 2 with length = 1 to encrypt one flag byte at a time:
           ct = AES_K(pad(flag[i]))
       and look it up:  flag[i] = book[ct]
    3. Stop when the flag runs out: flag[i:i+1] == b"" so the oracle returns
       AES_K(pad(b"")) -- which we also get from oracle 1 with empty input.

Cost: ~94 queries for the codebook + 1 query per flag byte. No key recovery,
no brute force of AES -- just pattern matching.

(When you can't slice the secret directly, the same idea becomes the classic
"byte-at-a-time ECB decryption": you control a prefix in front of the secret
and shift it so exactly one unknown byte lands at the end of a block.)

Lesson
------
Never use ECB for anything with structure or repeated data. Use a randomized
mode: CBC with a random IV, or better, an AEAD like AES-GCM / ChaCha20-Poly1305
with a unique nonce -- so encrypting the same plaintext twice gives different
ciphertexts and a codebook can't be built.

Usage
-----
    python3 aes_ecb_cpa.py [/challenge/run]
"""

import os
import string
import sys

from pwn import context, process

BLOCK_SIZE = 16


# ---------------------------------------------------------------------------
# Step 1: build the codebook (ciphertext -> plaintext character)
# ---------------------------------------------------------------------------
def build_codebook(encrypt_chosen) -> dict[bytes, str]:
    """
    Encrypt every candidate character with the chosen-plaintext oracle and
    remember which ciphertext belongs to which character.

    Whitespace is skipped on purpose: the challenge does `input().strip()`, so
    sending " " or "\\t" would be stripped to b"" and wouldn't encrypt the char
    we think it does. Flags normally don't contain whitespace anyway (a trailing
    newline in /flag is handled as "unknown" in recover_flag()).
    """
    candidates = [c for c in string.printable if not c.isspace()]

    codebook = {}
    for c in candidates:
        # pad(c) = c + 0x0f*15 -> one block -> one 16-byte ciphertext
        ct = encrypt_chosen(c.encode())
        codebook[ct] = c
    return codebook


# ---------------------------------------------------------------------------
# Step 2: decrypt the flag one byte at a time using the codebook
# ---------------------------------------------------------------------------
def recover_flag(encrypt_flag, codebook: dict[bytes, str], end_marker: bytes) -> str:
    """
    `encrypt_flag(index, length)` -> AES_K(pad(flag[index:index+length]))
    `end_marker`                   -> AES_K(pad(b"")), i.e. "no byte here"
    """
    flag = ""
    i = 0
    while True:
        # Ask the server to encrypt exactly ONE flag byte: flag[i:i+1]
        ct = encrypt_flag(i, 1)

        # Past the end of the flag, Python slicing returns b"" -> same
        # ciphertext as encrypting an empty string. That's our stop signal.
        if ct == end_marker:
            break

        # Deterministic encryption => identical ciphertext means identical
        # plaintext. Look up which character produced this block.
        ch = codebook.get(ct)
        if ch is None:
            # Byte not in our codebook (e.g. the '\n' at the end of /flag).
            ch = "?"
            print(f"[!] byte {i:3d}: not in codebook (ct={ct.hex()})")
        flag += ch
        print(f"[+] byte {i:3d}: {ch!r:5}  ->  {flag}")
        i += 1
    return flag


# ---------------------------------------------------------------------------
# pwntools glue: talk to the challenge's menu
# ---------------------------------------------------------------------------
def attack(path: str) -> None:
    context.log_level = "error"  # hide pwntools' "Starting process ..." noise
    io = process([path])

    def read_result() -> bytes:
        # Server prints: "Result: <hex>"
        io.recvuntil(b"Result: ")
        return bytes.fromhex(io.recvline().strip().decode())

    def encrypt_chosen(pt: bytes) -> bytes:
        """Menu option 1: encrypt our own plaintext."""
        io.sendlineafter(b"Choice? ", b"1")
        io.sendlineafter(b"Data? ", pt)
        return read_result()

    def encrypt_flag(index: int, length: int) -> bytes:
        """Menu option 2: encrypt flag[index:index+length]."""
        io.sendlineafter(b"Choice? ", b"2")
        io.sendlineafter(b"Index? ", str(index).encode())
        io.sendlineafter(b"Length? ", str(length).encode())
        return read_result()

    print("[*] Building codebook with the chosen-plaintext oracle ...")
    codebook = build_codebook(encrypt_chosen)
    print(f"[*] Codebook has {len(codebook)} entries")

    # AES_K(pad(b"")) = AES_K(0x10 * 16): what an out-of-range flag slice gives
    end_marker = encrypt_chosen(b"")

    print("[*] Recovering the flag byte by byte ...")
    flag = recover_flag(encrypt_flag, codebook, end_marker)

    io.sendlineafter(b"Choice? ", b"3")  # any other choice exits the loop
    io.close()
    print("\nFlag:", flag)


if __name__ == "__main__":
    default = "/challenge/run" if os.path.exists("/challenge/run") else "./run"
    attack(sys.argv[1] if len(sys.argv) > 1 else default)
