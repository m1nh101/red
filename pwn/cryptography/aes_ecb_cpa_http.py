#!/usr/bin/env python3
"""
AES-ECB Chosen-Plaintext Attack (CPA) over HTTP -- solution & explanation
=========================================================================

The challenge (`run`)
---------------------
This version is a small Flask web app instead of a command-line menu:

    key    = get_random_bytes(16)                 # one secret AES-128 key
    cipher = AES.new(key, AES.MODE_ECB)           # ECB: no IV, deterministic
    db: secrets(flag)                             # the flag lives in a table

    GET /?query=<Q>  ->  sql = f"SELECT {Q} FROM secrets"
                         pt  = db.execute(sql).fetchone()[0]   # a string
                         ct  = cipher.encrypt(pad(pt, 16))
                         return ct.hex()

So the server hands us an *encryption oracle* driven by SQL: whatever string
our `query` makes the database return gets encrypted under the secret key and
echoed back as hex. We never see the key and cannot ask for a decryption.

The `query` text is spliced straight into the SQL, i.e. a classic SQL
injection. We don't need it to dump the flag directly (ECB does that for us) --
we only need two kinds of SELECT:

    * CHOSEN plaintext : SELECT char(66)        -> the string "B"
    * FLAG plaintext   : SELECT substr(flag,i,1)-> the i-th byte of the flag

Both are encrypted with the SAME key, which is the whole point.

Why ECB leaks (the CPA idea)
----------------------------
ECB (Electronic Code Book) cuts the padded plaintext into 16-byte blocks and
encrypts each one independently with the same key:  C_i = AES_K(P_i). There is
no IV/nonce/chaining, so encryption is DETERMINISTIC:

    P == P'   <=>   AES_K(P) == AES_K(P')

Equal plaintext blocks always produce equal ciphertext blocks. If we can make
the server encrypt plaintext we choose, we can build our own "code book"
mapping ciphertext -> plaintext, then look the flag up in it.

PKCS#7 padding detail
---------------------
`pad(x, 16)` appends N bytes of value N up to the block size:

    pad(b"B") = b"B" + b"\\x0f"*15     -> exactly ONE 16-byte block
    pad(b"")  = b"\\x10"*16            -> also one block (a full pad block)

Encrypting a single byte `c` therefore yields ONE block AES_K(c || 0f*15) that
depends only on `c`. That single block is the key we store in the codebook.

The attack (codebook / dictionary CPA)
--------------------------------------
    1. Build a codebook with the chosen-plaintext oracle:
           for every candidate byte c:  book[ first_block(AES_K(pad(c))) ] = c
    2. Pull the flag one byte at a time with the flag oracle:
           ct = AES_K(pad(flag[i])) ; flag[i] = book[first_block(ct)]
    3. Stop at the end: substr(flag, i, 1) past the end returns "" -> the
       empty-string ciphertext AES_K(pad(b"")), which we recognise as our
       stop marker.

Cost: ~94 requests for the codebook + 1 request per flag byte. No key
recovery, no brute-forcing AES -- just matching ciphertext blocks.

Lesson
------
Never use ECB for anything with structure or secrets. Use a randomized mode:
CBC with a random IV, or (better) an AEAD such as AES-GCM / ChaCha20-Poly1305
with a unique nonce, so encrypting the same plaintext twice gives different
ciphertexts and no codebook can be built.

Usage
-----
    python3 aes_ecb_cpa_http.py [BASE_URL]
    # default BASE_URL: http://challenge.localhost:80/
"""

import re
import string
import sys

import requests

BLOCK_SIZE = 16
DEFAULT_URL = "http://challenge.localhost:80/"

# The server embeds the ciphertext as:  <b>Results:</b><pre>DEADBEEF...</pre>
RESULT_RE = re.compile(r"<b>Results:</b><pre>([0-9a-fA-F]*)</pre>")


# ---------------------------------------------------------------------------
# The SQL-injection oracle: send a `query`, get back the ciphertext bytes
# ---------------------------------------------------------------------------
def make_oracle(base_url: str):
    """
    Return a function `oracle(query)` that performs the SQL injection

        SELECT <query> FROM secrets

    on the server, and returns the full AES-ECB ciphertext of the padded
    result as raw bytes.
    """
    session = requests.Session()

    def oracle(query: str) -> bytes:
        resp = session.get(base_url, params={"query": query})
        resp.raise_for_status()
        match = RESULT_RE.search(resp.text)
        if not match:
            raise RuntimeError(
                f"No ciphertext in response for query={query!r}:\n{resp.text}"
            )
        return bytes.fromhex(match.group(1))

    return oracle


# ---------------------------------------------------------------------------
# Step 1: build the codebook  (first ciphertext block -> plaintext character)
# ---------------------------------------------------------------------------
def build_codebook(oracle) -> dict[bytes, str]:
    """
    Ask the server to encrypt every candidate character and remember the
    block it produces.

    We select each character with SQLite's `char(N)` function rather than a
    quoted literal like 'A'. char(65) -> "A" avoids any quoting/escaping
    headaches (e.g. selecting a literal single quote) and keeps the injection
    trivially clean.

    Whitespace is skipped: a flag won't contain spaces/tabs/newlines, and
    keeping only visible characters makes the codebook unambiguous.
    """
    candidates = [c for c in string.printable if not c.isspace()]

    codebook: dict[bytes, str] = {}
    for c in candidates:
        ct = oracle(f"char({ord(c)})")        # SELECT char(N) -> one char
        codebook[ct[:BLOCK_SIZE]] = c         # key on the FIRST block only
    return codebook


# ---------------------------------------------------------------------------
# Step 2: recover the flag one byte at a time using the codebook
# ---------------------------------------------------------------------------
def recover_flag(oracle, codebook: dict[bytes, str], end_marker: bytes) -> str:
    """
    `substr(flag, i, 1)` returns the i-th byte of the flag (SQLite is
    1-indexed). Past the end of the flag it returns the empty string, whose
    ciphertext equals `end_marker` -- that is our stop signal.
    """
    flag = ""
    i = 1  # SQLite substr() positions start at 1
    while True:
        ct = oracle(f"substr(flag,{i},1)")[:BLOCK_SIZE]

        if ct == end_marker:
            break

        ch = codebook.get(ct)
        if ch is None:
            # A byte we didn't put in the codebook (unlikely for a normal flag).
            ch = "?"
            print(f"[!] byte {i:3d}: not in codebook (block={ct.hex()})")
        flag += ch
        print(f"[+] byte {i:3d}: {ch!r:5}  ->  {flag}")
        i += 1
    return flag


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
def attack(base_url: str) -> None:
    oracle = make_oracle(base_url)

    print(f"[*] Target: {base_url}")
    print("[*] Building codebook with the chosen-plaintext oracle ...")
    codebook = build_codebook(oracle)
    print(f"[*] Codebook has {len(codebook)} entries")

    # AES_K(pad(b"")) -- the ciphertext of an empty result. substr() past the
    # end of the flag returns "", so this block tells us when to stop.
    end_marker = oracle("substr(flag,99999,1)")[:BLOCK_SIZE]

    print("[*] Recovering the flag byte by byte ...")
    flag = recover_flag(oracle, codebook, end_marker)

    print("\nFlag:", flag)


if __name__ == "__main__":
    attack(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_URL)
