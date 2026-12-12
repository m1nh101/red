#!/usr/bin/env python3
"""
Schrodinger's Binary - rerange.org

The program calls IsDebuggerPresent three times. To output the flag, the first
call must report a debugger, and the remaining two must report no debugger.

There are two ways to get the flag:

1. Static: reverse the flag function
   Reverse the flag function in the binary and reimplement it in Python.
   This is what get_flag() does, so the binary does not need to be run.

2. Dynamic: use a Windows debugger (e.g. x64dbg)
   Run the program under the debugger and set a breakpoint on
   IsDebuggerPresent. Its return value is in RAX (nonzero = debugger present,
   0 = not present).

   Call     Action                                          Result
   -------  ----------------------------------------------  ------
   1st      Do not modify any register. This call checks    TRUE
            that the program is run with a debugger.
   2nd,3rd  Stop at the `ret` instruction inside            FALSE
            IsDebuggerPresent, before it executes, and
            set RAX to 0.

   Set RAX at the `ret`, not at function entry: the function body writes the
   return value to RAX and would overwrite an earlier change.

   Continue execution after the third call, and the program outputs the flag.
"""

def get_flag() -> None:
    """
    Decrypt and print the flag (method 1 in the module docstring).

    Each of the 32 bytes is decrypted with XOR:

        flag[i] = CIPHER[i] ^ ks(KEY) ^ ((i * 0x1F + 7) & 0xFF)

    ks() is a 32-bit linear congruential generator (LCG) seeded with
    0x13579BDF. Each call updates the state and returns its top 8 bits.
    """

    CIPHER = b'\x0d\xea\x74\x35\x4c\xb2\xa8\xf9\xdc\x79\x22\xdf\x44\xd4\x28\xcd\x77\xf0\xb7\x8f\x58\x9a\xcd\x25\x3c\xa0\xdc\x69\x89\x79\x96\x71'
    flag = bytearray()

    KEY = [0x13579BDF]
    def ks(k):
        k[0] = (k[0] * 0x19660d + 0x3c6ef35f ) & 0xFFFFFFFF
        return k[0] >> 0x18

    def to_signed_char(value):
        value &= 0xFF
        return value - 256 if value >= 128 else value

    for i in range(0x20):
        c = to_signed_char(i * 0x1F + 7) 
        p1 = CIPHER[i]
        p2 = ks(KEY)

        result = (c ^ p1 ^ p2) & 0xFF
        flag.append(result)

    print(flag.decode())




if __name__ == '__main__':
    get_flag()