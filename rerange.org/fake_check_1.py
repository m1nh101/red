#!/usr/bin/env python3
"""Recover the flag by repeating what set_flag() does in tmp/rev_c.c.

set_flag() is the DECRYPTION routine:

    DAT_00102040 (encrypted bytes) --> set_flag() --> buffer (plaintext flag)

So we run the same operations in the same order as the C code. We do not invert
them. For each byte:

    1. Rotate right by (i % 5) + 1 bits
    2. Subtract key_1[i % 4]
    3. XOR with key_2[i % 5]

set_flag() first checks buffer_length < 0x21 (33), because it writes 32 flag
bytes plus a final '\\0'. Python does not need that check or the '\\0'.
"""

# DAT_00102040: 32 (0x20) encrypted bytes, one for each pass of the C loop.
DATA_00102040 = b'\x20\x6e\xa0\xd9\x1a\x08\x01\x71\xa3\xbc\xc3\xd9\x23\x76\x34\xef\xf1\xa2\x80\x16\xc1\x31\x18\x55\x3a\xad\x05\x1a\xe3\x9f\x07\xad'
# DAT_0010203c: 4-byte key used for the subtraction.
DATA_0010203C = b'\x19\x42\xe7\x2a'
# DAT_00102037: 5-byte key used for the XOR.
DATA_00102037 = b'\xa5\x3c\x7f\x12\xd9'


def ror(value: int, count: int) -> int:
    """Rotate an 8-bit value right, like ror() in the C code.

    C code:
        (uint)value << (8 - (rotation & 7) & 0x1f)
        | (int)(uint)value >> (rotation & 7)

    - rotation & 7 keeps the count between 0 and 7, as a byte has 8 bits.
    - value >> count moves the bits right. The lowest bits fall off.
    - value << (8 - count) puts those lost bits back at the top.
    - | joins the two parts.
    - In C, '-' runs before '&', so the left shift count is
      (8 - (rotation & 7)) & 0x1f. 0x1f is the CPU's 32-bit shift-count mask.
      Here the count is always from 1 to 8, so the mask changes nothing.

    The C function returns a 32-bit uint, so it can have extra bits above the
    low 8. set_flag() removes them with (char)uVar1. Here, & 0xFF does that.

    Example: ror(0x6E, 2)
        0x6E      = 01101110
        0x6E >> 2 = 00011011
        0x6E << 6 = 10000000  (low 8 bits only)
        result    = 10011011 = 0x9B

    Args:
        value (int): byte to rotate (0-255)
        count (int): number of bits to rotate by

    Returns:
        int: rotated byte (0-255)
    """
    count &= 7
    return ((value >> count) | (value << (8 - count))) & 0xFF


def decrypt(cipher: bytes, key_1: bytes, key_2: bytes) -> bytes:
    """Repeat the decryption loop from set_flag().

    Args:
        cipher (bytes): encrypted bytes (DAT_00102040)
        key_1 (bytes): subtraction key (DAT_0010203c)
        key_2 (bytes): XOR key (DAT_00102037)

    Returns:
        bytes: plaintext flag
    """
    result = bytearray()

    # C: for (index = 0; index < 0x20; index = index + 1)
    # cipher has 0x20 (32) bytes, so this loop also runs 32 times.
    for i, v in enumerate(cipher):

        # C: ((char)index - ((char)(index / 5 << 2) + (char)(index / 5))) + 1
        #
        # Let q = index / 5. This is integer division, like i // 5 in Python.
        #   q << 2           = q * 4
        #   (q << 2) + q     = q * 5
        #   index - (q * 5)  = index % 5
        # So the whole expression is (index % 5) + 1: 1, 2, 3, 4, 5, 1, 2, ...
        # Compilers often replace % with steps like these to avoid a slow
        # division instruction.
        rotation = (i % 5) + 1

        # Step 1 - C: uVar1 = ror((&DAT_00102040)[index], rotation)
        # (&DAT_00102040)[index] means "byte number index, counting from
        # address 0x102040". In Python, that byte is v.
        v = ror(v, rotation)

        # Steps 2 and 3 are on one line in C:
        #   buffer[index] = (char)uVar1 - (&DAT_0010203c)[(uint)index & 3]
        #                   ^ (&DAT_00102037)[index % 5];
        # In C, '-' runs before '^', so this means (uVar1 - key_1) ^ key_2.

        # Step 2 - subtract a byte of key_1.
        # i & 3 is the same as i % 4, so the 4 key bytes repeat.
        # C keeps only the low 8 bits when it stores the result in buffer.
        # Python ints do not wrap, so & 0xFF does it here:
        #   0x10 - 0x19 = -9, and -9 & 0xFF = 0xF7
        v = (v - key_1[i & 3]) & 0xFF

        # Step 3 - XOR with a byte of key_2. The 5 key bytes repeat.
        v ^= key_2[i % 5]

        # C: buffer[index] = ...
        result.append(v)

    # C then sets buffer[0x20] = '\0' to end the string. Python bytes store
    # their own length, so we do not add it.
    return bytes(result)


if __name__ == '__main__':
    flag = decrypt(cipher=DATA_00102040, key_1=DATA_0010203C, key_2=DATA_00102037)
    # Strict ASCII: any non-ASCII byte raises an error instead of printing as "�".
    print(flag.decode('ascii'))
