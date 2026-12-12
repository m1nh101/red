#!/usr/bin/env python3

import argparse
import os
import struct
import subprocess
import sys

CHALLENGE_PATH = '/challenge/cimg'
MAGIC_FILE = '/home/hacker/solution.cimg'
MAGIC_HEADER = b'cIMG'
VERSION = struct.pack('<H', 0x2)
WIDTH = struct.pack('<B', 0x4)
HEIGHT = struct.pack('<B', 0x1)
X86_PIXELS = [
    (89, 157, 130, 'c'),
    (17, 78, 37, 'I'),
    (39, 225,  183, 'M'),
    ( 234, 109, 205, 'G'),
]
C_PIXELS = [
    (109, 231, 222, 'c'),
    (104, 230, 137, 'I'),
    (132, 194,  24, 'M'),
    ( 72, 115, 123, 'G'),
]


def build_data(pixels):
    data = b''.join(struct.pack('<BBBB', r, g, b, ord(ch)) for r, g, b, ch in pixels)
    payload = MAGIC_HEADER + VERSION + WIDTH + HEIGHT + data

    return payload

def write_cimg(data) -> None:
    with open(MAGIC_FILE, 'wb') as f:
        f.write(data)

def resolve():
    output = subprocess.run(
        [CHALLENGE_PATH, MAGIC_FILE],
        capture_output=True,
        text=True,
        env=os.environ.copy()
    )
    
    if output.stderr.strip():
        print(output.stderr)
    elif output.stdout.strip():
        print(output.stdout)
    else:
        print("Solution not working!")

def main() -> None:
    parser = argparse.ArgumentParser(description='Solve the Internal State Mini cIMG challenge.')
    parser.add_argument('--x86', action='store_true',
                        help='use the x86 variant pixels (default: C variant)')
    args = parser.parse_args()

    pixels = X86_PIXELS if args.x86 else C_PIXELS
    write_cimg(build_data(pixels))
    resolve()

if __name__ == '__main__':
    main()