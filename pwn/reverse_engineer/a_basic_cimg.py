#!/usr/bin/env python3
"""Solver for the `a basic cIMG` challenge (C and Python variants).

Builds header + version + width + height metadata followed by width*height
4-byte pixels, then runs the challenge on the resulting file.
"""

import argparse
import os
import struct
import subprocess

DEFAULT_CHALLENGE_PATH = '/challenge/cimg'
DEFAULT_MAGIC_FILE = '/home/hacker/solution.cimg'
PIXEL = b'\x8C\x1D\x40\x41'  # 4-byte pixel

EPILOG = """packed fields use FORMAT:VALUE, i.e. struct.pack(FORMAT, VALUE).

examples:
  C variant:      %(prog)s --header cIMG --version '<H:2' --width '<B:0x33' --height 'B7x:0x18'
  Python variant: %(prog)s --header cIMG --version '<B:2' --width 'B7x:0x1e' --height 'B3x:0x14'
"""


def parse_header(value: str) -> bytes:
    """Parse a header given as plain text (e.g. cIMG) or 0x-prefixed hex (e.g. 0x63494d47)."""
    if value.lower().startswith('0x'):
        try:
            return bytes.fromhex(value[2:])
        except ValueError as e:
            raise argparse.ArgumentTypeError(f'invalid hex header {value!r}: {e}')
    try:
        return value.encode('latin-1')
    except UnicodeEncodeError as e:
        raise argparse.ArgumentTypeError(f'header {value!r} must be single-byte characters: {e}')


def parse_packed(value: str) -> tuple[bytes, int]:
    """Parse FORMAT:VALUE (e.g. '<B:0x30') into (struct.pack(FORMAT, VALUE), VALUE)."""
    fmt, sep, num = value.partition(':')
    if not sep or not fmt or not num:
        raise argparse.ArgumentTypeError(f"expected FORMAT:VALUE (e.g. '<B:0x30'), got {value!r}")
    try:
        number = int(num, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f'invalid integer {num!r} in {value!r}')
    try:
        packed = struct.pack(fmt, number)
    except struct.error as e:
        raise argparse.ArgumentTypeError(f'cannot pack {value!r}: {e}')
    return packed, number


def build_payload(args: argparse.Namespace) -> bytes:
    version, _ = args.version
    width, width_value = args.width
    height, height_value = args.height

    metadata = args.header + version + width + height
    data = PIXEL * width_value * height_value
    return metadata + data


def run(challenge_path: str, magic_file: str, payload: bytes) -> None:
    # Write magic file
    with open(magic_file, 'wb') as f:
        f.write(payload)

    # Run the process
    output = subprocess.run(
        [challenge_path, magic_file],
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
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--header', required=True, type=parse_header,
                        help='magic header as text (cIMG) or hex (0x63494d47)')
    parser.add_argument('--version', required=True, type=parse_packed, metavar='FMT:VALUE',
                        help="version field, e.g. '<H:1'")
    parser.add_argument('--width', required=True, type=parse_packed, metavar='FMT:VALUE',
                        help="width field, e.g. '<B:0x19'")
    parser.add_argument('--height', required=True, type=parse_packed, metavar='FMT:VALUE',
                        help="height field, e.g. '<I:0xb'")
    parser.add_argument('--challenge-path', default=DEFAULT_CHALLENGE_PATH,
                        help=f'challenge binary (default: {DEFAULT_CHALLENGE_PATH})')
    parser.add_argument('--magic-file', default=DEFAULT_MAGIC_FILE,
                        help=f'output solution file (default: {DEFAULT_MAGIC_FILE})')
    args = parser.parse_args()

    run(args.challenge_path, args.magic_file, build_payload(args))


if __name__ == '__main__':
    main()
