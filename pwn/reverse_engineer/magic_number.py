#!/usr/bin/env python3
"""Solver for the `magic number` cIMG challenge (C and Python variants).

Writes a file containing only the magic header and runs the challenge on it.
"""

import argparse
import os
import subprocess

DEFAULT_CHALLENGE_PATH = '/challenge/cimg'
DEFAULT_MAGIC_FILE = '/home/hacker/solution.cimg'

EPILOG = """examples:
  C variant:      %(prog)s --header '<MAG'
  Python variant: %(prog)s --header 'cn~R'
  hex header:     %(prog)s --header 0x3c4d4147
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


def build_payload(args: argparse.Namespace) -> bytes:
    return args.header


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

    print(output.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--header', required=True, type=parse_header,
                        help='magic header as text (cIMG) or hex (0x63494d47)')
    parser.add_argument('--challenge-path', default=DEFAULT_CHALLENGE_PATH,
                        help=f'challenge binary (default: {DEFAULT_CHALLENGE_PATH})')
    parser.add_argument('--magic-file', default=DEFAULT_MAGIC_FILE,
                        help=f'output solution file (default: {DEFAULT_MAGIC_FILE})')
    args = parser.parse_args()

    run(args.challenge_path, args.magic_file, build_payload(args))


if __name__ == '__main__':
    main()
