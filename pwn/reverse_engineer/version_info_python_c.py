#!/usr/bin/env python3

import os
import subprocess

CHALLENGE_PATH = '/challenge/cimg'
MAGIC_FILE = '/home/hacker/solution.cimg'

if __name__ == '__main__':

    header = b'(Nmg'
    version = b'\x74' + b'\x00' * 7
    metadata = header + version

    # Write magic file
    with open(MAGIC_FILE, 'wb') as f:
        f.write(metadata)

    # Run the process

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