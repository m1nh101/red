# Reverse Engineering: cIMG challenges

Each challenge has one solver script. The script builds a `.cimg` file from command-line arguments, saves it, and runs the challenge binary on it. To switch between the **C** and **Python** versions of a challenge, change the arguments.

The original `*_c.py` / `*_python.py` scripts are still in this folder for reference.

## Common options

| Option | Required | Format | Example |
|---|---|---|---|
| `--header` | yes | Plain text, or hex with a `0x` prefix | `cIMG`, `0x3c4d4147` |
| `--version` | yes* | `FORMAT:VALUE`, packed with `struct.pack(FORMAT, VALUE)` | `'<H:1'` |
| `--width` | yes* | `FORMAT:VALUE` | `'<B:0x33'`, `'B7x:0x1e'` |
| `--height` | yes* | `FORMAT:VALUE` | `'<I:0xb'` |
| `--challenge-path` | no | Path to the challenge binary | default `/challenge/cimg` |
| `--magic-file` | no | Path the solution file is written to | default `/home/hacker/solution.cimg` |

\* Only scripts that build full metadata use these options: metadata and data, behold the cIMG, input restrictions, and a basic cIMG.

`VALUE` can be decimal (`11`) or hex (`0xb`). Put arguments in single quotes, because `<`, `(` and `%` are special characters in the shell.

Run `python3 <script>.py --help` to see the options and examples for any script.

## Magic number

```bash
# C
python3 magic_number.py --header '<MAG'

# Python
python3 magic_number.py --header 'cn~R'
```

## Reading endianness

```bash
# C
python3 reading_endianless.py --header 0x3c4d4147

# Python
python3 reading_endianless.py --header 0x7b4f6e72
```

> The original `reading_endianless_python.py` wrote its file to `/home/challenge/solution.cimg`. If you need that path, add `--magic-file /home/challenge/solution.cimg`.

## Version information

This challenge has a single script for both variants and takes no arguments:

```bash
python3 version_info_python_c.py
```

## Metadata and data

```bash
# C
python3 metadata_and_data.py --header '(Nnr' --version '<H:1' --width 'B3x:0x40' --height 'B3x:0xc'

# Python
python3 metadata_and_data.py --header 'co%r' --version '<H:1' --width 'B7x:0x50' --height '<I:0xd'
```

## Behold the cIMG

```bash
# C
python3 behold_the_cimg.py --header cIMG --version '<B:1' --width '<H:0x19' --height '<I:0xb'

# Python
python3 behold_the_cimg.py --header cIMG --version '<H:1' --width '<I:0x19' --height '<B:0xb'
```

## Input restrictions

```bash
# C
python3 input_restrictions.py --header cIMG --version '<H:1' --width '<B:0x47' --height '<Q:0x15'

# Python
python3 input_restrictions.py --header cIMG --version '<B:1' --width '<B:0x3b' --height '<B:0x11'
```

## A basic cIMG

```bash
# C
python3 a_basic_cimg.py --header cIMG --version '<H:2' --width '<B:0x33' --height 'B7x:0x18'

# Python
python3 a_basic_cimg.py --header cIMG --version '<B:2' --width 'B7x:0x1e' --height 'B3x:0x14'
```

## Internal State Mini

The Python variant needs no arguments. Add `--c` for the C variant:

```bash
# x86
python3 internal_state_mini.py --x86

# C
python3 internal_state_mini.py
```


## Internal State

The Python variant needs no arguments. Add `--x86` for the X86 variant:

```bash
# x86
python3 internal_stat.py --x86

# C
python3 internal_state.py
```


