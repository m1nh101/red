# Reverse engineering for beginners: solving a cIMG level from its source

A step-by-step guide to the cIMG **internal state mini** challenge
(`pwn/reverse_engineer/cimg.c`). It shows how to go from "I don't understand this check"
to a working `.cimg` file. Each step is a method you can reuse on the next cIMG levels and
on other "make the program print the flag" challenges.

Everything below was checked by compiling `cimg.c` locally with `gcc` and running it.

---

## 1. Start from the goal and work backwards

Don't read the program from top to bottom. Find the line that gives you the flag, then
collect every condition that can stop you from reaching it.

```c
if (won)
    win();          // win() opens /flag and prints it
```

`won` starts at `1`. Search for every line that sets `won = 0`. Each one is a constraint
on your input:

| # | Where | Condition that makes you lose |
|---|---|---|
| 1 | header check | magic is not `cIMG` → `exit` |
| 2 | version check | `version != 2` → `exit` |
| 3 | `read_exact` | the file is shorter than `width*height*4` bytes → `exit` |
| 4 | character check | any `ascii` byte outside `0x20`–`0x7e` → `exit` |
| 5 | pixel count | `cimg.num_pixels != sizeof(desired_output) / sizeof(term_pixel_t)` |
| 6 | compare loop | the character in `framebuffer[i]` differs from the one in `desired_output[i]` |
| 7 | compare loop | the full 24 bytes of a non-space pixel differ (`memcmp`) |

Once this table is done, you no longer need to understand the whole program. You only need
an input that passes all 7 rows.

---

## 2. Read the file format: what bytes the program expects

### 2.1 The header

```c
struct cimg_header
{
    char magic_number[4];
    uint16_t version;
    uint8_t width;
    uint8_t height;
} __attribute__((packed));
```

`__attribute__((packed))` means the compiler adds **no padding** between fields, so the
header in the file is exactly the fields laid out one after another:

| Offset | Field | C type | Size | Python `struct` format |
|---|---|---|---|---|
| 0 | `magic_number` | `char[4]` | 4 | `4s` (or just `b'cIMG'`) |
| 4 | `version` | `uint16_t` | 2 | `<H` |
| 6 | `width` | `uint8_t` | 1 | `<B` |
| 7 | `height` | `uint8_t` | 1 | `<B` |
| | **total** | | **8** | `'<4sHBB'` |

`<` means **little-endian**, the byte order x86 uses. A `uint16_t` value of `2` is stored as
the bytes `02 00`, not `00 02`.

> Rule of thumb: `uint8_t` → `B`, `uint16_t` → `H`, `uint32_t`/`unsigned` → `I`,
> `uint64_t` → `Q`. Always add `<` for x86 binaries.

The header is read in one go:

```c
read_exact(0, &cimg.header, sizeof(cimg.header), ...);   // reads 8 bytes
```

### 2.2 The pixel data

```c
typedef struct { uint8_t r, g, b, ascii; } pixel_color_t;
typedef pixel_color_t pixel_t;            // 4 bytes per pixel

unsigned long data_size = width * height * sizeof(pixel_t);
read_exact(0, data, data_size, ...);
```

So right after the 8-byte header come `width * height` pixels of 4 bytes each, **in the
order r, g, b, ascii**. If the file is shorter than that, `read_exact` exits.

Each `ascii` byte must be printable (`0x20` space up to `0x7e` `~`), or the program exits
before it reaches the win check.

---

## 3. The confusing check: `sizeof(desired_output) / sizeof(term_pixel_t)`

```c
if (cimg.num_pixels != sizeof(desired_output) / sizeof(term_pixel_t))
    won = 0;
```

Split it into three parts.

### 3.1 Left side: `cimg.num_pixels`

Look for where it is assigned. It is in `initialize_framebuffer`:

```c
cimg->num_pixels = CIMG_FRAMEBUFFER_PIXELS(cimg);   // = width * height
```

So the left side is simply **width × height**, which comes from your header.

### 3.2 `sizeof(term_pixel_t)`: one "terminal pixel" is 24 bytes

A `term_pixel_t` is the text that makes a terminal print one coloured character, using an
ANSI escape code:

```
\x1b[38;2;  109  ;  231  ;  222  m  c  \x1b[0m
└──7───┘  └3┘  1  └3┘  1  └3┘  1  1  └──4──┘   = 24 bytes
color_set  r   s1  g   s2  b   m  c  color_reset
```

| Part | Text | Bytes |
|---|---|---|
| `color_set` | `ESC [ 3 8 ; 2 ;` | 7 |
| `r` | 3 digits, `%03d` | 3 |
| `s1` | `;` | 1 |
| `g` | 3 digits | 3 |
| `s2` | `;` | 1 |
| `b` | 3 digits | 3 |
| `m` | `m` | 1 |
| `c` | the character | 1 |
| `color_reset` | `ESC [ 0 m` | 4 |
| **total** | | **24** |

`\x1b` (ESC) is **one** byte, even though it takes 4 characters to write in source code.

### 3.3 `sizeof(desired_output)`: count the bytes of the string

```c
char desired_output[] = "\x1b[38;2;109;231;222mc\x1b[0m"
                        "\x1b[38;2;104;230;137mI\x1b[0m"
                        "\x1b[38;2;132;194;024mM\x1b[0m"
                        "\x1b[38;2;072;115;123mG\x1b[0m"
                        "\x00";
```

(The original is one long line. It is split here so it's easier to read.)

- 4 coloured blocks × 24 bytes = **96**
- the explicit `"\x00"` at the end = **1**
- the hidden null terminator that C adds to every string literal = **1**
- `sizeof(desired_output)` = **98**

> `sizeof` on a `char x[] = "..."` array **includes** the trailing `\0`. `strlen` does not.
> This is a common beginner trap.

Now divide: `98 / 24` = 4.08…, and **C integer division drops the remainder**, so the result
is **4**.

### 3.4 Put it together

```c
if (width * height != 4)
    won = 0;
```

**The image must contain exactly 4 pixels.**

### 3.5 Don't guess: let the compiler tell you

When you aren't sure about a `sizeof`, copy the declaration into a small C file and print it:

```c
#include <stdio.h>
char desired_output[] = "\x1b[38;2;109;231;222mc\x1b[0m\x1b[38;2;104;230;137mI\x1b[0m\x1b[38;2;132;194;024mM\x1b[0m\x1b[38;2;072;115;123mG\x1b[0m\x00";
int main(void) { printf("%zu %zu\n", sizeof(desired_output), sizeof(desired_output) / 24); }
```

```bash
gcc check.c -o check && ./check
# 98 4
```

---

## 4. Choosing width and height

`width` and `height` are `uint8_t`, so each one is 0–255, and their product must be 4:

| width | height | Works? |
|---|---|---|
| 4 | 1 | yes (prints `cIMG` on one line) **← use this** |
| 2 | 2 | yes (prints `cI` / `MG`) |
| 1 | 4 | yes (prints one letter per line) |
| 8 | 1 | no: 8 pixels ≠ 4 |

### Why the shape doesn't matter, only the product

In `display()`, data pixel `(x, y)` is written to framebuffer slot `y*width + x`:

```c
idx = y * width + (x % width);                       // = y*width + x
memcpy(framebuffer[idx % num_pixels].data, emit_tmp, 24);
```

The win loop then compares `framebuffer[i]` with `desired_output[i]` for `i = 0..3`, also
using the **flat index**. Row and column are never compared, so any shape with 4 pixels
puts the same 4 pixels into slots 0, 1, 2, 3 in the same order. Pick 4×1 because it matches
how `desired_output` looks: one line reading `cIMG`.

All three valid shapes were tested against the locally compiled `cimg.c`, and each one
reached `win()`. 8×1 did not.

---

## 5. The compare loop: the colours must match exactly

```c
for (int i = 0; i < num_pixels && i < 4; i++) {
    if (framebuffer[i].str.c != desired[i].str.c)           // the character must match
        won = 0;
    if (framebuffer[i].str.c != ' ' &&
        framebuffer[i].str.c != '\n' &&
        memcmp(framebuffer[i].data, desired[i].data, 24))   // whole 24 bytes must match
        won = 0;
}
```

- The **character** must always match.
- For any pixel that isn't a space, all **24 bytes** must match, which includes the
  `r;g;b` digits. So the colours have to be exactly right, not just the letters.

The framebuffer text is produced with `"%03d"`, so the number 24 becomes the text `024`.
That's why the target string contains `024` and `072`. **They are decimal numbers padded
with zeros, not octal.** In your payload, write `24` and `72`, not `0o24`.

---

## 6. Extracting the pixel values

Read each block of `desired_output` as `r ; g ; b m CHAR`:

| i | r | g | b | ascii |
|---|---|---|---|---|
| 0 | 109 | 231 | 222 | `c` |
| 1 | 104 | 230 | 137 | `I` |
| 2 | 132 | 194 | 24 | `M` |
| 3 | 72 | 115 | 123 | `G` |

Copying by hand is easy to get wrong on bigger images. Let Python parse the string instead.
Python understands the same `\x1b` escapes as C:

```python
import re

desired = b"\x1b[38;2;109;231;222mc\x1b[0m\x1b[38;2;104;230;137mI\x1b[0m\x1b[38;2;132;194;024mM\x1b[0m\x1b[38;2;072;115;123mG\x1b[0m\x00"

pixels = [(int(r), int(g), int(b), c.decode())
          for r, g, b, c in re.findall(rb"\x1b\[38;2;(\d{3});(\d{3});(\d{3})m(.)", desired)]
print(pixels)
# [(109, 231, 222, 'c'), (104, 230, 137, 'I'), (132, 194, 24, 'M'), (72, 115, 123, 'G')]
```

`int("024")` is `24`. Python's `int()` on a string treats it as decimal, which is what you want.

---

## 7. Building the payload

Complete solver, a fixed version of `pwn/reverse_engineer/internal_state_mini.py`:

```python
#!/usr/bin/env python3
import os
import struct
import subprocess

CHALLENGE_PATH = '/challenge/cimg'
MAGIC_FILE = '/home/hacker/solution.cimg'

if __name__ == '__main__':          # NOT '__name__' (see the note below)
    magic_number = b'cIMG'
    version = struct.pack('<H', 2)
    width   = struct.pack('<B', 4)
    height  = struct.pack('<B', 1)

    pixels = [
        (109, 231, 222, 'c'),
        (104, 230, 137, 'I'),
        (132, 194,  24, 'M'),
        ( 72, 115, 123, 'G'),
    ]
    data = b''.join(struct.pack('<BBBB', r, g, b, ord(ch)) for r, g, b, ch in pixels)

    payload = magic_number + version + width + height + data

    with open(MAGIC_FILE, 'wb') as f:
        f.write(payload)

    output = subprocess.run([CHALLENGE_PATH, MAGIC_FILE],
                            capture_output=True, text=True, env=os.environ.copy())
    print(output.stdout or output.stderr or "Solution not working!")
```

> **Bug to watch for:** `if __name__ == '__name__':` is always false, so the script silently
> does nothing. The correct guard is `if __name__ == '__main__':`.

### What the file should look like

The file is 24 bytes: an 8-byte header plus 4 pixels × 4 bytes.

```
$ xxd /home/hacker/solution.cimg
00000000: 6349 4d47 0200 0401 6de7 de63 68e6 8949  cIMG....m..ch..I
00000010: 84c2 184d 4873 7b47                      ...MHs{G
```

| Bytes | Meaning |
|---|---|
| `63 49 4d 47` | magic `cIMG` |
| `02 00` | version 2, little-endian |
| `04` | width 4 |
| `01` | height 1 |
| `6d e7 de 63` | pixel 0: r=109 g=231 b=222 `c` |
| `68 e6 89 49` | pixel 1: r=104 g=230 b=137 `I` |
| `84 c2 18 4d` | pixel 2: r=132 g=194 b=24 `M` |
| `48 73 7b 47` | pixel 3: r=72 g=115 b=123 `G` |

Always run `xxd` on your file. It is the quickest way to spot a wrong size, a wrong byte
order or a missing field. If `xxd` isn't installed (it isn't in this devcontainer), use
`od -An -tx1 solution.cimg`, which prints the same bytes.

---

## 8. Testing locally before using the real binary

You have the source, so compile it and experiment freely:

```bash
gcc -w pwn/reverse_engineer/cimg.c -o /tmp/cimg
/tmp/cimg solution.cimg
```

How to read the result:

| Output | Meaning |
|---|---|
| `ERROR: Failed to open the flag ... Your effective user id is not 0!` | **You won.** `win()` ran; your local copy just isn't setuid root. Run the real `/challenge/cimg` now. |
| Coloured `cIMG` printed and nothing else | You passed parsing but failed the win checks: wrong size, wrong colour or wrong character. |
| `ERROR: Invalid magic number!` / `Unsupported version!` | Header bytes are wrong (check endianness and field size). |
| `ERROR: Failed to read data!` | The file is shorter than `width*height*4` bytes of pixels. |
| `ERROR: Invalid character 0x..` | An `ascii` byte is outside `0x20`–`0x7e` (often caused by r,g,b,ascii in the wrong order). |

To see the escape codes the program prints instead of colours, pipe the output through
`cat -v`:

```bash
/tmp/cimg solution.cimg | cat -v
# ^[[38;2;109;231;222mc^[[0m^[[38;2;104;230;137mI^[[0m...
```

Compare that line with `desired_output` character by character.

---

## 9. Common beginner mistakes

- [ ] **Wrong field size.** Packing `width` as `<H` or `<I` when the struct says `uint8_t`
      shifts every following byte.
- [ ] **Wrong endianness.** Writing `00 02` for version 2 instead of `02 00`.
- [ ] **Forgetting the hidden `\0`** when working out `sizeof` of a string literal.
- [ ] **Forgetting that integer division truncates.** `98 / 24` is `4`, not `4.08`.
- [ ] **Reading `024` as octal.** It's `%03d` padding, so it means decimal 24.
- [ ] **Pixel bytes in the wrong order.** It's `r, g, b, ascii`, matching the struct.
- [ ] **Matching only the letters.** `memcmp` also checks the colours.
- [ ] **A wrong `__main__` guard**, so the script never runs.
- [ ] **A wrong file extension.** The binary requires the filename to end in `.cimg`.

---

## 10. Reusable checklist for the next cIMG levels

1. Find `win()` and every `won = 0` / `exit`. Write them as a table of constraints.
2. Write down the exact byte layout of each struct you have to supply: offset, size, type
   and `struct` format. Check for `packed`.
3. For every `sizeof`, `#define` or macro in a condition, **expand it by hand**, then check
   it with a tiny C program.
4. Find where each variable in a condition is **assigned**, not just where it is used.
5. Work out the simplest input that meets all constraints (for example, the 4×1 shape).
6. Generate data with a script (regex or parsing) rather than copying it by hand.
7. Check the file with `xxd`, then test against a locally compiled binary before the real one.
