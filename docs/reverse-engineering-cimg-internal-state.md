# Solving cIMG "internal state" (the full 53×21 level)

A step-by-step guide to the cIMG **internal state** challenge
(`pwn/reverse_engineer/cimg.c`, solver `pwn/reverse_engineer/internal_state.py`).

This level is the big brother of the 4-pixel *internal state mini* level. The basics
(header layout, `packed`, `pixel_t`, `term_pixel_t`) are explained in
[reverse-engineering-cimg-beginner-guide.md](reverse-engineering-cimg-beginner-guide.md).
This guide focuses on what is new here and on **automating** the solution instead of typing
pixels by hand.

Everything below was checked by running the solver against the provided `cimg` binary and
against a `gcc` build of `cimg.c`.

---

## 1. Why the old script didn't work

The first `internal_state.py` was copied from the mini level:

```python
WIDTH  = struct.pack('<B', 0x35)   # 53
HEIGHT = struct.pack('<B', 0x15)   # 21
C_PIXELS = [ (109, 231, 222, ' '), ... ]   # only 4 pixels
```

The header promises 53 × 21 = **1113 pixels**, so the program tries to read
`1113 * sizeof(pixel_t) = 1113 * 4 = 4452` bytes:

```c
unsigned long data_size = cimg.header.width * cimg.header.height * sizeof(pixel_t);
read_exact(0, data, data_size, "ERROR: Failed to read data!", -1);
```

The file only had 4 × 4 = 16 bytes of data, so `read()` returned too few bytes and the
program exited with `ERROR: Failed to read data!`. Also, the 4 pixels had random colours and
space characters. Even with the right size, they could never match the target image.

**Lesson:** the width and height in the header must agree with the amount of data you send.
In this level the data also has to be the exact image.

---

## 2. Work backwards from `win()`

```c
if (won) win();
```

List everything that stops you from getting there:

| # | Code | What you need |
|---|---|---|
| 1 | magic check | first 4 bytes `cIMG` |
| 2 | `version != 2` | bytes 4–5 = `02 00` (`<H`) |
| 3 | `read_exact(... data_size ...)` | exactly `width*height*4` bytes of pixel data |
| 4 | `ascii < 0x20 \|\| ascii > 0x7e` | every character is printable |
| 5 | `num_pixels != sizeof(desired_output)/sizeof(term_pixel_t)` | `width*height == 1113` |
| 6 | `framebuffer[i].str.c != desired[i].str.c` | every character matches |
| 7 | `c != ' ' && memcmp(...)` | every **non-space** pixel matches all 24 bytes, colour included |

---

## 3. How many pixels? `sizeof(desired_output) / 24`

`desired_output` is a `char[]` initialised by a string literal, so its `sizeof` is:

```
(bytes in the literal)  +  1 (the implicit NUL the compiler adds)
```

The literal is 1113 terminal pixels of 24 bytes, plus an explicit `\x00` at the end:

```
1113 * 24 + 1 (explicit \x00) + 1 (implicit NUL) = 26714
26714 / 24 = 1113   (integer division drops the 2 extra bytes)
```

You don't have to count by hand. Ask the binary, which is not stripped:

```bash
$ nm -S cimg | grep desired_output
0000000000404020 000000000000685a D desired_output     # 0x685a = 26714
```

### Width and height

Only `width * height == 1113` is checked, but the image only looks right in the correct shape.
Look at the first row of `desired_output`: `.` + 51 × `-` + `.` = **53** characters.
Then 1113 / 53 = **21**. Both fit in a `uint8_t` (< 256), which is good, because
`width` and `height` are only 1 byte each.

---

## 4. How a file pixel ends up in the framebuffer

```c
idx = (0+y)*width + ((0+x) % width);          // = y*width + x
snprintf(emit_tmp, 25, "\x1b[38;2;%03d;%03d;%03dm%c\x1b[0m",
         data[y*width+x].r, data[y*width+x].g, data[y*width+x].b, data[y*width+x].ascii);
memcpy(framebuffer[idx % num_pixels].data, emit_tmp, 24);
```

The `(0+y)` and `% width` look scary, but they change nothing: `x < width` always, so
`idx = y*width + x`, which is the same index as the input pixel. **File pixel `i` →
framebuffer pixel `i`.** No shuffling, no offset. (Later cIMG levels change these
expressions, so always simplify them yourself.)

Each framebuffer entry is a 24-byte string:

```
\x1b[38;2;  RRR ; GGG ; BBB m  C  \x1b[0m
  7 bytes   3  1  3  1  3  1  1   4 bytes   = 24
```

`%03d` pads each colour to 3 digits (`5` → `005`). That's why every terminal pixel is
exactly 24 bytes. It also means we can turn each chunk back into numbers.

---

## 5. The comparison rule: spaces are lenient, everything else is exact

```c
if (fb[i].str.c != desired[i].str.c) won = 0;               // character always checked
if (fb[i].str.c != ' ' && fb[i].str.c != '\n' &&
    memcmp(fb[i].data, desired[i].data, 24)) won = 0;        // full 24 bytes for non-spaces
```

- For a **space**, only the character is compared, so any colour works.
- For any **other character** (`.`, `-`, `|`, `_`, `/` ...), the whole 24 bytes must match,
  which means the exact R, G and B.

The simplest correct approach is to copy **every** pixel's colour exactly. Then you
don't have to think about which pixels are lenient.

---

## 6. Extract the pixels automatically

1113 pixels is far too many to type by hand. Each 24-byte chunk follows a fixed pattern, so
one regex reverses it:

```python
PIXEL_RE = re.compile(rb'\x1b\[38;2;(\d{3});(\d{3});(\d{3})m(.)\x1b\[0m', re.S)

for i in range(len(blob) // 24):
    r, g, b, ch = PIXEL_RE.fullmatch(blob[i*24:(i+1)*24]).groups()
    pixels.append((int(r), int(g), int(b), ch[0]))
```

`fullmatch` on each chunk also checks your assumptions. If any chunk didn't fit the pattern,
you'd know your understanding of the format is wrong.

You can get `blob` (the raw bytes of `desired_output`) from two places:

### 6.1 From the C source (`--source cimg.c`, default)

Regex out the string literal and let Python decode the C escapes:

```python
m = re.search(r'char desired_output\[\] = (".*?");\n', src, re.S)
blob = ast.literal_eval('b' + m.group(1)) + b'\x00'    # + implicit NUL, like sizeof
```

C and Python agree on the escapes used here (`\x1b`, `\\`, `\x00`), so `ast.literal_eval`
gives the same bytes the compiler would.

### 6.2 From the binary (`--from-binary`)

On the real challenge machine you may only have `/challenge/cimg`. Since the binary keeps
its symbols, read the bytes of `desired_output` straight out of the ELF:

```python
from elftools.elf.elffile import ELFFile
sym  = elf.get_section_by_name('.symtab').get_symbol_by_name('desired_output')[0]
addr, size = sym['st_value'], sym['st_size']          # 0x404020, 26714
# find the section containing addr, then seek to sh_offset + (addr - sh_addr)
```

(With pwntools: `e = ELF('cimg'); e.read(e.sym.desired_output, 26714)`.)

Reading from the binary is more reliable. You get exactly what the program compares against,
even if the source you were given is slightly different.

---

## 7. Build the file

```python
header = b'cIMG' + struct.pack('<HBB', 2, 53, 21)                 # 8 bytes
data   = b''.join(struct.pack('<BBBB', r, g, b, ch) for r, g, b, ch in pixels)  # 4452 bytes
```

Expected file size: **8 + 1113 × 4 = 4460 bytes**. Check it:

```bash
$ xxd solution.cimg | head -2
00000000: 6349 4d47 0200 3515 ffff ff2e ffff ff2d  cIMG..5........-
00000010: ffff ff2d ffff ff2d ffff ff2d ffff ff2d  ...-...-...-...-
```

(No `xxd`? Use `od -A x -t x1z -N 32 solution.cimg`.)

- `63 49 4d 47` = `cIMG`
- `02 00` = version 2 (little-endian)
- `35` = width 53, `15` = height 21
- `ff ff ff 2e` = white `.` (the top-left corner), then white `-` ...

---

## 8. Run it

```bash
cd pwn/reverse_engineer
python3 internal_state.py                       # read desired_output from cimg.c
python3 internal_state.py --from-binary         # read it from ./cimg instead

# on the challenge machine
python3 internal_state.py --from-binary \
    --challenge-path /challenge/cimg --magic-file /home/hacker/solution.cimg
```

Output on the local machine:

```
[+] 1113 pixels (53x21), wrote 4460 bytes to solution.cimg
ERROR: Failed to open the flag -- No such file or directory!
```

That error is actually **success**. It comes from inside `win()`, which only runs when `won`
is still 1. There's simply no `/flag` locally. On the real machine you get the flag. The
script prints only the end of stdout, because the first part is the rendered 53×21 image.

### Check that a wrong answer fails

Always make sure the check can fail. Otherwise you haven't tested anything:

- Flip one bit of the first colour byte → no win.
- Change the height to 7 (53×7 ≠ 1113) → no win.

Both were tested and both fail, as expected.

---

## 9. Common mistakes

| Mistake | Symptom |
|---|---|
| Sending fewer pixels than `width*height` | `ERROR: Failed to read data!` |
| `width*height != 1113` | runs, renders, no flag |
| Forgetting the implicit NUL when computing `sizeof` | an off-by-one count, if the leftover bytes reach 24 |
| Copying characters but not colours | no flag (`memcmp` fails on non-space pixels) |
| Packing pixels as `ascii, r, g, b` | wrong colours: the struct order is `r, g, b, ascii` |
| Writing width/height as `<H` | header shifts by 2 bytes and every field after it is wrong |
| Reading stdout as text and printing all of it | 27 KB of escape codes hides the flag |

---

## 10. Checklist for the next cIMG levels

1. Find `win()` and list every `won = 0` / `exit` condition.
2. Write down the header with exact sizes and endianness (`struct` format string).
3. Work out the required pixel count: `sizeof(target) / sizeof(term_pixel_t)`, confirmed
   with `nm -S`.
4. Simplify the index expression in `display()`. Is file pixel `i` really framebuffer pixel `i`?
   (Later levels add offsets, modulo tricks and directives that break this.)
5. Extract the target **automatically** (source or ELF symbol) and parse it with a strict regex.
6. Build the file, check its size and its first bytes with `xxd`.
7. Run it, then break it on purpose to make sure the check really fails.
