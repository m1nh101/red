# Debugging a stripped VM binary: breakpoints and bad opcodes

A step-by-step guide that uses the `virtualized_1` challenge (`tmp/dist/virtualized_1`) as
its example. It covers two skills:

1. **Setting breakpoints in a stripped binary**, where `break main` doesn't work.
2. **Finding a bytecode instruction that makes a VM produce the wrong result**, even when the
   program seems to finish normally.

The examples are for x86-64 Linux, with gdb in its default AT&T syntax. The gdb commands and
the Python script were run against the binary.

> **Status of the flag:** the original program produces `..._d5V` and stops on an invalid
> opcode. The repaired flag, `..._d5b}`, is the best-supported answer, but has **not been
> confirmed by the platform**. Section 8 separates what is proven from what is inferred.

### If you use GEF

GEF changes some of gdb's output. Run these commands at the start of each gdb session to match
the examples below:

```gdb
gef config context.enable False
set output-radix 10
set disassembly-flavor att
```

The first command turns off the context panel, which would otherwise appear at every step of
the trace in section 6.1, even with `silent`. The second makes `x/32cb` show characters instead
of only hex. The third switches from GEF's Intel syntax to AT&T, and is optional. To turn the
panel back on, run `gef config context.enable True`.

---

## 1. Check what kind of binary you have

```bash
cd tmp/dist
file virtualized_1
readelf -hW virtualized_1 | grep -E 'Type|Entry'
```

| Output | What it means |
|---|---|
| `stripped` | Local function names such as `main` are gone, so you need to break on addresses |
| `Type: DYN` and `pie executable` | The code is loaded at a base address chosen at run time |
| `Entry point address: 0x1050` | Offset of the startup code, **not** of `main` |

Stripping does not remove the **dynamic symbols** needed for imports. Names such as `puts` and
`__libc_start_main` are still available.

---

## 2. Convert a Ghidra address to a gdb address

Ghidra and gdb load this binary at different base addresses. The offset within the binary
stays the same:

```
offset      = Ghidra address - Ghidra image base
gdb address = runtime base + offset
```

For this PIE binary, the Ghidra export uses image base `0x100000`. By default, gdb turns ASLR
off, and the runtime base in these tests was `0x555555554000`:

| Location | Ghidra | Offset | gdb |
|---|---|---|---|
| `main` | `0x101240` | `0x1240` | `0x555555555240` |
| call to the VM | `0x101253` | `0x1253` | `0x555555555253` |
| VM opcode check | `0x1011d4` | `0x11d4` | `0x5555555551d4` |
| VM `ret` | `0x10123f` | `0x123f` | `0x55555555523f` |
| bytecode | `0x102020` | `0x2020` | `0x555555556020` |

`objdump` and `readelf` addresses for this binary are already offsets, so don't subtract
`0x100000` from them.

**Don't assume the base address.** Check it in every new environment (section 3.1). For a
non-PIE binary (`Type: EXEC`), use the addresses from `objdump` directly, with no base added.

For more detail, see [gdb-address-matching.md](gdb-address-matching.md).

---

## 3. Set breakpoints without symbols

### 3.1 Use `starti` and the base address (the most flexible method)

`starti` stops at the first instruction, in the dynamic loader. The binary is already mapped,
but its own code hasn't run yet.

```bash
gdb ./virtualized_1
```

```gdb
starti
info proc mappings
```

Find the **lowest** `Start Addr` for `virtualized_1`, on the row with offset `0x0`. Don't use
the start of the executable (`r-xp`) row: that is the base **plus** `0x1000`.

```gdb
set $base = 0x555555554000
x/i $base + 0x1240
break *($base + 0x1253)
break *($base + 0x123f)
info breakpoints
continue
```

The `*` tells gdb to break at an **address**. Without it, gdb looks for a function or a line.

Use `x/i` to check the location before you set a breakpoint. Here it should show
`push %rbp`, the first instruction of `main`. If it doesn't, check the base and offset. Make
sure each breakpoint is on the **first byte** of an instruction: gdb writes a trap byte there,
and in the middle of an instruction it would corrupt that instruction.

After the `continue` above, the program is stopped at the call to the VM. Section 4 carries
on from there.

### 3.2 Find `main` from the entry point

The startup code passes the address of `main` to `__libc_start_main` as its **first
argument**, in `rdi`:

```bash
objdump -d -M intel --start-address=0x1050 --stop-address=0x1072 virtualized_1
```

```asm
1064: lea    rdi,[rip+0x1d5]        # 1240   <- main
106b: call   QWORD PTR [rip+0x2f4f] # __libc_start_main
```

So `main` is at offset `0x1240`. `objdump` may label these addresses
`<__cxa_finalize@plt+0x...>`. That is only the nearest symbol it can find, not the real
function name.

### 3.3 Let libc show you `main`

In a dynamically linked glibc program, you can break on `__libc_start_main`. In a **new** gdb
session:

```gdb
set breakpoint pending on
break __libc_start_main
run
x/6i $rdi
break *$rdi
continue
```

libc isn't loaded when you set the first breakpoint, so `pending on` tells gdb to set it
later. At that breakpoint, `$rdi` is the address of `main`.

This doesn't work for every binary, such as a statically linked one with no symbols. In that
case, use the method in 3.1 or 3.2.

### 3.4 Break on an imported function

In a **new** gdb session:

```gdb
set breakpoint pending on
break puts
run
bt
```

This helps you find the code that prints a message. Here it is **too late to rely on the VM
state**: the VM has already returned, so its stack frame can be overwritten. Use `bt` to find
the caller, then set a breakpoint earlier. Without symbols or debug information, some names
in the backtrace may be missing.

### 3.5 Which method to use

| What you have | Method |
|---|---|
| An address from Ghidra or `objdump` | 3.1: base + offset |
| A stripped binary where you need to find `main` | 3.2, or 3.3 if it uses glibc dynamically |
| Only a message or a library call | 3.4, then work back to the caller |

---

## 4. Map the VM before you trace it

Continue from section 3.1, at the call to the VM (`0x1253`). This is the best place to read
the function's arguments:

```gdb
p/x $rdi
p/x $rsi
x/84bx $rdi
```

Here, `$rdi` points to the bytecode (`base + 0x2020`) and `$rsi` is its length, `0x54`
(84 bytes).

Next, look for the main parts of the interpreter in Ghidra or `objdump`:

| Part | How to recognise it | In this VM |
|---|---|---|
| Fetch | Reads a byte and advances a counter | `0x11b8`–`0x11d1` |
| Dispatch | A chain of `cmp`/`je` instructions or a jump table | `0x11d4`–`0x11eb` |
| Handlers | Where each opcode does its work | Push at `0x11ed` |
| Default case | Where unknown opcodes go | `0x11eb` → `0x123a` → exit |
| Stack write | Stores a byte and increases a count | Function at `0x1152` |

Then write down each opcode and its **full length**, including any operand:

| Opcode | Length | Action |
|---|---|---|
| `00` | 1 | Stop normally |
| `01 xx` | 2 | Push `xx ^ 0x55` |
| `03` | 1 | Do nothing (NOP) |
| anything else | 1 byte read | Stop without an error |

Getting the length right is essential. **The meaning of a byte depends on its position.** `03`
is a NOP when it is read as an opcode, but in `01 03` it is the value to push.

### Where the VM keeps its state

While the VM is running, its local variables are relative to `rbp`. At its `ret`, `leave` has
already **restored the caller's `rbp`**, so you need to use `rsp` instead:

| State | While the VM runs (up to `0x123e`, before `leave`) | At `ret` (`0x123f`) |
|---|---|---|
| VM stack, where the text is stored | `$rbp-0x110` | `$rsp-0x118` |
| Number of characters | `$rbp-0x10` | `$rsp-0x18` |
| Last opcode | `$rbp-0x9` | `$rsp-0x11` |
| Bytecode position (`pc`) | `$rbp-0x8` | `$rsp-0x10` |

The stack data starts at the buffer's lowest address. The count is stored `0x100` bytes after
it. Before `leave`, `rbp = rsp_at_ret - 8`, which is why the two sets of offsets differ by 8.

The VM reads a byte and **then** advances `pc`. At the opcode check (`0x11d4`), the current
opcode is therefore at `pc - 1`.

---

## 5. Check how the VM stopped

After the checks in section 4, continue to the VM's `ret`:

```gdb
continue
x/s  $rsp-0x118
x/dw $rsp-0x18
x/bx $rsp-0x11
x/gx $rsp-0x10
```

| Check | Expected for a normal stop | Actual result |
|---|---|---|
| Text | A complete flag, ending in `}` | `ReRange{vm_5tat3_n07_5td0ut_d5V` |
| Character count | Matches the complete flag | 31 |
| Last opcode | `0x00` | **`0x37`** |
| Position (`pc`) | `0x54`: all bytes read | **`0x51`** |

This VM can stop in three ways:

| Reason | How to recognise it |
|---|---|
| Normal stop | The last opcode is `0x00` |
| Invalid opcode | The last opcode isn't `00`, `01` or `03` |
| End of bytecode | `pc` reaches the length, without a stop opcode |

`pc` alone isn't enough: `pc == 0x54` can be a normal stop **or** the end of the bytecode.
Check the last opcode as well.

In this case, the VM stopped on `0x37` with 3 bytes unread. `main` still prints
`VM execution finished.` because it calls `puts` whatever the reason for the stop. **A success
message doesn't prove that the VM succeeded.**

> **Be careful with `x/s`.** It reads until the first NUL byte (`00`), but the VM doesn't add
> one. The output can run on past the end of the text, or stop early if the data contains a
> NUL. Use the character count to know how many bytes to read:
>
> ```gdb
> x/31cb $rsp-0x118
> ```

---

## 6. Find the bad opcode

### 6.1 Trace every opcode

Start a **new** gdb session and set a breakpoint after the fetch, at the opcode check. Its
commands will run each time the breakpoint is reached:

```gdb
set pagination off
starti
# Check this value with: info proc mappings
set $base = 0x555555554000
break *($base + 0x11d4)
commands
silent
printf "off=%#lx opcode=%#x count=%d\n", *(long*)($rbp-8)-1, *(unsigned char*)($rbp-9), *(int*)($rbp-0x10)
continue
end
break *($base + 0x123f)
continue
```

`count` is the number of characters **before** the current instruction runs. The trace ends
with:

```
off=0x4c opcode=0x1 count=29
off=0x4e opcode=0x1 count=30
off=0x50 opcode=0x37 count=31
```

`0x37` isn't a valid opcode. **Look at the instruction before it too:** if the VM has started
reading at the wrong byte, the mistake may be earlier than the byte that stopped it.

### 6.2 Stop only on an invalid opcode

A long trace can be slow and hard to read. In a **new** gdb session, use a condition that
ignores the valid opcodes:

```gdb
starti
# Check this value with: info proc mappings
set $base = 0x555555554000
break *($base + 0x11d4) if *(unsigned char*)($rbp-9) != 0 && *(unsigned char*)($rbp-9) != 1 && *(unsigned char*)($rbp-9) != 3
continue
printf "off=%#lx opcode=%#x\n", *(long*)($rbp-8)-1, *(unsigned char*)($rbp-9)
x/8bx *(long*)($rbp-0x118) + 0x4c
```

`$rbp-0x118` holds the **pointer** to the bytecode, so `*(long*)` is needed to read the
pointer first. This is a different value from `$rsp-0x118` at `ret`, which is the address of
the VM's text. Expected output:

```
off=0x50 opcode=0x37
...:  0x01 0x60 0x01 0x03 0x37 0x01 0x28 0x00
```

This only catches **unknown** opcodes. If the wrong opcode is also valid, the breakpoint won't
stop, so compare the full trace with the disassembly.

### 6.3 Disassemble the bytecode outside gdb

This script follows the VM's own rules. It stops at an invalid opcode and prints the unread
bytes; it doesn't skip the error or guess a repair. In this binary, `.rodata` has the same
address and file offset, so the bytecode is at file offset `0x2020`. **This isn't true for
every section:** in other binaries, check with `readelf -SW`.

Save it as `disasm_vm.py`:

```python
#!/usr/bin/env python3
import sys
from pathlib import Path

CODE_OFFSET = 0x2020
CODE_SIZE = 0x54
XOR_KEY = 0x55

code = Path(sys.argv[1]).read_bytes()[CODE_OFFSET:CODE_OFFSET + CODE_SIZE]
if len(code) != CODE_SIZE:
    sys.exit("error: the file is too short")

pc = 0
output = bytearray()
reason = "end of bytecode (no HALT)"

while pc < len(code):
    start = pc
    opcode = code[pc]
    pc += 1

    if opcode == 0x00:
        print(f"{start:02x}: 00     HALT")
        reason = "HALT"
        break
    if opcode == 0x01:
        if pc >= len(code):
            reason = f"PUSH at {start:#x} has no operand"
            break
        operand = code[pc]
        pc += 1
        value = operand ^ XOR_KEY
        output.append(value)
        print(f"{start:02x}: 01 {operand:02x}  PUSH {chr(value)!r}")
    elif opcode == 0x03:
        print(f"{start:02x}: 03     NOP")
    else:
        print(f"{start:02x}: {opcode:02x}     INVALID")
        reason = f"invalid opcode {opcode:#04x} at {start:#x}"
        break

print(f"\nstopped: {reason}")
print(f"pc:      {pc:#x} of {len(code):#x}")
print(f"output:  {bytes(output)!r} ({len(output)} bytes)")
print(f"unread:  {code[pc:].hex(' ') or 'none'}")
```

```bash
python3 disasm_vm.py virtualized_1
```

The output ends with:

```
4c: 01 60  PUSH '5'
4e: 01 03  PUSH 'V'
50: 37     INVALID

stopped: invalid opcode 0x37 at 0x50
pc:      0x51 of 0x54
output:  b'ReRange{vm_5tat3_n07_5td0ut_d5V' (31 bytes)
unread:  01 28 00
```

The real VM has no check for a push without a value. The script stops there so it doesn't read
past the bytecode.

---

## 7. Work out a possible repair

These are the last bytes, starting at offset `0x4c`:

```
Bytes:     01 60 | 01 03 | 37      | 01 28       | 00
VM reads:   '5'  |  'V'  | invalid | never read
```

Look for nearby bytes that make sense when they are split differently:

| Clue | What it suggests |
|---|---|
| `03` is filler everywhere else, but is a push value here | The `03` may be in the wrong place |
| `37` is invalid as an opcode, but `0x37 ^ 0x55 = 'b'` | `37` may be a push value |
| The unread `01 28` decodes to `}` | The end of the flag is still in the file |

### Compare the possible repairs

| Possible ending | Bytecode change | Problem |
|---|---|---|
| `...d5V}` | Ignore or remove `37` | Leaves `37` unexplained; removing it makes the bytecode 83 bytes |
| `...d5Vb}` | Insert `01` before `37` | Makes the bytecode 85 bytes, but `main` passes 84 |
| `...d5b}` | Swap `01 03` to `03 01` | None found: keeps all the bytes and the same length |

With the swap, the size adds up exactly:

```
32 pushes * 2 bytes + 19 NOPs + 1 stop = 84 bytes = 0x54
```

Matching the size supports this repair, but doesn't prove it. Don't choose a repair only
because its output looks like a flag.

### Test the repair in gdb

Start a **new** gdb session and make the change before the VM starts. This changes only the
running process, **not the file**:

```gdb
starti
# Check this value with: info proc mappings
set $base = 0x555555554000
break *($base + 0x1253)
break *($base + 0x123f)
continue
x/8bx $rdi+0x4c
set {unsigned char}($rdi+0x4e) = 0x03
set {unsigned char}($rdi+0x4f) = 0x01
x/8bx $rdi+0x4c
continue
x/32cb $rsp-0x118
x/dw $rsp-0x18
x/bx $rsp-0x11
x/gx $rsp-0x10
```

Use `{unsigned char}` so that each command changes **one byte**. A larger type, such as
`{int}`, would also overwrite the bytes after it.

| | Original | With the swap |
|---|---|---|
| Last bytes | `01 60 01 03 37 01 28 00` | `01 60 03 01 37 01 28 00` |
| Characters | 31 | 32 |
| Last opcode | `0x37` (invalid) | `0x00` (normal stop) |
| Position (`pc`) | `0x51` | `0x54` |
| Ending | `...d5V` | `...d5b}` |

The repaired flag to try is:

```
ReRange{vm_5tat3_n07_5td0ut_d5b}
```

---

## 8. Separate facts from guesses

| Claim | Status | Evidence |
|---|---|---|
| The original program writes `V` | **Confirmed** | VM memory and the trace |
| It stops on invalid opcode `0x37` at offset `0x50` | **Confirmed** | Trace and VM state at `ret` |
| The program doesn't reorder the bytecode at run time | **Confirmed** | `01 03 37` is already in the file, and the VM only reads the bytecode |
| Swapping the two bytes gives `...d5b}` and a normal stop | **Confirmed** | gdb test above |
| The author meant `03 01 37` | **Likely** | Fits the byte count and the filler pattern |
| The platform accepts `...d5b}` | **Not confirmed** | Needs a submission |
| The error was deliberate or accidental | **Unknown** | The binary alone can't show this |

Successfully patching a program shows that **the patch works**, not that it matches what the
author intended. Even if the platform accepts the flag, that won't show whether the error was
deliberate.

If the platform rejects the repaired flag:

1. Check the submitted text for typos, spaces and line breaks.
2. Read the challenge description and flag format again.
3. Run `sha256sum` on your file and on a fresh download, then compare the results.
4. Report the problem to the organisers: the push at offset `0x4e` uses `03` as its value, so
   the VM stops on `0x37` at offset `0x50`.

---

## 9. Common mistakes

| Mistake | What happens | What to do |
|---|---|---|
| Using `break main` | gdb can't find `main` | Find its address (section 3) |
| Using a Ghidra address directly in gdb | Wrong address for a PIE binary | Convert it (section 2) |
| Using the `r-xp` row as the base | Every address is off by `0x1000` here | Use the row with offset `0x0` |
| Leaving out `*` in `break *ADDRESS` | gdb looks for a function or a line | Add the `*` |
| Using the VM's `rbp` offsets at `ret` | You read the caller's stack frame | Use the `rsp` offsets (section 4) |
| Reading VM state at `puts` | The old stack frame may be overwritten | Stop at the VM's `ret` |
| Trusting only `x/s` | Output may be too long or too short | Use the character count |
| Treating every `03` as a NOP | You miss `01 03`, which pushes `V` | Decode opcodes with their operands |
| Adding only the missing `}` | Keeps the suspicious `V` and ignores `37` | Explain every remaining byte |
| Editing the only copy of the binary | You lose the original evidence | Change it in gdb, or use a copy |

---

## 10. Checklist for the next stripped VM

**Set breakpoints**

- [ ] Check for `stripped` and PIE with `file` and `readelf`.
- [ ] Find `main` from the entry point or `__libc_start_main`.
- [ ] Use `starti`, then find the runtime base.
- [ ] Convert each address, and check it with `x/i`.
- [ ] Break at the VM call, the opcode check and the VM's `ret`.

**Understand the VM**

- [ ] Find the bytecode address and length.
- [ ] List every opcode, its length and its action, including the default case.
- [ ] Find the output, count, opcode and `pc`, and check when each one is updated.

**Investigate a wrong result**

- [ ] Find out **why** the VM stopped. Don't rely on its final message.
- [ ] Compare `pc` with the bytecode length, and look at any unread bytes.
- [ ] Trace the opcodes, and check the instructions **before** the failure.
- [ ] Compare the trace with a separate disassembler.
- [ ] Check the XOR key, operand lengths and branches. A wrong result doesn't always mean
      that the bytecode is damaged.
- [ ] Compare possible repairs, and account for every byte.
- [ ] Test the repair without changing the original file.
- [ ] Keep confirmed facts separate from guesses.
