# REM - KnightCTF 2026 Writeup

**Category:** Reverse Engineering
**Points:** (varies)
**Flag:** `KCTF{w3Lc0m3_T0_tHE_r3_w0rLD}`

---

## TL;DR

The binary has multiple fake flags to trick you. The real flag is transformed using XOR and bit rotations before comparison. Reverse the transformation to get the flag.

---

## First Look

We're given a binary called `rem3.ks`. Running it shows a simple prompt:

```
$ ./rem3.ks
=== KCTF Reverse Challenge ===
Enter flag: test
Failed!
```

Let's see what strings are hiding in there:

```
$ strings rem3.ks | grep KCTF
KCTF{fake_flag_for_reversers}
KCTF{hash_passes_but_fake!!!}
KCTF{str1ngs_lie_dont_trust!}
```

Interesting! Three flags just sitting there. But the challenge name and those flag texts are basically screaming "these are traps!" Let's not fall for it.

---

## Digging Into the Code

Opening the binary in a disassembler (Binary Ninja, Ghidra, IDA - take your pick), we find the `main` function. Here's the game plan the binary uses:

### The Validation Flow

```
1. Read input (must be exactly 29 characters)
2. Check if input == "KCTF{str1ngs_lie_dont_trust!}" → Fake!
3. Check if hash(input) == some value → Fake!
4. Transform the input with a custom function
5. Compare transformed bytes against expected values → Real flag!
6. Another comparison with different values → Another fake!
```

So there are **four** possible outcomes:
- Direct string match → Fake flag message
- Hash match → Fake flag message
- Transform + compare #1 → **Real success!**
- Transform + compare #2 → Fake flag message

The real validation is door #3.

---

## The Transformation Function

The binary transforms our input before comparing it. Here's what `sub_4014c0` does (in pseudocode):

```python
for i in range(29):
    # XOR with a rolling counter
    temp = (constant1_byte + counter) ^ input[i]

    # Rotate left
    temp = rotate_left(temp, some_bits)

    # More XOR magic
    temp = (temp + state) ^ another_value

    # Rotate right
    output[i] = rotate_right(temp, state)

    # Update state for next round
    state = update(state, output[i])
```

The constants used are:
- `0x2f910ed35ca71942`
- `0x6a124de908b17733`

These get sliced up byte-by-byte as the loop progresses.

---

## Finding the Expected Values

The real flag check compares the transformed input against bytes stored at three memory locations:

| Address | Bytes | Purpose |
|---------|-------|---------|
| 0x402160 | `dc 6b bb 4d fd 25 e4 7e c3 26` | First 10 bytes |
| 0x402150 | `f5 72 ab 96 fc 8d 55 10 93 c1` | Bytes 10-19 |
| 0x402140 | `fd 81 46 5b 7e 33 83 8f 2f` | Bytes 20-28 |

Combined, the expected transformed flag is:
```
dc6bbb4dfd25e47ec326f572ab96fc8d551093c1fd81465b7e33838f2f
```

---

## Reversing the Transformation

Since we know what the output should be, we just need to run the transformation backwards!

For each operation:
- `rotate_right` → undo with `rotate_left`
- `XOR` → undo with `XOR` (XOR is its own inverse!)
- `rotate_left` → undo with `rotate_right`

Here's the solve script:

```python
#!/usr/bin/env python3

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def ror8(val, n):
    n = n & 7
    return ((val >> n) | (val << (8 - n))) & 0xFF

# Expected transformed bytes
expected = bytes.fromhex("dc6bbb4dfd25e47ec326f572ab96fc8d551093c1fd81465b7e33838f2f")

CONST1 = 0x2f910ed35ca71942
CONST2 = 0x6a124de908b17733

def reverse_transform(transformed):
    flag = bytearray(29)
    r8 = 0
    rdi = 0
    rsi = -0x3d & 0xFFFFFFFF

    for i in range(29):
        rbx_3 = (i & 7) << 3
        out_byte = transformed[i]

        # Reverse the operations
        rcx_7 = ((CONST2 >> rbx_3) & 0xFFFFFFFF) ^ r8
        r8 += 0x11

        temp = rol8(out_byte, rsi & 0xFF)  # Undo ror
        temp = (temp ^ (rcx_7 & 0xFF)) & 0xFF
        temp = (temp - (rsi & 0xFF)) & 0xFF

        rot1_shift = (CONST2 >> (((i << 3) + 0x10) & 0x38)) & 0xFF
        temp = ror8(temp, rot1_shift)  # Undo rol

        xor_val = (((CONST1 >> rbx_3) & 0xFF) + rdi) & 0xFF
        flag[i] = temp ^ xor_val
        rdi += 0x1d

        # Update state
        rcx_10 = ((i << 3) + 0x18) & 0x38
        ssi_add = ((CONST1 >> rcx_10) & 0xFFFFFFFF) ^ 0xffffffa5
        rsi = (out_byte + ssi_add + rsi) & 0xFFFFFFFF

    return bytes(flag)

flag = reverse_transform(expected)
print(f"Flag: {flag.decode()}")
```

Running it:

```
$ python3 solve.py
Flag: KCTF{w3Lc0m3_T0_tHE_r3_w0rLD}
```

---

## Verification

```
$ echo 'KCTF{w3Lc0m3_T0_tHE_r3_w0rLD}' | ./rem3.ks
=== KCTF Reverse Challenge ===
Enter flag: Success! Real flag accepted.
```

---

## Lessons Learned

1. **Don't trust strings!** Those fake flags were literally telling us not to trust them.

2. **Understand the validation flow.** There were multiple checks - only one led to the real flag.

3. **XOR and rotations are reversible.** If you can trace the transformation forward, you can run it backward.

4. **CTF authors love misdirection.** Three fake flags, a hash check, all to distract from the actual validation.

---

## Flag

```
KCTF{w3Lc0m3_T0_tHE_r3_w0rLD}
```

*"Welcome to the RE world"* - fitting for a reverse engineering challenge!
