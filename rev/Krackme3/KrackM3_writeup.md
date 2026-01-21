# KrackM3 - KnightCTF 2026 Writeup

**Category:** Reverse Engineering
**Difficulty:** Medium-Hard
**Flag:** `KCTF{_R3_iS_FuNR1gHT?_EnjOy_r3_}`

---

## First Impressions

So we get a binary called `KrackM3.ks`. Running it shows a nice ASCII banner and asks for a flag:

```
╔══════════════════════════════════════╗
║              KrackM3                 ║
║          KnightCTF 2026              ║
╚══════════════════════════════════════╝

Enter flag:
```

Classic crackme - we need to figure out what input makes it say "Success!"

## Recon - What Are We Dealing With?

Throwing it into Binary Ninja and checking the strings, I immediately see some red flags (pun intended):

```
"KCTF{fake_flag_for_reversers}"
"KCTF{hash_passes_but_fake!!!}"
"KCTF{str1ngs_lie_dont_trust!}"
"Success! ...but you won't get points for this flag :P"
```

Okay, so the challenge author is trolling us with fake flags. Good to know - we can't just `strings` our way to victory here.

But there's also:
```
"Success! Real flag accepted."
"KnightCTF 2026 says: GG!"
```

So there IS a real flag path. Let's find it.

## Diving Into Main

The main function does the following:

1. Prints the fancy banner
2. Reads our input (max 256 chars)
3. Strips the newline
4. **Checks if length is exactly 32 characters** - first clue!
5. Checks the flag format (must start with `KCTF{` and end with `}`)
6. Runs some crazy validation function
7. Returns 1 for real flag, 2 for fake flags

The key validation happens in `sub_401590`. This function is... intense.

## The Validation Algorithm (The Fun Part)

Here's where it gets spicy. The validation function:

1. **Generates two lookup tables:**
   - An S-box (256-byte substitution table) using a seeded PRNG shuffle
   - Another 256-byte table using a different PRNG

2. **For each of the 32 characters in our input:**
   - Does a bunch of XORs, rotations, and lookups
   - Computes a value called `r13_5`
   - Compares it against expected values stored in the binary
   - Updates internal state (so each position depends on previous ones!)

3. **Four different validation checks** run in parallel:
   - `var_61` - The REAL flag check
   - `var_62`, `var_63`, `var_64` - Fake flag checks (the trolling ones)

For the real flag, ALL positions must produce the correct `r13_5` value. If any position is wrong, we fail.

## The Gotcha - State Dependency

The tricky part is that the algorithm maintains state between characters. So:
- Character 5's validation depends on characters 0-4
- Character 6's validation depends on characters 0-5
- And so on...

This means we can't just solve each position independently. We need to process them in order.

## Extracting the Magic Numbers

Using GDB, I extracted the actual tables from the running binary:

**S-box seed:** `0xf5a4ada5` (xorshift32 PRNG)
**PRNG table seed:** `0x99ed0ebacd107339` (xorshift64 PRNG)

The expected `r13_5` values for the real flag:
```python
expected = [
    0x45, 0xc0, 0x01, 0xfb, 0x1e,  # K C T F {
    0x3d, 0xfd, 0x2e, 0xe5, 0x7c,  # positions 5-9
    0xcc, 0xb6, 0x38, 0xa6, 0x14,  # positions 10-14
    0xf3, 0x60, 0x51, 0xfb, 0x1f,  # positions 15-19
    0xd1, 0xe3, 0x03, 0xf1, 0x32,  # positions 20-24
    0xfe, 0xd6, 0x3a, 0x22, 0xf3,  # positions 25-29
    0xad, 0x65                      # positions 30-31 (last is })
]
```

## The Solver Strategy

Since we know:
- Positions 0-4 are `KCTF{`
- Position 31 is `}`
- We need to find positions 5-30

The approach:
1. Start with known prefix `KCTF{`
2. Simulate the algorithm to get the state after position 4
3. For each unknown position (5-30):
   - Try every printable character
   - Check if it produces the expected `r13_5`
   - When found, update state and move to next position
4. Verify position 31 (`}`) works

## The Solver Code

Here's the key part of the solver:

```python
# For each unknown position
for pos in range(5, 31):
    for c in range(32, 127):  # printable ASCII
        test_state = state.copy()
        r13_5, _ = compute_r13_5(test_state, pos, c)
        if r13_5 == expected[pos]:
            flag[pos] = c
            _, state = compute_r13_5(state, pos, c)
            print(f"Position {pos}: '{chr(c)}'")
            break
```

Running it character by character:

```
Position 5: '_'
Position 6: 'R'
Position 7: '3'
Position 8: '_'
Position 9: 'i'
Position 10: 'S'
Position 11: '_'
Position 12: 'F'
Position 13: 'u'
Position 14: 'N'
...
```

## Victory!

```bash
$ echo 'KCTF{_R3_iS_FuNR1gHT?_EnjOy_r3_}' | ./KrackM3.ks
╔══════════════════════════════════════╗
║              KrackM3                 ║
║          KnightCTF 2026              ║
╚══════════════════════════════════════╝

Enter flag: Success! Real flag accepted.
KnightCTF 2026 says: GG!
```

**Flag:** `KCTF{_R3_iS_FuNR1gHT?_EnjOy_r3_}`

The flag reads: "_R3_iS_FuNR1gHT?_EnjOy_r3_" which is leetspeak for "RE is fun, right? Enjoy RE" - a nice message from the challenge author!

## Lessons Learned

1. **Don't trust strings** - The fake flags were there to waste your time
2. **State machines are tricky** - Each character affected the next validation
3. **GDB is your friend** - Extracting actual runtime values saved tons of time vs. reimplementing everything perfectly
4. **Binary Ninja's decompiler isn't always perfect** - Had to cross-reference with disassembly for some constants

## Tools Used

- Binary Ninja (static analysis)
- GDB (dynamic analysis, extracting tables)
- Python (solver script)

---

*GG KnightCTF 2026! Fun challenge.*
