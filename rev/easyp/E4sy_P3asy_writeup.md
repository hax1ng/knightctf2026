# E4sy P3asy - KnightCTF 2026 Writeup

**Category:** Reverse Engineering
**Points:** 315
**Author:** NomanProdhan

## TL;DR

The binary checks each character of your flag individually using MD5 hashes. We extract the expected hashes from the binary and brute-force each character one at a time. Easy peasy!

---

## Initial Recon

We're given a zip file that extracts to `E4sy_P3asy.ks` - a whopping 500MB file. Don't let the weird extension fool you though:

```bash
$ file E4sy_P3asy.ks
E4sy_P3asy.ks: ELF 64-bit LSB pie executable, x86-64...
```

It's just a regular Linux executable. The `.ks` extension is pure misdirection.

Let's run it and see what happens:

```
========================================
   E4sy P3asy - KnightCTF 2026
========================================
[*] Enter the flag to prove your worth!

flag> test
Try again!
```

Classic flag checker. Time to dig deeper.

---

## Finding the Clues

Let's peek at the strings in the binary:

```bash
$ strings E4sy_P3asy.ks | grep -i flag
flag>
FLAG{
KCTF{
[*] Enter the flag to prove your worth!
[!] Interesting... but that's a decoy flag from a different universe.
```

Interesting! There are TWO flag formats being checked:
- `FLAG{` or `GoogleCTF{` - decoy flags (wrong universe!)
- `KCTF{` - the real deal

We also see some crypto-related imports:
```
EVP_md5
EVP_DigestInit_ex
EVP_DigestUpdate
EVP_DigestFinal_ex
```

So it's using MD5 hashing. Let's see what else we can find:

```bash
$ strings E4sy_P3asy.ks | grep -E "salt|CTF"
s@lt_202
CTF_2026
KnightCTF 2026
```

A salt value! This is getting spicy.

---

## Reverse Engineering the Logic

Cracking open the binary in a disassembler, we find the main validation logic. Here's what it does:

### For KCTF flags:

1. **Check the prefix**: Must start with `KCTF{` and end with `}`
2. **Check the length**: The content inside the braces must be exactly 23 characters
3. **Build a salt**: `KnightCTF_2026_s@lt`
4. **Validate each character**: For each character at position `i`:
   - Create a string: `salt + index + character` (e.g., `KnightCTF_2026_s@lt0A`)
   - Compute the MD5 hash
   - Compare against a pre-stored hash

If ALL 23 hashes match, you win!

### The Hash Table

The binary stores 23 MD5 hashes in its read-only data section. Each hash corresponds to one character of the flag. Here they are:

```
Position 0:  781011edfb2127ee5ff82b06bb1d2959
Position 1:  4cf891e0ddadbcaae8e8c2dc8bb15ea0
Position 2:  d06d0cbe140d0a1de7410b0b888f22b4
Position 3:  d44c9a9b9f9d1c28d0904d6a2ee3e109
...and so on for all 23 positions
```

---

## The Attack

Here's the beautiful thing about this scheme: **each character is validated independently**!

This means instead of brute-forcing all possible 23-character combinations (which would be astronomically huge), we only need to try ~95 printable ASCII characters for each position. That's just `95 × 23 = 2,185` MD5 computations. Your computer can do that in milliseconds.

### The Solver

```python
import hashlib

# All 23 target hashes extracted from the binary
hashes = [
    "781011edfb2127ee5ff82b06bb1d2959",
    "4cf891e0ddadbcaae8e8c2dc8bb15ea0",
    "d06d0cbe140d0a1de7410b0b888f22b4",
    # ... (all 23 hashes)
]

# The salt we found
salt = "KnightCTF_2026_s@lt"

flag = ""

for i, target_hash in enumerate(hashes):
    # Try every printable character
    for c in range(32, 127):
        char = chr(c)
        # Build the string: salt + position + character
        payload = f"{salt}{i}{char}"
        # Hash it
        computed = hashlib.md5(payload.encode()).hexdigest()
        # Check if it matches
        if computed == target_hash:
            flag += char
            print(f"Position {i}: '{char}'")
            break

print(f"\nFlag: KCTF{{{flag}}}")
```

### Running It

```
Position 0: '_'
Position 1: 'L'
Position 2: '0'
Position 3: 'T'
Position 4: 'S'
Position 5: '_'
Position 6: 'o'
Position 7: 'F'
Position 8: '_'
Position 9: 'b'
Position 10: 'R'
Position 11: 'u'
Position 12: 'T'
Position 13: 'E'
Position 14: '_'
Position 15: 'f'
Position 16: 'o'
Position 17: 'R'
Position 18: 'C'
Position 19: 'E'
Position 20: '_'
Position 21: ':'
Position 22: 'P'

Flag: KCTF{_L0TS_oF_bRuTE_foRCE_:P}
```

### Verification

```bash
$ echo "KCTF{_L0TS_oF_bRuTE_foRCE_:P}" | ./E4sy_P3asy.ks
========================================
   E4sy P3asy - KnightCTF 2026
========================================
[*] Enter the flag to prove your worth!

flag> Good job! You got it!
```

---

## Flag

```
KCTF{_L0TS_oF_bRuTE_foRCE_:P}
```

---

## Lessons Learned

1. **Don't trust file extensions** - A `.ks` file can still be an ELF binary
2. **Character-by-character validation is weak** - It reduces the search space from exponential to linear
3. **Salts don't help if the scheme is flawed** - The salt here just adds a constant; it doesn't prevent the attack
4. **Always check for decoy flags** - The binary had a whole separate validation path for `GoogleCTF{` flags!

The challenge name says it all: with the right approach, this really was "E4sy P3asy" :P
