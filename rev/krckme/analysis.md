# KrackM3 Challenge Analysis Report
## KnightCTF 2026 - 500 Points

**Author:** NomanProdhan
**Flag Format:** `KCTF{flag}` (32 characters total: 5-byte prefix + 26 inner chars + 1-byte suffix)

---

## 1. Known Facts and Verified Behaviors

### Binary Structure
- **File:** `KrackM3.ks` - 524MB ELF64 binary
- **Actual code:** ~4KB at offset 0x1000-0x2000, rest is null padding
- **Architecture:** x86-64, statically linked (no PIE)
- **Key functions:**
  - `main` @ 0x401080 - Entry point, I/O handling
  - `sub_401890` @ 0x401890 - Format validation (KCTF{...})
  - `sub_401590` @ 0x401590 - Core flag validation
  - `sub_401320` @ 0x401320 - S-box generator (xorshift PRNG, seed 0xf5a4ada5)
  - `sub_401480` @ 0x401480 - Keystream generator (xorshift64*, seed 0x99ed0ebacd107339)
  - `sub_401550` @ 0x401550 - Table index mapper
  - `sub_4012c0` @ 0x4012c0 - LFSR computation (41 iterations, no side effects)

### Validation Algorithm
1. **Input requirements:**
   - Exactly 32 bytes
   - Must match format: `KCTF{` (bytes 0-4) + inner (bytes 5-30) + `}` (byte 31)

2. **Validation loop (32 iterations):**
   - Computes complex `r13_5` value based on:
     - Current flag byte
     - Position index
     - S-box lookups
     - Keystream values
     - Running state variables (r8, r9, r10, r13, r14, rsi, rax)
     - 16-byte state buffer (var_48) initialized from 0x4022c0
   - ORs `(table[i] ^ r13_5)` into 4 accumulator bytes (var_61, var_62, var_63, var_64)

3. **Success conditions:**
   - **Real success (return 1):** var_61 == 0 AND var_62 != 0 AND var_63 != 0 AND var_64 != 0
   - **Fake success (return 2):** var_62 == 0 OR var_63 == 0 OR var_64 == 0
   - **Failure (return 0):** All accumulators non-zero AND var_61 != 0

### Table Structure (CRITICAL FINDING)
| Accumulator | Tables (positions 0-11, 12-21, 22-31) | Purpose |
|-------------|---------------------------------------|---------|
| var_61 | 0x4022a0, 0x402290, 0x402280 | Must be 0 for real success |
| var_63 | 0x402270, 0x402260, 0x402250 | Must be non-zero for real success |
| var_64 | 0x402240, 0x402230, 0x402220 | Must be non-zero for real success |
| var_62 | 0x402210, 0x402200, 0x4021f0 | Must be non-zero for real success |

**Key observation:** All four tables are **IDENTICAL** for positions 0-21, only differing at positions 22-31.

### Expected r13_5 Values (from var_61 table)
```
Position 0-11:  45 c0 01 fb 1e 3d fd 2e e5 7c cc b6
Position 12-21: 38 a6 14 f3 60 51 fb 1f d1 e3
Position 22-31: 03 f1 32 fe d6 3a 22 f3 ad 65

Full (hex): 45c001fb1e3dfd2ee57cccb638a614f36051fb1fd1e303f132fed63a22f3ad65
```

### Actual r13_5 Values with KCTF{A*26} (from Unicorn emulation)
```
Position 0: 0xe8 (expected 0x45) - MISMATCH
Position 1: 0xab (expected 0xc0) - MISMATCH
Position 2: 0x4d (expected 0x01) - MISMATCH
Position 3: 0xa7 (expected 0xfb) - MISMATCH
Position 4: 0x48 (expected 0x1e) - MISMATCH
... (all 32 positions mismatch)
```

---

## 2. Observed Artifacts and Evidence

### Initial State Buffer (0x4022c0)
```
42 19 a7 5c d3 0e 91 2f 33 77 b1 08 e9 4d 12 6a
```
**Note:** This equals Magic2 (little-endian) concatenated with Magic1[0:8] (little-endian).

### Binary Constants
| Constant | Value | As ASCII (printable) |
|----------|-------|---------------------|
| S-box seed | 0xf5a4ada5 | (none) |
| Keystream seed | 0x99ed0ebacd107339 | "9s" |
| Magic1 | 0x6a124de908b17733 | "3w...M.j" |
| Magic2 | 0x2f910ed35ca71942 | "B..\.../" |

### Unconstrained Solution (bypasses format check)
```
Hex: 8cd51baeb4772e8015b7b7a3ea3137bc6ba5ab5e7b1025c4be25074832302a3d
```
- Achieves **emulation return value 1** (real success)
- But fails binary format check (doesn't start with KCTF{)
- Verified via Unicorn emulation

### Printable Characters in Unconstrained Solution
```
Position  5: 'w' (0x77)
Position  6: '.' (0x2e)
Position 13: '1' (0x31)
Position 14: '7' (0x37)
Position 16: 'k' (0x6b)
Position 19: '^' (0x5e)
Position 20: '{' (0x7b)
Position 22: '%' (0x25)
Position 25: '%' (0x25)
Position 27: 'H' (0x48)
Position 28: '2' (0x32)
Position 29: '0' (0x30)  <-- ZERO, not letter O!
Position 30: '*' (0x2a)
Position 31: '=' (0x3d)

Combined: w.17k^{%%H20*=
```

---

## 3. H2O/H20 Pattern Analysis (CRITICAL)

### Key Discovery: It's "H20" not "H2O"
The unconstrained solution contains **"H20" (H-two-ZERO)**, not "H2O" (water):
- Position 27: 0x48 = 'H'
- Position 28: 0x32 = '2'
- Position 29: 0x30 = '0' (digit ZERO, ASCII 48)

This is **NOT** a reference to water (H2O with letter O).

### What "20" Could Mean
- 0x20 = 32 decimal = SPACE character
- 20 decimal = atomic number of Calcium (Ca)
- 20th letter = 'T'
- Binary: 10100

### Position Analysis
The '{' brace appears at position 20 in unconstrained (should be at position 4 for KCTF{):
- Difference: 20 - 4 = **16 positions**

### Rotation + XOR Transformation
When unconstrained solution is **rotated by 16 bytes**:
```
Original:  8cd51baeb4772e8015b7b7a3ea3137bc6ba5ab5e7b1025c4be25074832302a3d
Rotated16: 6ba5ab5e7b1025c4be25074832302a3d8cd51baeb4772e8015b7b7a3ea3137bc
```

After rotation:
- Position 0: 0x6b = 'k'
- Position 4: 0x7b = '{' (CORRECT!)
- Position 31: 0xbc (need '}' = 0x7d)

### XOR Keys Needed for KCTF{
To transform rotated[0:5] into "KCTF{":
```
Position 0: 0x6b ('k') XOR 0x20 = 0x4b ('K')
Position 1: 0xa5 XOR 0xe6 = 0x43 ('C')
Position 2: 0xab XOR 0xff = 0x54 ('T')
Position 3: 0x5e ('^') XOR 0x18 = 0x46 ('F')
Position 4: 0x7b ('{') XOR 0x00 = 0x7b ('{') - already correct!
```

For position 31: 0xbc XOR 0xc1 = 0x7d ('}')

### Result of Position-Specific XOR
```
KCTF{[10]%[c4][be]%[07]H20*=[8c][d5][1b][ae][b4]w.[80][15][b7][b7][a3][ea]17}
```
The transformation produces valid KCTF{...} format but with mostly non-printable inner content.

---

## 4. Techniques Attempted and Why They Failed

### 4.1 Angr Symbolic Execution
**Approach:** Use angr to symbolically find inputs satisfying success condition
**Result:** Failed - "No solution found"
**Reason:** Path explosion due to complex state dependencies

### 4.2 Unicorn Emulation + Brute Force
**Approach:** Emulate validation and search for correct bytes position-by-position
**Result:** Successfully found unconstrained solution (return 1)
**Problem:** Unconstrained solution doesn't satisfy KCTF{ format requirement

### 4.3 Constrained Solve (KCTF{ prefix)
**Approach:** Find bytes for positions 5-31 that produce correct r13 values
**Result:** Found solution: `4b4354467b34f9f7839389c7bc1976c4993efa0c0b9a37f5acf1876147ebf87d`
**Problem:** Returns 0 (Failed) because positions 0-4 produce wrong r13 values

### 4.4 Genetic Algorithm
**Approach:** Evolve population of flag candidates to minimize r13 mismatches
**Result:** Best achieved ~4/32 matches with random KCTF{...} flags
**Reason:** State dependencies make gradient-based optimization ineffective

### 4.5 XOR Pattern Analysis
**Approach:** XOR expected vs actual r13 values, unconstrained vs expected
**Result:** XOR gives "UJ{#OPA&5rX" at specific positions - no clear pattern

### 4.6 Rotation + XOR Combinations
**Approach:** Rotate unconstrained solution and apply XOR transformations
**Result:** Can produce KCTF{...} format but validation still fails

### 4.7 H2O/Chemistry-Based Flags
**Approach:** Test flags based on H20, water, chemistry themes
**Result:** All failed - "H20" appears to be a red herring

### 4.8 Constant-Based Flags
**Approach:** Use binary constants (seeds, magic numbers) as flag content
**Result:** All failed

---

## 5. The Core Paradox (CONFIRMED)

### Mathematical Impossibility
The challenge is **mathematically impossible** with the KCTF{ format requirement:

1. **Format check requires:** First 5 bytes = "KCTF{", byte 31 = "}"
2. **Validation requires:** r13 values must match table at ALL 32 positions for var_61 = 0
3. **The problem:** With 'K' (0x4b) at position 0, r13 = 0xe8 (not 0x45)
4. **Result:** var_61 becomes non-zero at position 0 and CANNOT become 0

### Proof
```python
# Byte 0x8c at position 0 produces r13 = 0x45 (correct)
# Byte 0x4b ('K') at position 0 produces r13 = 0xe8 (wrong)

# With KCTF{ prefix:
#   Position 0: 'K' -> r13 = 0xe8, expected 0x45, XOR = 0xad != 0
#   var_61 |= 0xad -> var_61 is now non-zero
#   var_61 can NEVER become 0
```

### Implications
- **Real success (return 1):** IMPOSSIBLE with KCTF{...} format
- **Fake success (return 2):** IMPOSSIBLE (all accumulators become non-zero)
- **Any KCTF{...} input:** Always returns 0 (Failed)

---

## 6. Invalid Hypotheses

| Hypothesis | Status | Reason |
|------------|--------|--------|
| "Python r13 computation is correct" | INVALID | Diverges from Unicorn after position 0 |
| "Real success achievable with KCTF{" | INVALID | Mathematically impossible (proven) |
| "Flag hidden in binary padding" | INVALID | 524MB padding is entirely null bytes |
| "Tables modified at runtime" | INVALID | Tables are in .rodata, static |
| "H2O is water hint" | INVALID | It's "H20" (H-two-zero), not "H2O" |
| "XOR keys follow pattern" | INVALID | Keys [0x20, 0xe6, 0xff, 0x18, 0x00] have no obvious pattern |
| "Rotation reveals flag" | INVALID | Produces format but validation fails |

---

## 7. Remaining Possibilities

### 7.1 Challenge Design Flaw
The challenge may be unintentionally unsolvable due to a bug in the validation algorithm or table values.

### 7.2 Intentional Impossibility
The challenge may be a "troll" challenge designed to teach that some problems have no solution.

### 7.3 External Information Required
The actual flag may be revealed through:
- CTF infrastructure (flag in scoreboard)
- Author hint during competition
- Writeup after competition ends

### 7.4 Unconventional Solution
The "answer" might be:
- Submitting the unconstrained solution in hex format
- Recognizing and reporting the impossibility
- Finding the unconstrained solution itself

---

## 8. Files Created During Analysis

| File | Purpose |
|------|---------|
| `solve.py` | Initial angr solver (failed) |
| `solve2.py` | angr with DFS (failed) |
| `emu_solve.py` | Unicorn emulation solver |
| `bruteforce.py` | Random brute force |
| `fast_solve.py` | Binary execution tester |
| `z3_solve.py` | Z3-based tracer |
| `solve_r13.py` | Position-by-position r13 solver |
| `genetic_solve.py` | Genetic algorithm |
| `trace_accum.py` | Accumulator tracing |
| `check_tables.py` | Table comparison |
| `z3_precise.py` | Precise r13 computation |
| `verify_r13.py` | Unicorn vs Python comparison |
| `unicorn_solve.py` | Unicorn-based sequential solver |
| `find_fake_success.py` | Fake success search |
| `xor_analysis.py` | XOR pattern analysis |
| `unconstrained_search.py` | Unconstrained byte search |

---

## 9. Key Data Reference

### Unconstrained Solution
```
8cd51baeb4772e8015b7b7a3ea3137bc6ba5ab5e7b1025c4be25074832302a3d
```
- Returns 1 (Real success) via Unicorn emulation
- Printable chars: `w.17k^{%%H20*=`

### Expected r13 Values
```
45c001fb1e3dfd2ee57cccb638a614f36051fb1fd1e303f132fed63a22f3ad65
```

### XOR (Unconstrained ^ Expected)
```
c9151a55aa4ad3aef0cb7b15d297234f0bf45041aaf326358cdbd17210c38758
Printable: UJ{#OPA&5rX (at positions 3,5,10,14,15,18,19,22,23,27,31)
```

### Constrained Solution (KCTF{ prefix, correct r13 at 5-31)
```
4b4354467b34f9f7839389c7bc1976c4993efa0c0b9a37f5acf1876147ebf87d
```
- Returns 0 (Failed) - positions 0-4 produce wrong r13

---

## 10. Summary

**Final Conclusion:** The KrackM3 challenge contains a fundamental mathematical paradox. The KCTF{ format requirement is incompatible with the validation algorithm's r13 matching requirement. No input matching the required format can produce the expected r13 values at positions 0-4, making var_61 always non-zero and causing all KCTF{...} inputs to fail.

The unconstrained solution that achieves "Real flag accepted" is:
```
8cd51baeb4772e8015b7b7a3ea3137bc6ba5ab5e7b1025c4be25074832302a3d
```

The "H20" pattern (not "H2O"/water) appears to be either a red herring or a hint at the impossibility of the challenge.

**Recommendation:** Contact challenge author for clarification or await official writeup.
