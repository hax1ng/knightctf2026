#!/usr/bin/env python3
"""
KrackM3 CTF Challenge Solver
The key insight: we know the expected r13_5 values, so we can compute state evolution
and brute-force each input character to produce the correct r13_5.
"""

def rol8(val, n):
    """8-bit rotate left"""
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def rol64(val, n):
    """64-bit rotate left"""
    n = n & 63
    return ((val << n) | (val >> (64 - n))) & 0xFFFFFFFFFFFFFFFF

# Expected r13_5 values for the real flag from sub_401550
# data_4022a0 (indices 0-11): 45 c0 01 fb 1e 3d fd 2e e5 7c cc b6
# data_402290 (indices 12-21): 38 a6 14 f3 60 51 fb 1f d1 e3
# data_402280 (indices 22-31): 03 f1 32 fe d6 3a 22 f3 ad 65

expected_0_11 = [0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6]
expected_12_21 = [0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3]
expected_22_31 = [0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65]

def get_expected(idx):
    """Get expected r13_5 for position idx"""
    if idx <= 11:
        return expected_0_11[idx]
    elif idx >= 12 and idx <= 21:
        return expected_12_21[idx - 12]
    elif idx >= 22 and idx <= 31:
        return expected_22_31[idx - 22]
    return 0

# Initial var_48 from data_4022c0: 42 19 a7 5c d3 0e 91 2f 33 77 b1 08 e9 4d 12 6a
var_48_init = [0x42, 0x19, 0xa7, 0x5c, 0xd3, 0x0e, 0x91, 0x2f,
               0x33, 0x77, 0xb1, 0x08, 0xe9, 0x4d, 0x12, 0x6a]

def build_tables():
    """Build lookup tables from sub_401320 and sub_401480"""

    # sub_401320: Build forward table (0-255), then shuffle with PRNG, then build reverse
    table1 = list(range(256))  # Initial sequential

    # Fisher-Yates shuffle with XOR-shift PRNG starting at seed 0xf5a4ada5
    prng = 0xf5a4ada5
    for i in range(255, 0, -1):
        # PRNG step: var_c = (((var_c << 13) ^ var_c) ^ ((that >> 17))) ^ ((that << 5))
        prng = (prng ^ ((prng << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        prng = (prng ^ (prng >> 17)) & 0xFFFFFFFF
        prng = (prng ^ ((prng << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF

        j = prng % (i + 1)
        table1[i], table1[j] = table1[j], table1[i]

    # Build reverse table (table2)
    table2 = [0] * 256
    for i in range(256):
        table2[table1[i]] = i

    # sub_401480: Generate table3 with different PRNG (splitmix64-like)
    table3 = []
    state = 0x99ed0ebacad10739  # -0x6612f14532ef8cc7 as unsigned 64-bit
    for _ in range(256):
        state = (state ^ (state >> 12)) & 0xFFFFFFFFFFFFFFFF
        state = (state ^ ((state << 25) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        state = (state ^ (state >> 27)) & 0xFFFFFFFFFFFFFFFF
        state = (state * 0x2545f4914f6cdd1d) & 0xFFFFFFFFFFFFFFFF
        table3.append((state >> 56) & 0xFF)

    return table1, table2, table3

def compute_r13_5(rdi, r11_1, r8, r9, r10, r13, r14, rsi, rax, var_48, table1, table3):
    """
    Compute r13_5 for a given input character at position rdi
    This replicates the computation at 0x40176d in sub_401590
    """
    # rbp_2 = r10 + r9.b + (rdi << 5) - rdi
    rbp_2 = (r10 + (r9 & 0xFF) + ((rdi << 5) & 0xFF) - rdi) & 0xFF

    # rbx_4 = ((rdi & 7) << 3)
    rbx_4 = (rdi & 7) << 3

    # Complex calculation for r13_4:
    # Inner part to be rotated
    inner = ((rdi + ((rdi * 9) << 1)) & 0xFF)  # (rdi + (rdi*9 << 1)).b
    inner ^= ((r9 >> 16) & 0xFF)  # (r9 >> 0x10).b
    inner ^= (r8 & 0xFF)  # r8.b
    inner ^= ((0x6a124de908b17733 >> rbx_4) & 0xFF)  # (0x6a124de908b17733 >> rbx_4).b
    inner ^= table3[(rdi + r9) & 0xFF]  # *(arg4 + (rdi + r9).b)
    inner ^= ((r11_1 + rbp_2) & 0xFF)  # (r11_1 + rbp_2)

    # Rotation amount
    rot_amount = (r13 + rdi + (r14 ^ (r8 & 0xFF))) & 0xFF
    rotated = rol8(inner & 0xFF, rot_amount)

    # Lookup index
    lookup_idx = ((r8 >> 32) & 0xFF) ^ rsi ^ rotated
    lookup_val = table1[lookup_idx & 0xFF]

    # r13_4 = lookup ^ r9.b ^ (constant >> rbx_4).b
    r13_4 = lookup_val ^ (r9 & 0xFF) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xFF)

    # r13_5 = r13_4 ^ rax
    r13_5 = (r13_4 ^ rax) & 0xFF

    return r13_5, rbp_2

def update_state(rdi, r11_1, r13_5, r8, r9, var_48, table3, rbp_2):
    """Update state variables for next iteration"""
    rbx_4 = (rdi & 7) << 3

    # Update var_48
    idx1 = rdi & 0xf
    var_48[idx1] = ((r13_5 ^ 0xa5) + var_48[(rdi + 1) & 0xf] + r11_1) & 0xFF
    # Wait, we need to use the r10 value BEFORE it gets updated
    # Actually looking at the code, var_48 update uses r10 which is from var_48[(rdi+1)&0xf]
    # Let's re-read this...

    # Looking more carefully at decompiled code:
    # *(&var_48 + (rdi & 0xf)) = (r13_5 ^ 0xa5) + r10 + r11_1
    # where r10 was already read as r10 at start of this iteration

    idx2 = (rdi + 3) & 0xf
    var_48[idx2] ^= rol8((r11_1 + r13_5) & 0xFF, rbp_2)

    # Update r8
    tmp = table3[(r13_5 + rdi) & 0xFF] ^ 0x9e3779b97f4a7c15
    shift_val = ((r11_1 ^ r13_5) << rbx_4) ^ r8
    r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

    # Update r9 (FNV-like hash with mix)
    rax_11 = (((r13_5 + 0x3d) & 0xFF) ^ ((r11_1 + rdi) & 0xFF))
    rax_11 = (rax_11 * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_11 ^ (rax_11 >> 33)) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_13 * 0xc2b2ae3d17d4b4af) & 0xFFFFFFFFFFFFFFFF  # -0x3d4d51c2d82b14b1
    r9 = ((rax_13 >> 29) ^ rax_13) & 0xFFFFFFFFFFFFFFFF

    return r8, r9

def solve():
    table1, table2, table3 = build_tables()

    # Initial state
    rax = 0x4d
    r10 = 0x42
    r9 = 0x88e1db3e005d90ff  # -0x77e24c1ffa26f201 as unsigned
    r8 = 0xb1eb4606f35cf7f9  # -0x4e14b9f90ca30807 as unsigned
    r14 = 8
    r13 = 0x2f
    rsi = 0xe
    var_48 = var_48_init.copy()

    flag = bytearray(32)

    print("Solving KrackM3...")

    for pos in range(32):
        expected = get_expected(pos)
        found = False

        # Brute force input character
        for c in range(256):
            computed, rbp_2 = compute_r13_5(pos, c, r8, r9, r10, r13, r14, rsi, rax, var_48, table1, table3)

            if computed == expected:
                flag[pos] = c
                found = True
                print(f"Position {pos}: '{chr(c) if 32 <= c < 127 else '?'}' (0x{c:02x}), expected=0x{expected:02x}")

                # Update var_48 for this position
                idx1 = pos & 0xf
                var_48[idx1] = ((expected ^ 0xa5) + r10 + c) & 0xFF
                idx2 = (pos + 3) & 0xf
                var_48[idx2] ^= rol8((c + expected) & 0xFF, rbp_2)

                # Update state for next iteration
                if pos < 31:
                    rbx_4 = (pos & 7) << 3

                    # Update r8
                    tmp = table3[(expected + pos) & 0xFF] ^ 0x9e3779b97f4a7c15
                    shift_val = ((c ^ expected) << rbx_4) ^ r8
                    r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

                    # Update r9
                    rax_11 = (((expected + 0x3d) & 0xFF) ^ ((c + pos) & 0xFF))
                    rax_11 = (rax_11 * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
                    rax_13 = (rax_11 ^ (rax_11 >> 33)) & 0xFFFFFFFFFFFFFFFF
                    rax_13 = (rax_13 * 0xc2b2ae3d17d4b4af) & 0xFFFFFFFFFFFFFFFF
                    r9 = ((rax_13 >> 29) ^ rax_13) & 0xFFFFFFFFFFFFFFFF

                    # Read next state from var_48
                    r10 = var_48[(pos + 1) & 0xf]
                    r13 = var_48[(pos + 8) & 0xf]
                    r14 = var_48[(pos + 12) & 0xf]
                    rsi = var_48[(pos + 6) & 0xf]
                    rax = var_48[(pos + 14) & 0xf]

                break

        if not found:
            print(f"Position {pos}: FAILED (expected 0x{expected:02x})")

    try:
        result = flag.decode('ascii')
        print(f"\nFlag: {result}")
    except:
        print(f"\nFlag (hex): {flag.hex()}")
        print(f"Flag (partial): {flag}")

    return flag

if __name__ == "__main__":
    solve()
