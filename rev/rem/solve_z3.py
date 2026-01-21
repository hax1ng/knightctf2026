#!/usr/bin/env python3
"""
KrackM3 Solver using Z3 constraint solver
Since direct brute force is tricky due to complex state, let's use Z3.
"""
from z3 import *

def rol8(val, n):
    """8-bit rotate left for concrete values"""
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def rol64(val, n):
    """64-bit rotate left for concrete values"""
    n = n & 63
    return ((val << n) | (val >> (64 - n))) & 0xFFFFFFFFFFFFFFFF

def z3_rol8(val, n):
    """8-bit rotate left for Z3 BitVecs"""
    n = n & 7
    return (val << n) | LShR(val, 8 - n)

# Expected r13_5 values for the real flag
expected_0_11 = [0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6]
expected_12_21 = [0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3]
expected_22_31 = [0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65]

def get_expected(idx):
    if idx <= 11:
        return expected_0_11[idx]
    elif idx >= 12 and idx <= 21:
        return expected_12_21[idx - 12]
    else:
        return expected_22_31[idx - 22]

# Initial var_48 from data_4022c0
var_48_init = [0x42, 0x19, 0xa7, 0x5c, 0xd3, 0x0e, 0x91, 0x2f,
               0x33, 0x77, 0xb1, 0x08, 0xe9, 0x4d, 0x12, 0x6a]

def build_tables():
    """Build lookup tables"""
    table1 = list(range(256))
    prng = 0xf5a4ada5
    for i in range(255, 0, -1):
        prng = (prng ^ ((prng << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        prng = (prng ^ (prng >> 17)) & 0xFFFFFFFF
        prng = (prng ^ ((prng << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        j = prng % (i + 1)
        table1[i], table1[j] = table1[j], table1[i]

    table2 = [0] * 256
    for i in range(256):
        table2[table1[i]] = i

    table3 = []
    state = 0x99ed0ebacad10739
    for _ in range(256):
        state = (state ^ (state >> 12)) & 0xFFFFFFFFFFFFFFFF
        state = (state ^ ((state << 25) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        state = (state ^ (state >> 27)) & 0xFFFFFFFFFFFFFFFF
        state = (state * 0x2545f4914f6cdd1d) & 0xFFFFFFFFFFFFFFFF
        table3.append((state >> 56) & 0xFF)

    return table1, table2, table3

def solve_with_brute_force():
    """
    New approach: Since we know expected r13_5, state evolution is deterministic.
    For each position, brute force input char and check if r13_5 matches expected.
    The key is to evolve state USING the expected r13_5 (not the computed one).
    """
    table1, table2, table3 = build_tables()

    # Initial state
    rax = 0x4d
    r10 = 0x42
    r9 = 0x88e1db3e005d90ff  # -0x77e24c1ffa26f201 unsigned
    r8 = 0xb1eb4606f35cf7f9  # -0x4e14b9f90ca30807 unsigned
    r14 = 8
    r13_state = 0x2f
    rsi = 0xe
    var_48 = var_48_init.copy()

    flag = bytearray(32)

    print("Solving with brute force...")

    for pos in range(32):
        expected = get_expected(pos)
        found = False

        # rbp_2 = r10 + r9.b + (pos << 5) - pos
        rbp_2 = (r10 + (r9 & 0xFF) + ((pos << 5) & 0xFF) - pos) & 0xFF
        rbx_4 = (pos & 7) << 3

        # For finding the input char, we work backwards:
        # r13_5 = r13_4 ^ rax
        # r13_4 = lookup_val ^ r9.b ^ (const >> rbx_4).b
        # So: expected ^ rax = lookup_val ^ r9.b ^ (const >> rbx_4).b
        # lookup_val = expected ^ rax ^ r9.b ^ (const >> rbx_4).b

        target_r13_4 = expected ^ rax
        target_lookup_val = target_r13_4 ^ (r9 & 0xFF) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xFF)
        target_lookup_idx = table2[target_lookup_val & 0xFF]

        # lookup_idx = (r8 >> 32).b ^ rsi ^ rol8(inner, rot_amount)
        # So: rol8(inner, rot_amount) = target_lookup_idx ^ (r8 >> 32).b ^ rsi
        rot_result_target = target_lookup_idx ^ ((r8 >> 32) & 0xFF) ^ rsi

        # rot_amount = r13_state + pos + (r14 ^ r8.b)
        rot_amount = (r13_state + pos + (r14 ^ (r8 & 0xFF))) & 0xFF

        # inner = ror8(rot_result_target, rot_amount)
        # ror8(x, n) = rol8(x, 8-n)
        inner_target = rol8(rot_result_target, (8 - (rot_amount & 7)) & 7)

        # inner = (pos + pos*9*2).b ^ (r9 >> 16).b ^ r8.b ^ (const >> rbx_4).b ^ table3[(pos + r9).b] ^ (r11_1 + rbp_2)
        # So: r11_1 + rbp_2 = inner_target ^ (pos + pos*18).b ^ (r9 >> 16).b ^ r8.b ^ (const >> rbx_4).b ^ table3[(pos + r9).b]

        static_part = ((pos + pos * 18) & 0xFF)
        static_part ^= ((r9 >> 16) & 0xFF)
        static_part ^= (r8 & 0xFF)
        static_part ^= ((0x6a124de908b17733 >> rbx_4) & 0xFF)
        static_part ^= table3[(pos + r9) & 0xFF]

        input_plus_rbp2 = inner_target ^ static_part
        r11_1 = (input_plus_rbp2 - rbp_2) & 0xFF

        flag[pos] = r11_1

        print(f"Position {pos}: '{chr(r11_1) if 32 <= r11_1 < 127 else '?'}' (0x{r11_1:02x})")

        # Update state using expected r13_5
        r13_5 = expected

        # Update var_48
        idx1 = pos & 0xf
        var_48[idx1] = ((r13_5 ^ 0xa5) + r10 + r11_1) & 0xFF
        idx2 = (pos + 3) & 0xf
        var_48[idx2] ^= rol8((r11_1 + r13_5) & 0xFF, rbp_2)

        # Update r8, r9 for next iteration
        if pos < 31:
            # r8 update
            tmp = table3[(r13_5 + pos) & 0xFF] ^ 0x9e3779b97f4a7c15
            shift_val = ((r11_1 ^ r13_5) << rbx_4) ^ r8
            r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

            # r9 update
            rax_11 = (((r13_5 + 0x3d) & 0xFF) ^ ((r11_1 + pos) & 0xFF))
            rax_11 = (rax_11 * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
            rax_13 = (rax_11 ^ (rax_11 >> 33)) & 0xFFFFFFFFFFFFFFFF
            rax_13 = (rax_13 * 0xc2b2ae3d17d4b4af) & 0xFFFFFFFFFFFFFFFF
            r9 = ((rax_13 >> 29) ^ rax_13) & 0xFFFFFFFFFFFFFFFF

            # Read next state from var_48
            r10 = var_48[(pos + 1) & 0xf]
            r13_state = var_48[(pos + 8) & 0xf]
            r14 = var_48[(pos + 12) & 0xf]
            rsi = var_48[(pos + 6) & 0xf]
            rax = var_48[(pos + 14) & 0xf]

    try:
        result = flag.decode('ascii')
        print(f"\nFlag: {result}")
    except:
        print(f"\nFlag (hex): {flag.hex()}")
        # Print printable chars
        printable = ''.join(chr(c) if 32 <= c < 127 else '.' for c in flag)
        print(f"Flag (printable): {printable}")

    return flag

if __name__ == "__main__":
    solve_with_brute_force()
