#!/usr/bin/env python3
"""
KrackM3 CTF Challenge Solver
Simulates the validation algorithm and brute forces the flag character by character.
"""

import struct

def rol8(val, n):
    """8-bit rotate left"""
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def rol64(val, n):
    """64-bit rotate left"""
    n = n & 63
    return ((val << n) | (val >> (64 - n))) & 0xFFFFFFFFFFFFFFFF

# Expected values for the real flag from sub_401550 lookup
# data_4022a0 (indices 0-11)
expected_0_11 = bytes.fromhex("45c001fb1e3dfd2ee57cccb6")
# data_402290 (indices 12-21)
expected_12_21 = bytes.fromhex("38a614f36051fb1fd1e3")
# data_402280 (indices 22-31)
expected_22_31 = bytes.fromhex("03f132fed63a22f3ad65")

def get_expected(idx):
    """sub_401550: Get expected byte for position idx"""
    if idx <= 0xb:
        return expected_0_11[idx]
    elif idx - 0xc <= 9:
        return expected_12_21[idx - 0xc]
    elif idx - 0x16 <= 9:
        return expected_22_31[idx - 0x16]
    return 0

# Initial var_48 from data_4022c0
var_48_init = bytes.fromhex("4219a75cd30e912f3377b108e94d126a")

def build_tables():
    """
    Simulate sub_401320 and sub_401480 to build lookup tables.
    """
    # sub_401320: Build forward and reverse lookup tables
    # Uses XOR-shift PRNG starting with seed 0xf5a4ada5
    table1 = list(range(256))  # Initial sequential table

    # Fisher-Yates shuffle with PRNG
    prng = 0xf5a4ada5
    for i in range(255, 0, -1):
        # PRNG step
        prng = prng ^ ((prng << 13) & 0xFFFFFFFF)
        prng = prng ^ (prng >> 17)
        prng = (prng ^ ((prng << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF

        j = prng % (i + 1)
        table1[i], table1[j] = table1[j], table1[i]

    # Build reverse table
    table2 = [0] * 256
    for i in range(256):
        table2[table1[i]] = i

    # sub_401480: Generate random table with different PRNG
    table3 = []
    state = 0x99ed0ebacad10739  # -0x6612f14532ef8cc7 as unsigned
    for _ in range(256):
        state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
        state = ((state << 25) ^ state) & 0xFFFFFFFFFFFFFFFF
        state = ((state >> 27) ^ state) & 0xFFFFFFFFFFFFFFFF
        state = (state * 0x2545f4914f6cdd1d) & 0xFFFFFFFFFFFFFFFF
        table3.append((state >> 56) & 0xFF)

    return table1, table2, table3

def simulate_validation(flag_bytes, table1, table2, table3):
    """
    Simulate sub_401590 validation.
    Returns True if flag would be accepted as real flag.
    """
    # Initial values
    rax = 0x4d
    r10 = 0x42
    r9 = 0x88e1db3e005d90ff  # -0x77e24c1ffa26f201 as unsigned
    r8 = 0xb1eb4606f35cf7f9  # -0x4e14b9f90ca30807 as unsigned
    r14 = 8
    r13 = 0x2f
    rsi = 0xe

    var_48 = bytearray(var_48_init)
    var_61 = 0

    for rdi in range(32):
        r11_1 = flag_bytes[rdi]

        # rbp_2 = r10 + r9.b + (rdi << 5) - rdi
        rbp_2 = (r10 + (r9 & 0xFF) + ((rdi << 5) & 0xFF) - rdi) & 0xFF

        # rbx_4 = ((rdi & 7) << 3)
        rbx_4 = ((rdi & 7) << 3)

        # Complex calculation for r13_4
        # The lookup involves arg2 (table1), arg4 (table3)

        # Inner parts
        part1 = ((r8 >> 32) & 0xFF) ^ rsi
        part2 = (((rdi + ((rdi * 9) << 1)) & 0xFF) ^ ((r9 >> 16) & 0xFF) ^ (r8 & 0xFF))
        part3 = ((0x6a124de908b17733 >> rbx_4) & 0xFF)
        part4 = table3[(rdi + r9) & 0xFF]
        part5 = (r11_1 + rbp_2) & 0xFF

        combined = part2 ^ part3 ^ part4 ^ part5
        rol_amount = (r13 + rdi + (r14 ^ (r8 & 0xFF))) & 0xFF
        rotated = rol8(combined & 0xFF, rol_amount)

        lookup_idx = (part1 ^ rotated) & 0xFF
        lookup_val = table1[lookup_idx]

        r13_4 = (lookup_val ^ (r9 & 0xFF) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xFF)) & 0xFF
        r13_5 = r13_4 ^ rax

        expected = get_expected(rdi)
        var_61 |= expected ^ r13_5

        if var_61 != 0:
            return False, rdi, r13_5, expected

        # Update var_48
        idx1 = rdi & 0xf
        var_48[idx1] = ((r13_5 ^ 0xa5) + r10 + r11_1) & 0xFF

        idx2 = (rdi + 3) & 0xf
        var_48[idx2] ^= rol8((r11_1 + r13_5) & 0xFF, rbp_2)

        if rdi < 31:
            # Update state for next iteration
            # r8 update
            tmp = (table3[(r13_5 + rdi) & 0xFF] ^ 0x9e3779b97f4a7c15) & 0xFFFFFFFFFFFFFFFF
            shift_val = (((r11_1 ^ r13_5) & 0xFF) << rbx_4) ^ r8
            r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

            # r9 update (FNV-like hash)
            rax_11 = (((r13_5 + 0x3d) ^ (r11_1 + rdi)) * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
            rax_13 = ((rax_11 ^ (rax_11 >> 33)) * 0xc2b2ae3d7d4db4af) & 0xFFFFFFFFFFFFFFFF  # -0x3d4d51c2d82b14b1 unsigned
            r9 = (rax_13 >> 29) ^ rax_13

            # Update other state from var_48
            r10 = var_48[(rdi + 1) & 0xf]
            r13 = var_48[(rdi + 8) & 0xf]
            r14 = var_48[(rdi + 12) & 0xf]
            rsi = var_48[(rdi + 6) & 0xf]
            rax = var_48[(rdi + 14) & 0xf]

    return var_61 == 0, 32, 0, 0

def solve():
    table1, table2, table3 = build_tables()

    # Start with known prefix and suffix
    flag = bytearray(b"KCTF{" + b"?" * 26 + b"}")

    # Brute force each character
    charset = (b"0123456789abcdefghijklmnopqrstuvwxyz"
               b"ABCDEFGHIJKLMNOPQRSTUVWXYZ_-!@#$%^&*(){}[]")

    print("Solving KrackM3...")
    print(f"Initial: {flag.decode(errors='replace')}")

    # For positions 5-30 (inside the braces)
    for pos in range(5, 31):
        found = False
        for c in charset:
            flag[pos] = c
            success, fail_pos, got, exp = simulate_validation(flag, table1, table2, table3)
            if fail_pos > pos:  # Passed this position
                print(f"Position {pos}: '{chr(c)}' (0x{c:02x})")
                found = True
                break

        if not found:
            print(f"Position {pos}: No match found, trying all bytes...")
            for c in range(256):
                flag[pos] = c
                success, fail_pos, got, exp = simulate_validation(flag, table1, table2, table3)
                if fail_pos > pos:
                    print(f"Position {pos}: 0x{c:02x}")
                    found = True
                    break

        if not found:
            print(f"Position {pos}: FAILED to find valid char")
            break

    print(f"\nFinal flag: {flag.decode(errors='replace')}")

    # Verify
    success, fail_pos, got, exp = simulate_validation(flag, table1, table2, table3)
    print(f"Validation: {'SUCCESS' if success else f'FAILED at pos {fail_pos}'}")

    return flag

if __name__ == "__main__":
    flag = solve()
