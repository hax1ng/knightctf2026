#!/usr/bin/env python3
"""
Debug: Check what r13_5 we get for "KCTF{" at positions 0-4
"""

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def rol64(val, n):
    n = n & 63
    return ((val << n) | (val >> (64 - n))) & 0xFFFFFFFFFFFFFFFF

# Expected r13_5 values
expected = [0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6,
            0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3,
            0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65]

var_48_init = [0x42, 0x19, 0xa7, 0x5c, 0xd3, 0x0e, 0x91, 0x2f,
               0x33, 0x77, 0xb1, 0x08, 0xe9, 0x4d, 0x12, 0x6a]

def build_tables():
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

def compute_r13_5(pos, input_char, rax, r10, r9, r8, r14, r13_st, rsi, table1, table3, debug=False):
    ebp = (r10 + (r9 & 0xFFFFFFFF)) & 0xFFFFFFFF
    r13_local = (r13_st + pos) & 0xFFFFFFFF
    edx_init = (pos << 5) & 0xFFFFFFFF
    r14_local = (r14 ^ (r8 & 0xFFFFFFFF)) & 0xFFFFFFFF
    edx_init = (edx_init - pos) & 0xFFFFFFFF
    ebp = (ebp + edx_init) & 0xFFFFFFFF
    rbp_2 = ebp & 0xFF
    rbx_4 = (pos & 7) << 3

    edx = (pos * 19) & 0xFF
    ecx = ((r9 >> 16) ^ r8) & 0xFFFFFFFF
    edx = (edx ^ ecx) & 0xFF
    r15_shifted = (0x6a124de908b17733 >> rbx_4) & 0xFF
    edx = (edx ^ r15_shifted) & 0xFF
    table3_idx = (pos + r9) & 0xFF
    edx = (edx ^ table3[table3_idx]) & 0xFF
    edx = (edx ^ ((input_char + rbp_2) & 0xFF)) & 0xFF
    rot_amount = (r13_local + r14_local) & 0xFFFFFFFF
    rotated = rol8(edx, rot_amount & 0xFF)
    lookup_idx = (((r8 >> 32) & 0xFF) ^ rsi ^ rotated) & 0xFF
    lookup_val = table1[lookup_idx]
    const_shifted = (0x2f910ed35ca71942 >> rbx_4) & 0xFF
    r13_4 = (lookup_val ^ (r9 & 0xFF) ^ const_shifted) & 0xFF
    r13_5 = (r13_4 ^ rax) & 0xFF

    if debug:
        print(f"  ebp=0x{ebp:08x}, rbp_2=0x{rbp_2:02x}")
        print(f"  r13_local=0x{r13_local:08x}, r14_local=0x{r14_local:08x}")
        print(f"  rot_amount=0x{rot_amount:08x} (& 7 = {rot_amount & 7})")
        print(f"  edx_before_rot=0x{(edx ^ ((input_char + rbp_2) & 0xFF)) ^ ((input_char + rbp_2) & 0xFF):02x}")
        print(f"  rotated=0x{rotated:02x}, lookup_idx=0x{lookup_idx:02x}")
        print(f"  lookup_val=0x{lookup_val:02x}, r13_4=0x{r13_4:02x}, r13_5=0x{r13_5:02x}")

    return r13_5, rbp_2, rbx_4

def main():
    table1, table2, table3 = build_tables()

    # Initial state
    rax = 0x4d
    r10 = 0x42
    r9 = 0x881db3e005d90dff
    r8 = 0xb1eb4606f35cf7f9
    r14 = 8
    r13_st = 0x2f
    rsi = 0xe

    print("Testing 'K' (0x4B) at position 0:")
    r13_5, _, _ = compute_r13_5(0, ord('K'), rax, r10, r9, r8, r14, r13_st, rsi, table1, table3, debug=True)
    print(f"Result: r13_5 = 0x{r13_5:02x}, expected = 0x{expected[0]:02x}")
    print(f"Match: {r13_5 == expected[0]}")

    print("\nTesting first 5 chars of 'KCTF{' (without state evolution):")
    test_flag = "KCTF{"
    for i, c in enumerate(test_flag):
        r13_5, _, _ = compute_r13_5(i, ord(c), rax, r10, r9, r8, r14, r13_st, rsi, table1, table3)
        print(f"  pos {i} '{c}': r13_5=0x{r13_5:02x}, expected=0x{expected[i]:02x}, match={r13_5 == expected[i]}")

    # What char produces expected[0] = 0x45?
    print(f"\nSearching for char that produces r13_5=0x{expected[0]:02x} at pos 0:")
    for c in range(256):
        r13_5, _, _ = compute_r13_5(0, c, rax, r10, r9, r8, r14, r13_st, rsi, table1, table3)
        if r13_5 == expected[0]:
            print(f"  Found: 0x{c:02x} ('{chr(c) if 32 <= c < 127 else '?'}')")
            break

if __name__ == "__main__":
    main()
