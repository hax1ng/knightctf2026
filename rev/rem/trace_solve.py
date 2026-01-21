#!/usr/bin/env python3
"""
KrackM3 Solver - Careful trace following disassembly exactly
Key insight: r14 and r13 are treated as 32-bit in the XOR and ADD operations
"""

def rol8(val, n):
    n = n & 7  # 8-bit rotation, count mod 8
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

def compute_r13_5(pos, input_char, rax, r10, r9, r8, r14, r13_st, rsi, table1, table3):
    """
    Compute r13_5 following disassembly exactly.
    Returns r13_5 and intermediate values needed for state update.
    """
    # Block 2 at 0x4016c7:
    # lea ebp, [r10+r9]          ; ebp = (r10 + r9) & 0xFFFFFFFF (but really uses low bytes)
    # Since r10 is small (byte from var_48) and r9 is 64-bit, lea uses low 32 bits
    ebp = (r10 + (r9 & 0xFFFFFFFF)) & 0xFFFFFFFF

    # add r13d, edi              ; r13 += pos
    r13_local = (r13_st + pos) & 0xFFFFFFFF

    # shl edx, 0x5               ; edx = pos << 5
    edx = (pos << 5) & 0xFFFFFFFF

    # xor r14d, r8d              ; r14 ^= r8.d
    r14_local = (r14 ^ (r8 & 0xFFFFFFFF)) & 0xFFFFFFFF

    # sub edx, edi               ; edx -= pos => edx = pos * 31
    edx = (edx - pos) & 0xFFFFFFFF

    # add ebp, edx               ; ebp += edx => ebp = (r10 + r9) + pos*31
    ebp = (ebp + edx) & 0xFFFFFFFF
    rbp_2 = ebp & 0xFF  # Used as byte

    # rbx_4 = (pos & 7) << 3
    rbx_4 = (pos & 7) << 3

    # Inner computation for rotation:
    # lea edx, [rdi+rdi*8]       ; edx = pos * 9
    # lea edx, [rdi+rdx*2]       ; edx = pos + pos*18 = pos*19
    edx = (pos * 19) & 0xFF

    # mov rcx, r9; shr rcx, 0x10 ; (r9 >> 16)
    # xor ecx, r8d               ; ecx = (r9 >> 16) ^ r8
    # xor edx, ecx               ; edx ^= ((r9>>16) ^ r8)
    ecx = ((r9 >> 16) ^ r8) & 0xFFFFFFFF
    edx = (edx ^ ecx) & 0xFF

    # shr r15, cl (where r15=0x6a124de908b17733, cl=rbx_4)
    # xor edx, r15d
    r15_shifted = (0x6a124de908b17733 >> rbx_4) & 0xFF
    edx = (edx ^ r15_shifted) & 0xFF

    # lea ecx, [rdi+r9]; movzx ecx, cl   ; (pos + r9) & 0xFF
    # xor dl, byte [r12+rcx]              ; table3[(pos+r9)&0xFF]
    table3_idx = (pos + r9) & 0xFF
    edx = (edx ^ table3[table3_idx]) & 0xFF

    # xor dl, byte [rsp+0x2]    ; (input + rbp_2) & 0xFF
    edx = (edx ^ ((input_char + rbp_2) & 0xFF)) & 0xFF

    # lea ecx, [r13+r14]         ; rot_amount = r13_local + r14_local
    rot_amount = (r13_local + r14_local) & 0xFFFFFFFF

    # rol dl, cl                  ; rotate edx by rot_amount
    rotated = rol8(edx, rot_amount & 0xFF)

    # mov rdx, r8; shr rdx, 0x20  ; (r8 >> 32) & 0xFF
    # xor edx, esi                ; ^= rsi
    # xor edx, ecx                ; ^= rotated
    lookup_idx = (((r8 >> 32) & 0xFF) ^ rsi ^ rotated) & 0xFF

    # movzx r13d, byte [rsi+rdx]  ; lookup_val = table1[lookup_idx]
    lookup_val = table1[lookup_idx]

    # shr rdx, cl (rdx=0x2f910ed35ca71942, cl=rbx_4)
    # xor r13d, r9d
    # xor r13d, edx
    const_shifted = (0x2f910ed35ca71942 >> rbx_4) & 0xFF
    r13_4 = (lookup_val ^ (r9 & 0xFF) ^ const_shifted) & 0xFF

    # xor r13d, eax
    r13_5 = (r13_4 ^ rax) & 0xFF

    return r13_5, rbp_2, rbx_4

def update_state(pos, input_char, r13_5, rbp_2, rbx_4, rax, r10, r9, r8, r14, r13_st, rsi, var_48, table3):
    """Update state for next iteration."""
    var_48 = var_48.copy()

    # Update var_48[pos & 0xf] = (r13_5 ^ 0xa5) + r10 + input_char
    idx1 = pos & 0xf
    var_48[idx1] = ((r13_5 ^ 0xa5) + r10 + input_char) & 0xFF

    # Update var_48[(pos+3) & 0xf] ^= rol8((input_char + r13_5), rbp_2)
    idx2 = (pos + 3) & 0xf
    var_48[idx2] = (var_48[idx2] ^ rol8((input_char + r13_5) & 0xFF, rbp_2)) & 0xFF

    if pos >= 31:
        return rax, r10, r9, r8, r14, r13_st, rsi, var_48

    # r8 update
    tmp = table3[(r13_5 + pos) & 0xFF] ^ 0x9e3779b97f4a7c15
    shift_val = (((input_char ^ r13_5) & 0xFF) << rbx_4) ^ r8
    new_r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

    # r9 update
    rax_11 = ((r13_5 + 0x3d) & 0xFF) ^ ((input_char + pos) & 0xFF)
    rax_11 = (rax_11 * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_11 ^ (rax_11 >> 33)) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_13 * 0xc2b2ae3d27d4eb4f) & 0xFFFFFFFFFFFFFFFF
    new_r9 = ((rax_13 >> 29) ^ rax_13) & 0xFFFFFFFFFFFFFFFF

    # Read new state from updated var_48
    new_r10 = var_48[(pos + 1) & 0xf]
    new_r13_st = var_48[(pos + 8) & 0xf]
    new_r14 = var_48[(pos + 12) & 0xf]
    new_rsi = var_48[(pos + 6) & 0xf]
    new_rax = var_48[(pos + 14) & 0xf]

    return new_rax, new_r10, new_r9, new_r8, new_r14, new_r13_st, new_rsi, var_48

def solve():
    table1, table2, table3 = build_tables()

    # Initial state from disassembly
    rax = 0x4d
    r10 = 0x42
    r9 = 0x881db3e005d90dff
    r8 = 0xb1eb4606f35cf7f9
    r14 = 8
    r13_st = 0x2f
    rsi = 0xe
    var_48 = var_48_init.copy()

    flag = bytearray(32)
    print("Solving with careful trace...")

    for pos in range(32):
        found = False
        for c in range(256):
            r13_5, rbp_2, rbx_4 = compute_r13_5(pos, c, rax, r10, r9, r8, r14, r13_st, rsi, table1, table3)
            if r13_5 == expected[pos]:
                flag[pos] = c
                print(f"Position {pos}: '{chr(c) if 32 <= c < 127 else '?'}' (0x{c:02x}), r13_5=0x{r13_5:02x}")
                rax, r10, r9, r8, r14, r13_st, rsi, var_48 = update_state(
                    pos, c, r13_5, rbp_2, rbx_4, rax, r10, r9, r8, r14, r13_st, rsi, var_48, table3)
                found = True
                break

        if not found:
            print(f"Position {pos}: NOT FOUND (expected 0x{expected[pos]:02x})")
            # Debug: print what we get for printable chars
            for c in b"KCTF{}_abcdefghijklmnopqrstuvwxyz0123456789":
                r13_5, _, _ = compute_r13_5(pos, c, rax, r10, r9, r8, r14, r13_st, rsi, table1, table3)
                print(f"  '{chr(c)}' -> r13_5=0x{r13_5:02x}")
            break

    try:
        result = flag.decode('ascii')
        print(f"\nFlag: {result}")
    except:
        print(f"\nFlag (hex): {flag.hex()}")
        printable = ''.join(chr(c) if 32 <= c < 127 else '.' for c in flag)
        print(f"Flag (printable): {printable}")

    return flag

if __name__ == "__main__":
    solve()
