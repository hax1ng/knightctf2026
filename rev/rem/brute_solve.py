#!/usr/bin/env python3
"""
KrackM3 Solver - Forward brute force approach
Directly simulate the algorithm and brute force each character.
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

def compute_r13_5_and_update(pos, input_char, state, table1, table3):
    """
    Compute r13_5 and return updated state.
    Following disassembly exactly.
    """
    rax, r10, r9, r8, r14, r13_st, rsi, var_48 = state

    # At start of loop iteration:
    # ebp = r10 + (r9 & 0xFFFFFFFF)  # but we use lower byte for rbp_2
    # Actually from disasm: lea ebp, [r10+r9] computes (r10 + r9) as 64-bit, takes lower 32
    # But then rbp_2 is ebp computed with shift...

    # Let's follow step by step from disasm block 2:
    # lea ebp, [r10+r9]      -> ebp = (r10 + r9) & 0xFFFFFFFF
    ebp_full = (r10 + r9) & 0xFFFFFFFF

    # add r13d, edi          -> r13_st += pos (but we pass r13_st already with pos added outside?)
    # No wait, we need to compute fresh each iteration.
    # Let me re-read... The state read r13 from var_48, then adds pos to it.
    r13_with_pos = (r13_st + pos) & 0xFFFFFFFF

    # shl edx, 0x5           -> edx = pos << 5
    edx = (pos << 5) & 0xFFFFFFFF

    # xor r14d, r8d          -> r14 ^= (r8 & 0xFFFFFFFF)
    r14_xored = (r14 ^ (r8 & 0xFFFFFFFF)) & 0xFFFFFFFF

    # ... later ...
    # sub edx, edi           -> edx -= pos  => edx = (pos << 5) - pos = pos * 31
    edx = (edx - pos) & 0xFFFFFFFF

    # add ebp, edx           -> ebp += edx  => ebp = (r10 + r9) + pos*31
    # This is rbp_2 used later
    rbp_2 = (ebp_full + edx) & 0xFF

    # rbx_4 = (pos & 7) << 3
    rbx_4 = (pos & 7) << 3

    # Inner part of rotated value (following disasm carefully):
    # lea edx, [rdi+rdi*8]   -> edx = pos * 9
    # lea edx, [rdi+rdx*2]   -> edx = pos + (pos*9)*2 = pos + pos*18 = pos*19
    edx = (pos * 19) & 0xFF

    # mov rcx, r9; shr rcx, 0x10  -> (r9 >> 16) & 0xFF used
    # xor ecx, r8d                -> ecx = (r9 >> 16) ^ r8
    # xor edx, ecx                -> edx ^= that
    edx ^= ((r9 >> 16) & 0xFF) ^ (r8 & 0xFF)

    # shr r15, cl (where r15 = 0x6a124de908b17733 and cl = rbx_4)
    # xor edx, r15d
    edx ^= ((0x6a124de908b17733 >> rbx_4) & 0xFF)

    # lea ecx, [rdi+r9]; movzx ecx, cl  -> (pos + r9) & 0xFF
    # xor dl, byte [r12+rcx]            -> xor with table3[(pos+r9)&0xFF]
    edx ^= table3[(pos + r9) & 0xFF]

    # lea ecx, [r11+rbp]; mov [rsp+2], cl  -> (input + rbp_2) stored
    # xor dl, byte [rsp+0x2]               -> xor with (input + rbp_2)
    edx ^= (input_char + rbp_2) & 0xFF

    # lea ecx, [r13+r14]                   -> rot_amount = r13_with_pos + r14_xored
    # But wait, at this point r13 has pos added, and r14 has r8 xored
    rot_amount = (r13_with_pos + r14_xored) & 0xFF

    # rol dl, cl
    rotated = rol8(edx, rot_amount)

    # mov rdx, r8; shr rdx, 0x20; xor edx, esi; xor edx, ecx (where ecx = rotated value)
    lookup_idx = (((r8 >> 32) & 0xFF) ^ rsi ^ rotated) & 0xFF

    # movzx r13d, byte [rsi+rdx]  -> lookup_val = table1[lookup_idx]
    lookup_val = table1[lookup_idx]

    # shr rdx, cl (rdx = 0x2f910ed35ca71942, cl = rbx_4)
    # xor r13d, r9d
    # xor r13d, edx
    r13_4 = lookup_val ^ (r9 & 0xFF) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xFF)

    # xor r13d, eax
    r13_5 = (r13_4 ^ rax) & 0xFF

    return r13_5

def update_state(pos, input_char, r13_5, state, table1, table3):
    """Update state for next iteration."""
    rax, r10, r9, r8, r14, r13_st, rsi, var_48 = state
    var_48 = var_48.copy()

    rbx_4 = (pos & 7) << 3

    # ebp calculation for this iteration
    ebp_full = (r10 + r9) & 0xFFFFFFFF
    edx = ((pos << 5) - pos) & 0xFFFFFFFF
    rbp_2 = (ebp_full + edx) & 0xFF

    # Update var_48[pos & 0xf]
    # mov byte [rsp+rdx+0x20], al  where al = (r13_5 ^ 0xa5) + r10 + input
    idx1 = pos & 0xf
    var_48[idx1] = ((r13_5 ^ 0xa5) + r10 + input_char) & 0xFF

    # xor byte [rsp+rax+0x20], dl where rax = (pos+3)&0xf, dl = rol((input+r13_5), rbp_2)
    idx2 = (pos + 3) & 0xf
    var_48[idx2] ^= rol8((input_char + r13_5) & 0xFF, rbp_2)

    if pos >= 31:
        return (rax, r10, r9, r8, r14, r13_st, rsi, var_48)

    # State updates from block 6
    # r8 update: r8 = (table3[(r13_5+pos)&0xFF] ^ golden_ratio) + rol64(shift_val, 7)
    tmp = table3[(r13_5 + pos) & 0xFF] ^ 0x9e3779b97f4a7c15
    shift_val = (((input_char ^ r13_5) & 0xFF) << rbx_4) ^ r8
    new_r8 = (tmp + rol64(shift_val, 7)) & 0xFFFFFFFFFFFFFFFF

    # r9 update
    r11_plus_pos = (input_char + pos) & 0xFF
    r13_plus_0x3d = (r13_5 + 0x3d) & 0xFF
    rax_11 = r13_plus_0x3d ^ r11_plus_pos
    rax_11 = (rax_11 * 0x100000001b3 + r9) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_11 ^ (rax_11 >> 33)) & 0xFFFFFFFFFFFFFFFF
    rax_13 = (rax_13 * 0xc2b2ae3d27d4eb4f) & 0xFFFFFFFFFFFFFFFF
    new_r9 = ((rax_13 >> 29) ^ rax_13) & 0xFFFFFFFFFFFFFFFF

    # Read new state from var_48
    new_r10 = var_48[(pos + 1) & 0xf]
    new_r13_st = var_48[(pos + 8) & 0xf]
    new_r14 = var_48[(pos + 12) & 0xf]
    new_rsi = var_48[(pos + 6) & 0xf]
    new_rax = var_48[(pos + 14) & 0xf]

    return (new_rax, new_r10, new_r9, new_r8, new_r14, new_r13_st, new_rsi, var_48)

def solve():
    table1, table2, table3 = build_tables()

    # Initial state
    state = (
        0x4d,  # rax
        0x42,  # r10
        0x881db3e005d90dff,  # r9
        0xb1eb4606f35cf7f9,  # r8
        8,     # r14
        0x2f,  # r13_st
        0xe,   # rsi
        var_48_init.copy()  # var_48
    )

    flag = bytearray(32)
    print("Brute forcing each position...")

    for pos in range(32):
        found = False
        for c in range(256):
            r13_5 = compute_r13_5_and_update(pos, c, state, table1, table3)
            if r13_5 == expected[pos]:
                flag[pos] = c
                print(f"Position {pos}: '{chr(c) if 32 <= c < 127 else '?'}' (0x{c:02x})")
                state = update_state(pos, c, r13_5, state, table1, table3)
                found = True
                break

        if not found:
            print(f"Position {pos}: NOT FOUND (expected 0x{expected[pos]:02x})")
            # Use expected to continue state evolution with placeholder
            state = update_state(pos, 0x41, expected[pos], state, table1, table3)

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
