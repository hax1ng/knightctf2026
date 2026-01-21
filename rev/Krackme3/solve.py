#!/usr/bin/env python3
"""
KrackM3 CTF Challenge Solver - Debug Version
KnightCTF 2026
"""

def generate_sbox():
    """Generate S-box using PRNG seed 0xf5a4ada5"""
    sbox = list(range(256))
    state = 0xf5a4ada5
    for i in range(255, 0, -1):
        state = state ^ ((state << 13) & 0xffffffff)
        state = state ^ (state >> 17)
        state = state ^ ((state << 5) & 0xffffffff)
        state = state & 0xffffffff
        j = state % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]

    inv_sbox = [0] * 256
    for i in range(256):
        inv_sbox[sbox[i]] = i
    return sbox, inv_sbox

def generate_prng_table():
    """Generate 256-byte table using xorshift64 PRNG"""
    table = []
    state = 0x99ed0ebacd107339  # Correct seed from disassembly
    for _ in range(256):
        rdx = state >> 12
        rax = state ^ rdx
        rdx = (rax << 25) & 0xffffffffffffffff
        rdx = rdx ^ rax
        rax = rdx >> 27
        rax = rax ^ rdx
        state = (rax * 0x2545f4914f6cdd1d) & 0xffffffffffffffff
        table.append((state >> 56) & 0xff)
    return table

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xff

def rol64(val, n):
    n = n & 63
    return ((val << n) | (val >> (64 - n))) & 0xffffffffffffffff

# Expected r13_5 values for real flag
expected_real = [
    0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6,
    0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3,
    0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65
]

# Initial var_48 from data_4022c0
init_var48 = [0x42, 0x19, 0xa7, 0x5c, 0xd3, 0x0e, 0x91, 0x2f,
              0x33, 0x77, 0xb1, 0x08, 0xe9, 0x4d, 0x12, 0x6a]

# Constants from disassembly
INIT_R9 = 0x881db3e005d90dff
INIT_R8 = 0xb1eb4606f35cf7f9
CONST1 = 0x6a124de908b17733
CONST2 = 0x2f910ed35ca71942
GOLDEN = 0x9e3779b97f4a7c15
FNV_PRIME = 0x100000001b3
MIX_CONST = 0xc2b2ae3d27d4eb4f

def solve():
    sbox, inv_sbox = generate_sbox()
    prng_table = generate_prng_table()

    print("First 16 sbox entries:", [hex(x) for x in sbox[:16]])
    print("First 16 prng_table entries:", [hex(x) for x in prng_table[:16]])

    class State:
        def __init__(self):
            self.rax = 0x4d
            self.r10 = 0x42
            self.r9 = INIT_R9
            self.r8 = INIT_R8
            self.r14 = 8
            self.r13_reg = 0x2f  # r13d register value
            self.rsi = 0x0e
            self.var_48 = init_var48.copy()

        def copy(self):
            s = State()
            s.rax = self.rax
            s.r10 = self.r10
            s.r9 = self.r9
            s.r8 = self.r8
            s.r14 = self.r14
            s.r13_reg = self.r13_reg
            s.rsi = self.rsi
            s.var_48 = self.var_48.copy()
            return s

    def compute_r13_5_and_next_state(state, rdi, r11_1, debug=False):
        """Compute r13_5 for a given input char and return new state
        Following disassembly more carefully:

        004016ce  lea     ebp, [r10+r9]     # ebp = r10d + r9d (32-bit add)
        004016d2  add     r13d, edi         # r13d += edi
        004016d5  shl     edx, 0x5          # edx = rdi << 5
        004016d8  xor     r14d, r8d         # r14d ^= r8d
        ...
        004016ef  sub     edx, edi          # edx = (rdi << 5) - rdi = rdi * 31
        004016f3  add     ebp, edx          # ebp = r10d + r9d + rdi*31
        """
        s = state.copy()

        # ebp = r10 + r9 (32-bit), then ebp += rdi*31
        ebp = ((s.r10 & 0xffffffff) + (s.r9 & 0xffffffff)) & 0xffffffff
        ebp = (ebp + (rdi * 31)) & 0xffffffff
        rbp_2 = ebp & 0xff

        # r13 += rdi (for this iteration only, used for rol amount)
        r13_for_rol = (s.r13_reg + rdi) & 0xffffffff

        # r14 ^= r8 (for this iteration only)
        r14_xored = (s.r14 ^ (s.r8 & 0xff)) & 0xff

        # rbx_4 = (rdi & 7) << 3
        rbx_4 = ((rdi & 7) << 3)

        # Calculate edx for index into sbox
        # edx = rdi * 19
        edx = (rdi * 19) & 0xffffffff

        # ecx_byte = (r11 + rbp_2) for later xor
        ecx_byte = (r11_1 + rbp_2) & 0xff

        # edx ^= (r9 >> 16) ^ r8
        shift_r9_16 = (s.r9 >> 16) & 0xffffffff
        edx = (edx ^ ((shift_r9_16 ^ (s.r8 & 0xffffffff)) & 0xff)) & 0xff

        # edx ^= (CONST1 >> rbx_4) & 0xff
        r15_shifted = (CONST1 >> rbx_4) & 0xff
        edx = (edx ^ r15_shifted) & 0xff

        # edx ^= prng_table[(rdi + r9) & 0xff]
        prng_idx = (rdi + (s.r9 & 0xff)) & 0xff
        edx = (edx ^ prng_table[prng_idx]) & 0xff

        # edx ^= ecx_byte
        edx = (edx ^ ecx_byte) & 0xff

        # rol edx, (r13_for_rol + r14_xored) & 0xff
        rol_amount = (r13_for_rol + r14_xored) & 0xff
        edx = rol8(edx, rol_amount)

        # Now: ecx = edx (rol result), edx = (r8 >> 32), edx ^= rsi, edx ^= ecx
        rol_result = edx
        edx = ((s.r8 >> 32) ^ s.rsi) & 0xff
        edx = (edx ^ rol_result) & 0xff

        if debug:
            print(f"  rdi={rdi}, r11_1={hex(r11_1)}, rbp_2={hex(rbp_2)}")
            print(f"  rbx_4={rbx_4}, r13_for_rol={hex(r13_for_rol)}, r14_xored={hex(r14_xored)}")
            print(f"  sbox_idx={hex(edx)}, sbox[{hex(edx)}]={hex(sbox[edx])}")

        # r13_4 = sbox[edx] ^ r9.b ^ (CONST2 >> rbx_4).b
        r13_4 = sbox[edx] ^ (s.r9 & 0xff) ^ ((CONST2 >> rbx_4) & 0xff)

        # r13_5 = r13_4 ^ rax
        r13_5 = (r13_4 ^ s.rax) & 0xff

        if debug:
            print(f"  r13_4={hex(r13_4)}, rax={hex(s.rax)}, r13_5={hex(r13_5)}")

        # Update state for next iteration
        rdx = rdi + 1

        # r8 update: r8 = (prng_table[(r13_5+rdi)&0xff] ^ GOLDEN) + rol64((r11^r13_5)<<rbx_4 ^ r8, 7)
        shl_val = (((r11_1 ^ r13_5) & 0xff) << rbx_4) & 0xffffffffffffffff
        r8_xored = shl_val ^ s.r8
        r8_rol = rol64(r8_xored, 7)
        prng_val = prng_table[(r13_5 + rdi) & 0xff]
        s.r8 = ((prng_val ^ GOLDEN) + r8_rol) & 0xffffffffffffffff

        # r9 update using FNV-like hash
        eax_val = ((r13_5 + 0x3d) ^ ((r11_1 + rdi) & 0xff)) & 0xff
        rax_1 = (eax_val * FNV_PRIME + s.r9) & 0xffffffffffffffff
        rax_2 = (rax_1 ^ (rax_1 >> 33)) & 0xffffffffffffffff
        rax_3 = (rax_2 * MIX_CONST) & 0xffffffffffffffff
        s.r9 = ((rax_3 >> 29) ^ rax_3) & 0xffffffffffffffff

        # Update var_48 BEFORE reading new values from it
        # var_48[rdi & 0xf] = (r13_5 ^ 0xa5) + r10 + r11_1
        old_r10 = state.r10
        s.var_48[rdi & 0xf] = ((r13_5 ^ 0xa5) + old_r10 + r11_1) & 0xff
        # var_48[(rdi+3) & 0xf] ^= rol8(r11_1 + r13_5, rbp_2)
        s.var_48[(rdi + 3) & 0xf] ^= rol8((r11_1 + r13_5) & 0xff, rbp_2)

        # Read new register values from updated var_48
        s.r10 = s.var_48[rdx & 0xf]
        s.r13_reg = s.var_48[(rdi + 8) & 0xf]
        s.r14 = s.var_48[(rdi + 0xc) & 0xf]
        s.rsi = s.var_48[(rdi + 6) & 0xf]
        s.rax = s.var_48[(rdi + 0xe) & 0xf]

        return r13_5, s

    # Flag: KCTF{???????????????????????????}
    flag = [0] * 32
    flag[0:5] = [ord(c) for c in "KCTF{"]
    flag[31] = ord("}")

    state = State()

    print("\n=== Processing known prefix KCTF{ ===")
    for i in range(5):
        r13_5, state = compute_r13_5_and_next_state(state, i, flag[i], debug=True)
        match = "MATCH" if r13_5 == expected_real[i] else f"MISMATCH"
        print(f"Position {i} ('{chr(flag[i])}'): r13_5={hex(r13_5)}, expected={hex(expected_real[i])} {match}\n")

    # Brute force positions 5-30
    print("\n=== Brute forcing unknown positions 5-30 ===")
    for pos in range(5, 31):
        found = False
        for c in range(32, 127):
            test_state = state.copy()
            r13_5, _ = compute_r13_5_and_next_state(test_state, pos, c)
            if r13_5 == expected_real[pos]:
                flag[pos] = c
                _, state = compute_r13_5_and_next_state(state, pos, c)
                print(f"Position {pos}: '{chr(c)}' (r13_5={hex(r13_5)})")
                found = True
                break
        if not found:
            print(f"Position {pos}: NO MATCH FOUND! (expected={hex(expected_real[pos])})")

    # Verify position 31
    r13_5, _ = compute_r13_5_and_next_state(state, 31, flag[31])
    match = "MATCH" if r13_5 == expected_real[31] else "MISMATCH"
    print(f"\nPosition 31 (closing brace): r13_5={hex(r13_5)}, expected={hex(expected_real[31])} {match}")

    flag_str = "".join(chr(c) if 32 <= c < 127 else '?' for c in flag)
    print(f"\nFLAG: {flag_str}")

if __name__ == "__main__":
    solve()
