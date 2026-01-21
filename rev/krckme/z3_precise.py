#!/usr/bin/env python3
"""
Z3-based solver that models the exact algorithm
"""
from z3 import *
import struct

with open('KrackM3.ks', 'rb') as f:
    binary = f.read()

def read_bytes(addr, size):
    offset = addr - 0x400000
    return binary[offset:offset+size]

# Expected r13_5 values (from tab7)
tab7_0 = read_bytes(0x4022a0, 12)  # positions 0-11
tab7_1 = read_bytes(0x402290, 10)  # positions 12-21
tab7_2 = read_bytes(0x402280, 10)  # positions 22-31

def get_expected_r13(idx):
    if idx <= 11:
        return tab7_0[idx]
    elif idx <= 21:
        return tab7_1[idx - 12]
    elif idx <= 31:
        return tab7_2[idx - 22]
    return 0

expected = [get_expected_r13(i) for i in range(32)]
print("Expected r13_5 values:", [f"{x:02x}" for x in expected])

# Initial state
init_state = read_bytes(0x4022c0, 16)
print("Initial state:", init_state.hex())

# Generate sbox (matches binary's algorithm)
def init_sbox():
    sbox = list(range(256))
    state = 0xf5a4ada5
    for i in range(255, -1, -1):
        state ^= (state << 13) & 0xffffffff
        state ^= (state >> 17) & 0xffffffff
        state ^= (state << 5) & 0xffffffff
        if i > 0:
            j = state % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]
    return sbox

sbox = init_sbox()

# Generate keystream
def gen_keystream():
    state = 0x99ed0ebacd107339
    mult = 0x2545f4914f6cdd1d
    ks = []
    for _ in range(256):
        state ^= (state >> 12) & 0xffffffffffffffff
        state ^= (state << 25) & 0xffffffffffffffff
        state ^= (state >> 27) & 0xffffffffffffffff
        result = (state * mult) & 0xffffffffffffffff
        ks.append((result >> 56) & 0xff)
    return ks

keystream = gen_keystream()

# Let's manually compute r13_5 for known bytes to verify understanding
def compute_r13_concrete(flag_bytes):
    """Compute r13_5 values for given flag bytes"""
    rax = 0x4d
    r10 = 0x42
    r9 = 0x881db3e005d90dff  # -0x77e24c1ffa26f201 as unsigned
    r8 = 0xb1eb4606f35cf7f9  # -0x4e14b9f90ca30807 as unsigned
    r14 = 8
    r13 = 0x2f
    rsi = 0x0e
    var_48 = bytearray(init_state)

    r13_values = []

    for rdi in range(32):
        r11 = flag_bytes[rdi]  # flag byte

        # rbp_2 = r10 + r9.b + (rdi << 5) - rdi
        rbp_2 = (r10 + (r9 & 0xff) + ((rdi << 5) & 0xff) - rdi) & 0xff

        # rbx_4 = ((rdi & 7) << 3)
        rbx_4 = (rdi & 7) << 3

        # Complex r13_4 computation
        # Inner expression to be rotated
        inner = ((rdi + ((rdi * 9) << 1)) & 0xff) ^ ((r9 >> 16) & 0xff) ^ (r8 & 0xff)
        inner ^= ((0x6a124de908b17733 >> rbx_4) & 0xff)
        inner ^= keystream[(rdi + r9) & 0xff]
        inner ^= ((r11 + rbp_2) & 0xff)
        inner &= 0xff

        # Rotation amount
        rot_amt = (r13 + rdi + (r14 ^ (r8 & 0xff))) & 0xff
        rot_amt = rot_amt & 7  # rotation is mod 8 for byte rotation

        # Rotate left
        rotated = ((inner << rot_amt) | (inner >> (8 - rot_amt))) & 0xff

        # XOR terms for sbox index
        sbox_idx = rotated ^ rsi ^ ((r8 >> 32) & 0xff)
        sbox_idx &= 0xff

        # r13_4 from sbox lookup and XOR
        r13_4 = sbox[sbox_idx] ^ (r9 & 0xff) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xff)
        r13_4 &= 0xff

        # r13_5 = r13_4 ^ rax
        r13_5 = r13_4 ^ rax
        r13_values.append(r13_5)

        # Update state for next iteration
        # Update var_48
        var_48[rdi & 0xf] = ((r13_5 ^ 0xa5) + r10 + r11) & 0xff
        idx3 = (rdi + 3) & 0xf
        rot_val = (r11 + r13_5) & 0xff
        rot_amt2 = rbp_2 & 7
        var_48[idx3] ^= ((rot_val << rot_amt2) | (rot_val >> (8 - rot_amt2))) & 0xff

        # Update r8
        ks_idx = (r13_5 + rdi) & 0xff
        shift_val = ((r11 ^ r13_5) << rbx_4) ^ r8
        r8 = ((keystream[ks_idx] ^ 0x9e3779b97f4a7c15) + ((shift_val << 7) | (shift_val >> 57))) & 0xffffffffffffffff

        # Update r9 with FNV-1a like hash
        tmp = (((r13_5 + 0x3d) ^ (r11 + rdi)) * 0x100000001b3 + r9) & 0xffffffffffffffff
        tmp2 = ((tmp ^ (tmp >> 33)) * 0xc2b2ae3d27d4eb4f) & 0xffffffffffffffff  # -0x3d4d51c2d82b14b1
        r9 = (tmp2 >> 29) ^ tmp2

        # Update r10, r13, r14, rsi, rax from var_48
        r10 = var_48[(rdi + 1) & 0xf]
        r13 = var_48[(rdi + 8) & 0xf]
        r14 = var_48[(rdi + 12) & 0xf]
        rsi = var_48[(rdi + 6) & 0xf]
        rax = var_48[(rdi + 14) & 0xf]

    return r13_values

# Test with KCTF{A*26}
test_flag = b'KCTF{' + b'A' * 26 + b'}'
r13_vals = compute_r13_concrete(test_flag)
print("\nTest with KCTF{A*26}:")
for i, (got, exp) in enumerate(zip(r13_vals, expected)):
    match = "OK" if got == exp else "MISMATCH"
    print(f"  Pos {i:2d}: got {got:02x}, expected {exp:02x} {match}")

# Now let's try to find bytes that work
# We need to search for flag bytes where r13_5 matches expected at all positions
def search_flag():
    """Search for flag bytes that produce correct r13_5 values"""
    # Start with KCTF{ prefix, we'll search for inner bytes
    best_flag = None
    best_matches = 0

    # For each inner position (5-30), search for byte that makes r13_5 match
    # This is tricky because state depends on all previous bytes

    from itertools import product
    import random

    # Try random search first
    print("\nRandom search...")
    for attempt in range(10000):
        inner = bytes([random.randint(32, 126) for _ in range(26)])
        flag = b'KCTF{' + inner + b'}'
        r13_vals = compute_r13_concrete(flag)

        matches = sum(1 for g, e in zip(r13_vals, expected) if g == e)
        if matches > best_matches:
            best_matches = matches
            best_flag = flag
            print(f"  Attempt {attempt}: {matches}/32 matches, flag={flag}")

        if matches == 32:
            print(f"\nFOUND: {flag}")
            return flag

    print(f"\nBest found: {best_matches}/32 matches")
    if best_flag:
        print(f"Flag: {best_flag}")
        r13_vals = compute_r13_concrete(best_flag)
        for i, (got, exp) in enumerate(zip(r13_vals, expected)):
            match = "OK" if got == exp else "MISMATCH"
            print(f"  Pos {i:2d}: got {got:02x}, expected {exp:02x} {match}")

    return best_flag

if __name__ == "__main__":
    search_flag()
