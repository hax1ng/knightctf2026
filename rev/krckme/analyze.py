#!/usr/bin/env python3
"""
Reverse engineering the KrackM3 crackme algorithm
"""
import struct

def init_sbox():
    """
    Function at 0x401320
    Creates S-box and inverse S-box
    """
    # Initialize S-box with 0-255
    sbox = list(range(256))

    # Shuffle using xorshift-like PRNG with seed 0xf5a4ada5
    state = 0xf5a4ada5

    for i in range(255, -1, -1):
        # xorshift PRNG
        state ^= (state << 13) & 0xffffffff
        state ^= (state >> 17) & 0xffffffff
        state ^= (state << 5) & 0xffffffff

        if i > 0:
            j = state % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]

    # Create inverse S-box
    inv_sbox = [0] * 256
    for i in range(256):
        inv_sbox[sbox[i]] = i

    return sbox, inv_sbox

def gen_keystream():
    """
    Function at 0x401480
    Generates 256-byte keystream using xorshift64*
    """
    state = 0x99ed0ebacd107339
    mult = 0x2545f4914f6cdd1d
    keystream = []

    for _ in range(256):
        # xorshift64* algorithm
        state ^= (state >> 12) & 0xffffffffffffffff
        state ^= (state << 25) & 0xffffffffffffffff
        state ^= (state >> 27) & 0xffffffffffffffff
        result = (state * mult) & 0xffffffffffffffff
        keystream.append((result >> 56) & 0xff)

    return bytes(keystream)

def prng_0x4012c0():
    """
    PRNG function at 0x4012c0
    Returns final state after 0x29 (41) iterations
    """
    state = 0x13579bdf
    for _ in range(0x29):
        state ^= (state << 3) & 0xffffffff
        state ^= (state >> 5) & 0xffffffff
        state = (state - 0x61c88647) & 0xffffffff
        state ^= (state >> 16) & 0xffffffff
    return state

# Generate and print tables
print("Generating S-box...")
sbox, inv_sbox = init_sbox()
print(f"S-box: {bytes(sbox[:32]).hex()}...")
print(f"Inv S-box: {bytes(inv_sbox[:32]).hex()}...")

print("\nGenerating keystream...")
keystream = gen_keystream()
print(f"Keystream: {keystream[:32].hex()}...")

print("\nPRNG final value:", hex(prng_0x4012c0()))

# Now let me analyze the validation function at 0x401590 more carefully
# It's quite complex with multiple state variables and lookups
