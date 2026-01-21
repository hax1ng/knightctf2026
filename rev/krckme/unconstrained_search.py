#!/usr/bin/env python3
"""
Search for ANY 32-byte input that achieves real success (unconstrained)
"""
from z3_precise import *
import random

def unconstrained_search():
    """Search for any 32-byte input that produces correct r13_5 values"""
    best_flag = None
    best_matches = 0

    print("Unconstrained random search (no KCTF{ requirement)...")
    for attempt in range(50000):
        # Random 32 bytes
        flag = bytes([random.randint(0, 255) for _ in range(32)])
        r13_vals = compute_r13_concrete(flag)

        matches = sum(1 for g, e in zip(r13_vals, expected) if g == e)
        if matches > best_matches:
            best_matches = matches
            best_flag = flag
            printable = flag.decode(errors='replace')
            print(f"  Attempt {attempt}: {matches}/32 matches, flag={flag.hex()}")
            print(f"    Printable: {printable}")

        if matches == 32:
            print(f"\nFOUND REAL SUCCESS: {flag.hex()}")
            return flag

    print(f"\nBest unconstrained: {best_matches}/32 matches")
    if best_flag:
        print(f"Hex: {best_flag.hex()}")
        r13_vals = compute_r13_concrete(best_flag)
        print("\nMismatches:")
        for i, (got, exp) in enumerate(zip(r13_vals, expected)):
            if got != exp:
                print(f"  Pos {i:2d}: got {got:02x}, expected {exp:02x}")

    return best_flag

# Also try to find what input at position 0 gives r13=0x45
def search_first_byte():
    """Find what byte at position 0 would give r13=0x45"""
    print("\nSearching for byte at position 0 that gives r13=0x45...")
    for b in range(256):
        flag = bytes([b]) + bytes(31)
        r13_vals = compute_r13_concrete(flag)
        if r13_vals[0] == 0x45:
            print(f"  Found: byte {b:02x} ('{chr(b) if 32<=b<127 else '?'}') gives r13=0x45")
            return b
    print("  No byte at position 0 gives r13=0x45!")

    # What r13 values are achievable at position 0?
    achievable = {}
    for b in range(256):
        flag = bytes([b]) + bytes(31)
        r13_vals = compute_r13_concrete(flag)
        r13 = r13_vals[0]
        if r13 not in achievable:
            achievable[r13] = b

    print(f"  Achievable r13 values at position 0: {len(achievable)}/256")
    if 0x45 not in achievable:
        print(f"  0x45 is NOT achievable at position 0!")

    return None

if __name__ == "__main__":
    search_first_byte()
    print()
    unconstrained_search()
