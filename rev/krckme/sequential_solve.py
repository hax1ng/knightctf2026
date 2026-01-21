#!/usr/bin/env python3
"""
Solve by finding bytes sequentially that produce correct r13 values
"""
from z3_precise import *

def solve_sequential():
    """Find 32 bytes that produce correct r13_5 values"""
    solution = bytearray(32)

    for pos in range(32):
        found = False
        for b in range(256):
            solution[pos] = b
            r13_vals = compute_r13_concrete(bytes(solution))

            if r13_vals[pos] == expected[pos]:
                char = chr(b) if 32 <= b < 127 else f'\\x{b:02x}'
                print(f"Pos {pos:2d}: byte 0x{b:02x} ('{char}') gives r13=0x{expected[pos]:02x}")
                found = True
                break

        if not found:
            print(f"Pos {pos:2d}: NO SOLUTION FOUND for r13=0x{expected[pos]:02x}")
            # List what r13 values are achievable
            achievable = {}
            for b in range(256):
                solution[pos] = b
                r13_vals = compute_r13_concrete(bytes(solution))
                r13 = r13_vals[pos]
                if r13 not in achievable:
                    achievable[r13] = b
            print(f"    Achievable: {len(achievable)}/256 values")
            # Pick closest
            closest = min(achievable.keys(), key=lambda x: abs(x - expected[pos]))
            solution[pos] = achievable[closest]
            print(f"    Using closest: 0x{closest:02x} (byte 0x{achievable[closest]:02x})")

    print(f"\n=== Solution ===")
    print(f"Hex: {solution.hex()}")
    try:
        print(f"ASCII: {bytes(solution).decode()}")
    except:
        print(f"ASCII: {bytes(solution).decode(errors='replace')}")

    # Verify
    r13_vals = compute_r13_concrete(bytes(solution))
    matches = sum(1 for g, e in zip(r13_vals, expected) if g == e)
    print(f"\nMatches: {matches}/32")

    # Check with binary
    import subprocess
    proc = subprocess.run(['./KrackM3.ks'], input=bytes(solution) + b'\n',
                         capture_output=True, timeout=5)
    print(f"\nBinary output:")
    print(proc.stdout.decode())

    return bytes(solution)

if __name__ == "__main__":
    solve_sequential()
