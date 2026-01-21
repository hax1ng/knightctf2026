#!/usr/bin/env python3
"""
Fast solver using actual binary execution
"""
import subprocess
import random
import string
import sys

def check_flag(flag):
    """Check flag using actual binary, return (result_code, output)"""
    try:
        proc = subprocess.run(
            ['./KrackM3.ks'],
            input=flag + b'\n',
            capture_output=True,
            timeout=2
        )
        output = proc.stdout.decode()

        if 'Real flag accepted' in output:
            return 1, output
        elif "you won't get points" in output:
            return 2, output
        elif 'Failed' in output:
            return 0, output
        return -1, output
    except:
        return -1, ""

# Test with a simple flag
print("Testing basic flags...")
test_flags = [
    b'KCTF{AAAAAAAAAAAAAAAAAAAAAAAAAA}',
    b'KCTF{BBBBBBBBBBBBBBBBBBBBBBBBBB}',
    b'KCTF{0123456789abcdefghijklmnop}',
]

for flag in test_flags:
    result, output = check_flag(flag)
    print(f"{flag.decode()}: result={result}")

# Try genetic algorithm with binary
CHARSET = (string.ascii_letters + string.digits + '_').encode()

def random_inner():
    return bytes([random.choice(CHARSET) for _ in range(26)])

def mutate(inner):
    inner = bytearray(inner)
    pos = random.randint(0, 25)
    inner[pos] = random.choice(CHARSET)
    return bytes(inner)

def make_flag(inner):
    return b'KCTF{' + inner + b'}'

print("\nRunning quick genetic search...")
population = [random_inner() for _ in range(50)]
best_result = -1

for gen in range(100):
    for inner in population:
        flag = make_flag(inner)
        result, output = check_flag(flag)

        if result == 1:
            print(f"\n*** REAL SUCCESS: {flag.decode()} ***")
            print(output)
            sys.exit(0)
        elif result == 2:
            print(f"\n*** FAKE SUCCESS: {flag.decode()} ***")
            print(output)
            # Keep looking for real success
        elif result > best_result:
            best_result = result

    # Mutate population
    population = [mutate(random.choice(population)) for _ in range(50)]

    if gen % 20 == 0:
        print(f"Generation {gen}, best result: {best_result}")

print(f"\nFinal best result: {best_result}")
