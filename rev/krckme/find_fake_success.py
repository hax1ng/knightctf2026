#!/usr/bin/env python3
"""
Find a KCTF{...} flag that achieves fake success (return 2)
"""
import subprocess
import random
import string

def check_flag(flag):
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
    except Exception as e:
        return -1, str(e)

# Generate random KCTF{...} flags
CHARSET = string.ascii_letters + string.digits + '_'

print("Searching for fake success with KCTF{...} format...")
for attempt in range(10000):
    inner = ''.join(random.choices(CHARSET, k=26))
    flag = f'KCTF{{{inner}}}'.encode()

    result, output = check_flag(flag)

    if result == 1:
        print(f"\n*** REAL SUCCESS: {flag.decode()} ***")
        print(output)
        break
    elif result == 2:
        print(f"\n*** FAKE SUCCESS: {flag.decode()} ***")
        print(output)
        break
    elif result == 0:
        pass  # Normal failure, continue
    else:
        print(f"Unexpected result for {flag.decode()}: {result}")

    if attempt % 1000 == 0:
        print(f"Attempt {attempt}...")

print("\nTrying specific patterns...")
# Try some specific patterns
patterns = [
    b'KCTF{' + b'A' * 26 + b'}',
    b'KCTF{' + b'a' * 26 + b'}',
    b'KCTF{' + bytes(26) + b'}',
    b'KCTF{' + b'\xff' * 26 + b'}',
    b'KCTF{12345678901234567890123456}',
    b'KCTF{abcdefghijklmnopqrstuvwxyz}',
]

for flag in patterns:
    result, output = check_flag(flag)
    status = {1: "REAL", 2: "FAKE", 0: "FAIL"}.get(result, "???")
    print(f"{flag}: {status}")
    if result in [1, 2]:
        print(output)
