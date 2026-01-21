#!/usr/bin/env python3
"""
Detailed trace of the validation algorithm
"""
from unicorn import *
from unicorn.x86_const import *
import struct

with open('KrackM3.ks', 'rb') as f:
    binary = f.read()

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
    inv_sbox = [0] * 256
    for i in range(256):
        inv_sbox[sbox[i]] = i
    return sbox, inv_sbox

def gen_keystream():
    state = 0x99ed0ebacd107339
    mult = 0x2545f4914f6cdd1d
    keystream = []
    for _ in range(256):
        state ^= (state >> 12) & 0xffffffffffffffff
        state ^= (state << 25) & 0xffffffffffffffff
        state ^= (state >> 27) & 0xffffffffffffffff
        result = (state * mult) & 0xffffffffffffffff
        keystream.append((result >> 56) & 0xff)
    return keystream

sbox, inv_sbox = init_sbox()
keystream = gen_keystream()

BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

# Trace addresses of interest
# 0x4016ea - reads flag byte: movzx r11d, BYTE PTR [rbx+rdi*1]
# 0x401839 - comparison: cmp BYTE PTR [rcx+rdx*1],al

def trace_with_flag(flag_bytes):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(BASE_ADDR, 0x10000)
    mu.mem_map(STACK_ADDR - STACK_SIZE, STACK_SIZE)
    mu.mem_map(0x600000, 0x10000)

    mu.mem_write(0x401000, binary[0x1000:0x1000+0x1000])
    mu.mem_write(0x402000, binary[0x2000:0x2000+0x1000])

    mu.mem_write(FLAG_ADDR, flag_bytes + b'\x00' * (256 - len(flag_bytes)))
    mu.mem_write(SBOX_ADDR, bytes(sbox))
    mu.mem_write(INV_SBOX_ADDR, bytes(inv_sbox))
    mu.mem_write(KEYSTREAM_ADDR, bytes(keystream))

    mu.reg_write(UC_X86_REG_RDI, FLAG_ADDR)
    mu.reg_write(UC_X86_REG_RSI, SBOX_ADDR)
    mu.reg_write(UC_X86_REG_RDX, INV_SBOX_ADDR)
    mu.reg_write(UC_X86_REG_RCX, KEYSTREAM_ADDR)

    return_addr = 0x401000
    mu.reg_write(UC_X86_REG_RSP, STACK_ADDR - 0x108)
    mu.mem_write(STACK_ADDR - 0x108, struct.pack('<Q', return_addr))

    comparisons = []

    def hook_code(uc, address, size, user_data):
        if address == 0x401839:  # cmp
            rdi = uc.reg_read(UC_X86_REG_RDI)
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx_val = uc.reg_read(UC_X86_REG_RDX)
            rax = uc.reg_read(UC_X86_REG_RAX)
            r8 = uc.reg_read(UC_X86_REG_R8)
            r9 = uc.reg_read(UC_X86_REG_R9)
            r11 = uc.reg_read(UC_X86_REG_R11)

            expected = uc.mem_read(rcx + rdx_val, 1)[0]
            comparisons.append({
                'idx': rdi,
                'flag_byte': flag_bytes[rdi] if rdi < len(flag_bytes) else 0,
                'actual': rax & 0xff,
                'expected': expected,
                'rdx': rdx_val,
                'r8': r8,
                'r9': r9,
                'r11': r11 & 0xff,
                'match': (rax & 0xff) == expected
            })

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
        result = mu.reg_read(UC_X86_REG_RAX)
    except:
        result = -1

    return result, comparisons

# Test with two different flags to see how state evolves
print("=== Flag AAAA... ===")
flag1 = b'KCTF{AAAAAAAAAAAAAAAAAAAAAAAAAA}'
r1, c1 = trace_with_flag(flag1)
print(f"Result: {r1}")
for c in c1[:5]:
    print(f"  i={c['idx']}: flag={c['flag_byte']:02x}({chr(c['flag_byte'])}), "
          f"actual={c['actual']:02x}, expected={c['expected']:02x}, "
          f"keystream_idx={c['rdx']}, match={c['match']}")

print("\n=== Flag BBBB... ===")
flag2 = b'KCTF{BBBBBBBBBBBBBBBBBBBBBBBBBB}'
r2, c2 = trace_with_flag(flag2)
print(f"Result: {r2}")
for c in c2[:5]:
    print(f"  i={c['idx']}: flag={c['flag_byte']:02x}({chr(c['flag_byte'])}), "
          f"actual={c['actual']:02x}, expected={c['expected']:02x}, "
          f"keystream_idx={c['rdx']}, match={c['match']}")

# Compare the expected values (keystream index) between the two
print("\n=== Comparing expected values ===")
for i in range(min(10, len(c1), len(c2))):
    if c1[i]['expected'] != c2[i]['expected']:
        print(f"Position {i}: expected DIFFERS! A:{c1[i]['expected']:02x} vs B:{c2[i]['expected']:02x}")
        print(f"  keystream_idx: A:{c1[i]['rdx']} vs B:{c2[i]['rdx']}")
    else:
        print(f"Position {i}: expected SAME ({c1[i]['expected']:02x})")

# Now let's understand: for each position, what flag byte gives the right match?
print("\n=== Brute forcing each position ===")

# The key insight: at position 0, the state is deterministic (same for all inputs)
# So we can find the byte for position 0 that matches
# Then position 1's state depends on position 0, etc.

def find_matching_byte(partial_flag, position):
    """Find byte at position that makes comparison match"""
    for b in range(256):
        test_flag = bytearray(partial_flag)
        test_flag[5 + position] = b

        _, comps = trace_with_flag(bytes(test_flag))

        if position < len(comps):
            if comps[position]['match']:
                return b, comps[position]

    return None, None

print("\nSearching for matching bytes incrementally...")
solution = bytearray(b'KCTF{' + bytes(26) + b'}')

for pos in range(26):
    b, info = find_matching_byte(solution, pos)
    if b is not None:
        solution[5 + pos] = b
        char = chr(b) if 32 <= b < 127 else f'\\x{b:02x}'
        print(f"Pos {pos:2d}: '{char}' (0x{b:02x}) -> actual={info['actual']:02x}=expected={info['expected']:02x}")
    else:
        print(f"Pos {pos:2d}: NOT FOUND")
        # Try harder - maybe the comparison always fails for valid chars?
        _, comps = trace_with_flag(bytes(solution))
        if pos < len(comps):
            print(f"  State: actual={comps[pos]['actual']:02x}, expected={comps[pos]['expected']:02x}")

# Verify final flag
print(f"\n=== Final Flag: {solution.decode(errors='replace')} ===")
result, _ = trace_with_flag(bytes(solution))
print(f"Verification result: {result} (1=success, 0=fail, 2=fake)")

# Also test with the actual binary
import subprocess
proc = subprocess.run(['./KrackM3.ks'], input=solution + b'\n',
                     capture_output=True, timeout=5)
print(f"Binary output: {proc.stdout.decode()}")
