#!/usr/bin/env python3
"""
Solve using Unicorn emulation with correct r13 values
"""
from unicorn import *
from unicorn.x86_const import *
import struct
import sys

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
    ks = []
    for _ in range(256):
        state ^= (state >> 12) & 0xffffffffffffffff
        state ^= (state << 25) & 0xffffffffffffffff
        state ^= (state >> 27) & 0xffffffffffffffff
        result = (state * mult) & 0xffffffffffffffff
        ks.append((result >> 56) & 0xff)
    return ks

sbox, inv_sbox = init_sbox()
keystream = gen_keystream()

BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

def read_bytes(addr, size):
    offset = addr - 0x400000
    return binary[offset:offset+size]

# Expected r13 values from table7
tab7_0 = read_bytes(0x4022a0, 12)
tab7_1 = read_bytes(0x402290, 10)
tab7_2 = read_bytes(0x402280, 10)

def get_expected_r13(idx):
    if idx <= 11:
        return tab7_0[idx]
    elif idx <= 21:
        return tab7_1[idx - 12]
    elif idx <= 31:
        return tab7_2[idx - 22]
    return 0

expected = [get_expected_r13(i) for i in range(32)]
print("Expected r13 values:", [f"{x:02x}" for x in expected])

def get_r13_at_position(flag_bytes, target_pos):
    """Get r13 value at specific position using Unicorn"""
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

    result = {'r13': None}

    def hook_code(uc, address, size, user_data):
        if address == 0x40177a:  # After r13_5 is computed
            rdi = uc.reg_read(UC_X86_REG_RDI)
            if rdi == target_pos:
                r13 = uc.reg_read(UC_X86_REG_R13) & 0xff
                result['r13'] = r13
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=30000000)
    except:
        pass

    return result['r13']

def find_byte_for_r13(partial_flag, position, target_r13):
    """Find byte at position that produces target r13"""
    for b in range(256):
        test_flag = bytearray(partial_flag)
        test_flag[position] = b
        r13 = get_r13_at_position(bytes(test_flag), position)
        if r13 == target_r13:
            return b
    return None

def solve_with_prefix(prefix):
    """Solve starting with given prefix, find remaining bytes"""
    solution = bytearray(prefix + bytes(32 - len(prefix)))

    print(f"\nSolving with prefix: {prefix}")

    for pos in range(len(prefix), 32):
        target = expected[pos]
        found_byte = find_byte_for_r13(solution, pos, target)

        if found_byte is not None:
            solution[pos] = found_byte
            char = chr(found_byte) if 32 <= found_byte < 127 else f'\\x{found_byte:02x}'
            print(f"  Pos {pos:2d}: byte 0x{found_byte:02x} ('{char}') -> r13=0x{target:02x}")
        else:
            print(f"  Pos {pos:2d}: NO SOLUTION for r13=0x{target:02x}")
            # Find what r13 values are achievable
            achievable = {}
            for b in range(256):
                solution[pos] = b
                r13 = get_r13_at_position(bytes(solution), pos)
                if r13 is not None:
                    achievable[r13] = b
            print(f"    Achievable: {len(achievable)}/256 values")
            if target not in achievable:
                print(f"    Target 0x{target:02x} is NOT achievable!")
            solution[pos] = 0  # placeholder

    return bytes(solution)

def solve_unconstrained():
    """Solve without format constraint - find any 32 bytes"""
    print("\nSolving without format constraint...")
    solution = bytearray(32)

    for pos in range(32):
        target = expected[pos]
        found_byte = find_byte_for_r13(solution, pos, target)

        if found_byte is not None:
            solution[pos] = found_byte
            char = chr(found_byte) if 32 <= found_byte < 127 else f'\\x{found_byte:02x}'
            print(f"  Pos {pos:2d}: byte 0x{found_byte:02x} ('{char}') -> r13=0x{target:02x}")
        else:
            print(f"  Pos {pos:2d}: NO SOLUTION for r13=0x{target:02x}")

    return bytes(solution)

# First, solve without constraints to verify the expected values are achievable
print("\n=== UNCONSTRAINED SOLVE ===")
unconstrained_solution = solve_unconstrained()
print(f"\nUnconstrained solution: {unconstrained_solution.hex()}")

# Verify with emulation
def full_verify(flag_bytes):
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

    try:
        mu.emu_start(0x401590, return_addr, timeout=30000000)
        return mu.reg_read(UC_X86_REG_RAX)
    except:
        return -1

result = full_verify(unconstrained_solution)
print(f"Emulation result: {result} (1=real success, 0=fail, 2=fake success)")

# Now try with KCTF{ prefix
print("\n=== CONSTRAINED SOLVE (KCTF{...}) ===")
constrained_solution = solve_with_prefix(b'KCTF{')

# But we need to also set position 31 to '}'
# Check if we found valid bytes for positions 5-30
print(f"\nAttempting to set position 31 to '}}'...")
constrained_solution = bytearray(constrained_solution)
constrained_solution[31] = ord('}')
r13_at_31 = get_r13_at_position(bytes(constrained_solution), 31)
print(f"  Pos 31: byte 0x7d ('}}') -> r13=0x{r13_at_31:02x if r13_at_31 else 'None'} (expected 0x{expected[31]:02x})")

result = full_verify(bytes(constrained_solution))
print(f"\nConstrained solution: {bytes(constrained_solution)}")
print(f"Emulation result: {result}")
