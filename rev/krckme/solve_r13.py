#!/usr/bin/env python3
"""
Solve by finding flag bytes that produce correct r13 values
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

# Expected r13 values from table7
def read_bytes(addr, size=12):
    offset = addr - 0x400000
    return binary[offset:offset+size]

tab7_0 = read_bytes(0x4022a0, 12)
tab7_1 = read_bytes(0x402290, 12)
tab7_2 = read_bytes(0x402280, 12)

def get_expected_r13(idx):
    if idx <= 11:
        return tab7_0[idx]
    elif idx <= 21:
        return tab7_1[idx - 12]
    elif idx <= 31:
        return tab7_2[idx - 22]
    return 0

expected_r13 = [get_expected_r13(i) for i in range(32)]
print("Expected r13 values:", [f"{x:02x}" for x in expected_r13])

def get_r13_at_position(flag_bytes, target_pos):
    """Get r13 value at a specific position during validation"""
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
        # Hook right before the OR to accum[7] at 0x401797
        if address == 0x401794:  # Just before the XOR
            rdi = uc.reg_read(UC_X86_REG_RDI)
            if rdi == target_pos:
                r13 = uc.reg_read(UC_X86_REG_R13)
                result['r13'] = r13 & 0xff
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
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

# The flag has format KCTF{...} so positions 0-4 and 31 are fixed
# We need to find bytes for positions 5-30 (the 26 inner characters)

print("\nSolving for flag bytes...")
solution = bytearray(b'KCTF{' + bytes(26) + b'}')

# First, verify fixed positions
for pos in range(5):
    r13 = get_r13_at_position(bytes(solution), pos)
    print(f"Pos {pos} (fixed '{chr(solution[pos])}'): r13={r13:02x}, expected={expected_r13[pos]:02x}")

# Now solve for positions 5-30
for pos in range(5, 31):
    target = expected_r13[pos]
    byte = find_byte_for_r13(solution, pos, target)

    if byte is not None:
        solution[pos] = byte
        char = chr(byte) if 32 <= byte < 127 else f'\\x{byte:02x}'
        print(f"Pos {pos:2d}: Found '{char}' (0x{byte:02x}) for target r13={target:02x}")
    else:
        print(f"Pos {pos:2d}: NOT FOUND for target r13={target:02x}")

# Verify position 31 (closing brace)
r13 = get_r13_at_position(bytes(solution), 31)
print(f"Pos 31 (fixed '}}' ): r13={r13:02x}, expected={expected_r13[31]:02x}")

print(f"\n=== Candidate Flag: {solution.decode(errors='replace')} ===")

# Full verification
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
        mu.emu_start(0x401590, return_addr, timeout=10000000)
        return mu.reg_read(UC_X86_REG_RAX)
    except:
        return -1

result = full_verify(bytes(solution))
print(f"Emulation result: {result} (1=real success, 0=fail, 2=fake success)")

# Test with actual binary
import subprocess
proc = subprocess.run(['./KrackM3.ks'], input=solution + b'\n',
                     capture_output=True, timeout=5)
print(f"Binary output:\n{proc.stdout.decode()}")
