#!/usr/bin/env python3
"""
Step-by-step solver - understand how each byte affects the comparison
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

def get_comparison_at_pos(flag_bytes, target_pos):
    """Get the actual and expected values at a specific position"""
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

    result_data = {'actual': None, 'expected': None}
    current_idx = [0]

    def hook_code(uc, address, size, user_data):
        if address == 0x401839:  # cmp instruction
            idx = uc.reg_read(UC_X86_REG_RDI)
            if idx == target_pos:
                rcx = uc.reg_read(UC_X86_REG_RCX)
                rdx_val = uc.reg_read(UC_X86_REG_RDX)
                rax = uc.reg_read(UC_X86_REG_RAX)
                expected = uc.mem_read(rcx + rdx_val, 1)[0]
                result_data['actual'] = rax & 0xff
                result_data['expected'] = expected
                uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
    except:
        pass

    return result_data['actual'], result_data['expected']

# For each position, try all 256 bytes and find which one makes actual == expected
print("Solving byte by byte...")
solution = bytearray(b'KCTF{' + bytes(26) + b'}')

for pos in range(26):
    found = False
    for b in range(256):
        test_flag = bytearray(solution)
        test_flag[5 + pos] = b

        actual, expected = get_comparison_at_pos(bytes(test_flag), pos)

        if actual == expected:
            solution[5 + pos] = b
            char = chr(b) if 32 <= b < 127 else '?'
            print(f"Position {pos}: '{char}' (0x{b:02x}) - actual={actual:02x}, expected={expected:02x}")
            found = True
            break

    if not found:
        print(f"Position {pos}: No match found! (last tried: actual={actual:02x}, expected={expected:02x})")
        # Continue anyway with a placeholder
        solution[5 + pos] = ord('?')

print(f"\nFinal flag: {solution.decode(errors='replace')}")

# Verify
from unicorn import *
from unicorn.x86_const import *

def check_flag(flag_bytes):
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
        mu.emu_start(0x401590, return_addr, timeout=5000000)
        return mu.reg_read(UC_X86_REG_RAX)
    except:
        return -1

result = check_flag(bytes(solution))
print(f"Verification result: {result} (1=success, 0=fail, 2=fake)")
