#!/usr/bin/env python3
"""
Emulate the validation function and solve with Z3
"""
from z3 import *
from unicorn import *
from unicorn.x86_const import *
import struct

def init_sbox():
    """Initialize S-box and inverse S-box"""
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

    return bytes(sbox), bytes(inv_sbox)

def gen_keystream():
    """Generate 256-byte keystream"""
    state = 0x99ed0ebacd107339
    mult = 0x2545f4914f6cdd1d
    keystream = []

    for _ in range(256):
        state ^= (state >> 12) & 0xffffffffffffffff
        state ^= (state << 25) & 0xffffffffffffffff
        state ^= (state >> 27) & 0xffffffffffffffff
        result = (state * mult) & 0xffffffffffffffff
        keystream.append((result >> 56) & 0xff)

    return bytes(keystream)

# Read the binary
with open('KrackM3.ks', 'rb') as f:
    binary = f.read()

# Extract .text section (starts at offset 0x1080 in file, loads at 0x401080)
text_start = 0x1080
text_size = 0x82b  # size from ELF headers
text_data = binary[text_start:text_start+text_size]

# Extract .rodata section (starts at offset 0x2000, loads at 0x402000)
rodata_start = 0x2000
rodata_size = 0x2d0
rodata_data = binary[rodata_start:rodata_start+rodata_size]

# Setup memory layout
BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000

sbox, inv_sbox = init_sbox()
keystream = gen_keystream()

print("Testing emulation with known input...")

# Test with a simple flag
test_flag = b'KCTF{AAAAAAAAAAAAAAAAAAAAAAAAAA}'

# Initialize unicorn emulator
mu = Uc(UC_ARCH_X86, UC_MODE_64)

# Map memory
mu.mem_map(BASE_ADDR, 0x10000)  # Code + rodata
mu.mem_map(STACK_ADDR - STACK_SIZE, STACK_SIZE)  # Stack
mu.mem_map(0x600000, 0x10000)  # Data area for tables

# Write code and rodata
mu.mem_write(0x401000, binary[0x1000:0x1000+0x1000])
mu.mem_write(0x402000, binary[0x2000:0x2000+0x1000])

# Setup data area
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

mu.mem_write(FLAG_ADDR, test_flag + b'\x00' * (256 - len(test_flag)))
mu.mem_write(SBOX_ADDR, sbox)
mu.mem_write(INV_SBOX_ADDR, inv_sbox)
mu.mem_write(KEYSTREAM_ADDR, keystream)

# Setup registers for validation function call at 0x401590
# rdi = flag, rsi = sbox, rdx = inv_sbox, rcx = keystream
mu.reg_write(UC_X86_REG_RDI, FLAG_ADDR)
mu.reg_write(UC_X86_REG_RSI, SBOX_ADDR)
mu.reg_write(UC_X86_REG_RDX, INV_SBOX_ADDR)
mu.reg_write(UC_X86_REG_RCX, KEYSTREAM_ADDR)

# Setup stack
mu.reg_write(UC_X86_REG_RSP, STACK_ADDR - 0x100)
mu.reg_write(UC_X86_REG_RBP, STACK_ADDR - 0x100)

# Push return address
return_addr = 0x401000  # We'll stop when we hit this
mu.mem_write(STACK_ADDR - 0x108, struct.pack('<Q', return_addr))
mu.reg_write(UC_X86_REG_RSP, STACK_ADDR - 0x108)

try:
    # Emulate validation function (0x401590 to return)
    mu.emu_start(0x401590, return_addr, timeout=5000000)

    # Get return value
    rax = mu.reg_read(UC_X86_REG_RAX)
    print(f"Return value for test flag: {rax}")
    print("0 = fail, 1 = real success, 2 = fake success")

except UcError as e:
    print(f"Emulation error: {e}")

# Now let's try to understand what the correct flag should be
# We need to find flag bytes that make return value = 1
print("\n--- Now trying to solve ---")

# The validation is complex - let's try bruteforce approach
# by testing each character position
def check_flag(flag_bytes):
    mu2 = Uc(UC_ARCH_X86, UC_MODE_64)
    mu2.mem_map(BASE_ADDR, 0x10000)
    mu2.mem_map(STACK_ADDR - STACK_SIZE, STACK_SIZE)
    mu2.mem_map(0x600000, 0x10000)

    mu2.mem_write(0x401000, binary[0x1000:0x1000+0x1000])
    mu2.mem_write(0x402000, binary[0x2000:0x2000+0x1000])

    mu2.mem_write(FLAG_ADDR, flag_bytes + b'\x00' * (256 - len(flag_bytes)))
    mu2.mem_write(SBOX_ADDR, sbox)
    mu2.mem_write(INV_SBOX_ADDR, inv_sbox)
    mu2.mem_write(KEYSTREAM_ADDR, keystream)

    mu2.reg_write(UC_X86_REG_RDI, FLAG_ADDR)
    mu2.reg_write(UC_X86_REG_RSI, SBOX_ADDR)
    mu2.reg_write(UC_X86_REG_RDX, INV_SBOX_ADDR)
    mu2.reg_write(UC_X86_REG_RCX, KEYSTREAM_ADDR)
    mu2.reg_write(UC_X86_REG_RSP, STACK_ADDR - 0x108)
    mu2.mem_write(STACK_ADDR - 0x108, struct.pack('<Q', return_addr))

    try:
        mu2.emu_start(0x401590, return_addr, timeout=5000000)
        return mu2.reg_read(UC_X86_REG_RAX)
    except:
        return -1

# Quick sanity check
print(f"AAAA... flag returns: {check_flag(test_flag)}")
print(f"BBBB... flag returns: {check_flag(b'KCTF{BBBBBBBBBBBBBBBBBBBBBBBBBB}')}")
