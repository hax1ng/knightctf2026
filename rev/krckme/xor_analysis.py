#!/usr/bin/env python3
"""
Analyze XOR relationships between expected and actual r13 values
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

def read_bytes(addr, size):
    offset = addr - 0x400000
    return binary[offset:offset+size]

# Expected r13 values from tab7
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

BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

def get_all_r13(flag_bytes):
    """Get all r13 values using Unicorn"""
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

    r13_values = []

    def hook_code(uc, address, size, user_data):
        if address == 0x40177a:
            rdi = uc.reg_read(UC_X86_REG_RDI)
            r13 = uc.reg_read(UC_X86_REG_R13) & 0xff
            r13_values.append(r13)

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=30000000)
    except:
        pass

    return r13_values

# Get actual r13 values with KCTF{A*26}
test_flag = b'KCTF{' + b'A' * 26 + b'}'
actual_r13 = get_all_r13(test_flag)

print("XOR Analysis: expected vs actual r13 for KCTF{A*26}")
print("=" * 60)

xor_values = []
for i in range(32):
    exp = expected[i]
    act = actual_r13[i] if i < len(actual_r13) else 0
    xor_val = exp ^ act
    xor_values.append(xor_val)
    char = chr(xor_val) if 32 <= xor_val < 127 else '.'
    print(f"Pos {i:2d}: expected=0x{exp:02x}, actual=0x{act:02x}, XOR=0x{xor_val:02x} '{char}'")

print("\nXOR values as bytes:", bytes(xor_values).hex())
print("XOR values as ASCII:", bytes(xor_values).decode(errors='replace'))

# Try XOR with flag bytes
print("\n\nXOR with flag bytes:")
flag_bytes = list(test_flag)
for i in range(32):
    result = flag_bytes[i] ^ xor_values[i]
    char = chr(result) if 32 <= result < 127 else '.'
    print(f"Pos {i:2d}: flag_byte=0x{flag_bytes[i]:02x} ('{chr(flag_bytes[i])}'), XOR_result=0x{result:02x} '{char}'")

# Try different interpretations
print("\n\nMaybe the flag inner bytes XORed with something...")
# The unconstrained solution that works
unconstrained = bytes.fromhex('8cd51baeb4772e8015b7b7a3ea3137bc6ba5ab5e7b1025c4be25074832302a3d')
print(f"Unconstrained solution: {unconstrained.hex()}")

# XOR unconstrained with expected KCTF{...} format
kctf_format = b'KCTF{' + b'?' * 26 + b'}'
print("\nXOR unconstrained with KCTF{...} positions 0-4 and 31:")
for i in [0, 1, 2, 3, 4, 31]:
    xor_byte = unconstrained[i] ^ kctf_format[i]
    print(f"  Pos {i}: 0x{unconstrained[i]:02x} ^ 0x{kctf_format[i]:02x} = 0x{xor_byte:02x}")
