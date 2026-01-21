#!/usr/bin/env python3
"""
Verify r13 computation against Unicorn emulation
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

BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

def get_r13_unicorn(flag_bytes):
    """Get r13 values at each position using Unicorn emulation"""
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
        # At 0x401777 (xor r13d, eax), r13 holds r13_4
        # After that instruction, r13 becomes r13_5
        if address == 0x40177a:  # After xor r13d, eax (right before call)
            rdi = uc.reg_read(UC_X86_REG_RDI)
            r13 = uc.reg_read(UC_X86_REG_R13) & 0xff
            r13_values.append((rdi, r13))

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=30000000)
        result = mu.reg_read(UC_X86_REG_RAX)
    except Exception as e:
        result = -1
        print(f"Emulation error: {e}")

    return result, r13_values

# My Python implementation
def read_bytes(addr, size):
    offset = addr - 0x400000
    return binary[offset:offset+size]

init_state = read_bytes(0x4022c0, 16)

def compute_r13_python(flag_bytes):
    """My Python implementation of r13 computation"""
    rax = 0x4d
    r10 = 0x42
    r9 = 0x881db3e005d90dff
    r8 = 0xb1eb4606f35cf7f9
    r14 = 8
    r13 = 0x2f
    rsi = 0x0e
    var_48 = bytearray(init_state)

    r13_values = []

    for rdi in range(32):
        r11 = flag_bytes[rdi]

        rbp_2 = (r10 + (r9 & 0xff) + ((rdi << 5) & 0xff) - rdi) & 0xff
        rbx_4 = (rdi & 7) << 3

        inner = ((rdi + ((rdi * 9) << 1)) & 0xff) ^ ((r9 >> 16) & 0xff) ^ (r8 & 0xff)
        inner ^= ((0x6a124de908b17733 >> rbx_4) & 0xff)
        inner ^= keystream[(rdi + r9) & 0xff]
        inner ^= ((r11 + rbp_2) & 0xff)
        inner &= 0xff

        rot_amt = (r13 + rdi + (r14 ^ (r8 & 0xff))) & 7
        rotated = ((inner << rot_amt) | (inner >> (8 - rot_amt))) & 0xff

        sbox_idx = rotated ^ rsi ^ ((r8 >> 32) & 0xff)
        sbox_idx &= 0xff

        r13_4 = sbox[sbox_idx] ^ (r9 & 0xff) ^ ((0x2f910ed35ca71942 >> rbx_4) & 0xff)
        r13_4 &= 0xff

        r13_5 = r13_4 ^ rax
        r13_values.append((rdi, r13_5))

        # Update state
        var_48[rdi & 0xf] = ((r13_5 ^ 0xa5) + r10 + r11) & 0xff
        idx3 = (rdi + 3) & 0xf
        rot_val = (r11 + r13_5) & 0xff
        rot_amt2 = rbp_2 & 7
        var_48[idx3] ^= ((rot_val << rot_amt2) | (rot_val >> (8 - rot_amt2))) & 0xff

        ks_idx = (r13_5 + rdi) & 0xff
        shift_val = ((r11 ^ r13_5) << rbx_4) ^ r8
        r8 = ((keystream[ks_idx] ^ 0x9e3779b97f4a7c15) + ((shift_val << 7) | (shift_val >> 57))) & 0xffffffffffffffff

        tmp = (((r13_5 + 0x3d) ^ (r11 + rdi)) * 0x100000001b3 + r9) & 0xffffffffffffffff
        tmp2 = ((tmp ^ (tmp >> 33)) * 0xc2b2ae3d27d4eb4f) & 0xffffffffffffffff
        r9 = (tmp2 >> 29) ^ tmp2

        r10 = var_48[(rdi + 1) & 0xf]
        r13 = var_48[(rdi + 8) & 0xf]
        r14 = var_48[(rdi + 12) & 0xf]
        rsi = var_48[(rdi + 6) & 0xf]
        rax = var_48[(rdi + 14) & 0xf]

    return r13_values

# Test
test_flag = b'KCTF{' + b'A' * 26 + b'}'
print(f"Testing with: {test_flag}")

result_uc, r13_uc = get_r13_unicorn(test_flag)
r13_py = compute_r13_python(test_flag)

print(f"\nUnicorn result: {result_uc}")
print(f"\nComparison (Unicorn vs Python):")
for i in range(min(len(r13_uc), len(r13_py))):
    uc_pos, uc_val = r13_uc[i] if i < len(r13_uc) else (-1, -1)
    py_pos, py_val = r13_py[i]
    match = "OK" if uc_val == py_val else "MISMATCH"
    print(f"  Pos {py_pos:2d}: Unicorn=0x{uc_val:02x}, Python=0x{py_val:02x} {match}")

print(f"\nUnicorn captured {len(r13_uc)} r13 values")
