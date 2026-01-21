#!/usr/bin/env python3
"""
Bruteforce solver for KrackM3 using Unicorn emulation
"""
from unicorn import *
from unicorn.x86_const import *
import struct
import string
import itertools
from multiprocessing import Pool, cpu_count
import time

# Read binary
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
    return bytes(sbox), bytes(inv_sbox)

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
    return bytes(keystream)

sbox, inv_sbox = init_sbox()
keystream = gen_keystream()

BASE_ADDR = 0x400000
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
FLAG_ADDR = 0x600000
SBOX_ADDR = 0x600100
INV_SBOX_ADDR = 0x600200
KEYSTREAM_ADDR = 0x600300

def check_flag(flag_bytes):
    """Check if flag is correct using emulation"""
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(BASE_ADDR, 0x10000)
    mu.mem_map(STACK_ADDR - STACK_SIZE, STACK_SIZE)
    mu.mem_map(0x600000, 0x10000)

    mu.mem_write(0x401000, binary[0x1000:0x1000+0x1000])
    mu.mem_write(0x402000, binary[0x2000:0x2000+0x1000])

    mu.mem_write(FLAG_ADDR, flag_bytes + b'\x00' * (256 - len(flag_bytes)))
    mu.mem_write(SBOX_ADDR, sbox)
    mu.mem_write(INV_SBOX_ADDR, inv_sbox)
    mu.mem_write(KEYSTREAM_ADDR, keystream)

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

def check_candidate(args):
    """Worker function for parallel checking"""
    prefix, suffix_chars = args
    flag = b'KCTF{' + bytes(prefix) + suffix_chars + b'}'
    result = check_flag(flag)
    if result == 1:
        return flag
    return None

# Try random search
import random
print("Trying random search...")
charset = string.ascii_letters + string.digits + '_-!@#$%^&*()'
charset_bytes = charset.encode()

best_result = 0
attempts = 0
start_time = time.time()

# First, let's check some common patterns
common_patterns = [
    b'x0r_1s_n0t_3n0ugh_4_s3cur1ty',
    b'bruteforce_is_fun_but_slow_',
    b'reverse_engineering_is_cool',
    b'crackme_solved_by_reversing',
    b'xorxorxorxorxorxorxorxorxor_',
]

for pattern in common_patterns:
    if len(pattern) == 26:
        flag = b'KCTF{' + pattern + b'}'
        result = check_flag(flag)
        print(f"Testing {flag}: {result}")
        if result == 1:
            print(f"FOUND FLAG: {flag.decode()}")
            exit(0)

# Random bruteforce with progress
print("\nStarting random bruteforce...")
for i in range(100000):
    flag_inner = bytes([random.choice(charset_bytes) for _ in range(26)])
    flag = b'KCTF{' + flag_inner + b'}'
    result = check_flag(flag)

    if result > best_result:
        best_result = result
        print(f"New best: {result} for {flag}")

    if result == 1:
        print(f"FOUND FLAG: {flag.decode()}")
        break

    if i % 1000 == 0:
        elapsed = time.time() - start_time
        rate = (i + 1) / elapsed if elapsed > 0 else 0
        print(f"Tried {i} flags, rate: {rate:.0f}/s, best: {best_result}")

print(f"\nTotal attempts: {i}, best result: {best_result}")
