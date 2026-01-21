#!/usr/bin/env python3
"""
Trace the accumulator bytes that determine success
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

def trace_accumulators(flag_bytes):
    """Trace what gets ORed into the accumulator bytes"""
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

    trace = []

    # Track OR operations to accumulator bytes
    # 0x401797: or BYTE PTR [rsp+0x7],al
    # 0x4017b8: or BYTE PTR [rsp+0x5],al
    # 0x4017d9: or BYTE PTR [rsp+0x4],al
    # 0x4017ea: or BYTE PTR [rsp+0x6],al

    def hook_code(uc, address, size, user_data):
        rdi = uc.reg_read(UC_X86_REG_RDI)  # current index
        rax = uc.reg_read(UC_X86_REG_RAX)
        r13 = uc.reg_read(UC_X86_REG_R13)

        if address == 0x401797:  # or [rsp+7], al
            trace.append({
                'idx': rdi,
                'accum': 7,
                'value': rax & 0xff,
                'r13': r13 & 0xff
            })
        elif address == 0x4017b8:  # or [rsp+5], al
            trace.append({
                'idx': rdi,
                'accum': 5,
                'value': rax & 0xff,
                'r13': r13 & 0xff
            })
        elif address == 0x4017d9:  # or [rsp+4], al
            trace.append({
                'idx': rdi,
                'accum': 4,
                'value': rax & 0xff,
                'r13': r13 & 0xff
            })
        elif address == 0x4017ea:  # or [rsp+6], al
            trace.append({
                'idx': rdi,
                'accum': 6,
                'value': rax & 0xff,
                'r13': r13 & 0xff
            })

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
        result = mu.reg_read(UC_X86_REG_RAX)
    except:
        result = -1

    return result, trace

# Test
flag1 = b'KCTF{AAAAAAAAAAAAAAAAAAAAAAAAAA}'
r1, t1 = trace_accumulators(flag1)

print(f"Result: {r1}")
print("\nFirst few OR operations:")
for t in t1[:20]:
    print(f"  idx={t['idx']:2d} accum[{t['accum']}] |= {t['value']:02x} (r13={t['r13']:02x})")

# Count non-zero values for each accumulator
from collections import defaultdict
accum_nonzero = defaultdict(int)
for t in t1:
    if t['value'] != 0:
        accum_nonzero[t['accum']] += 1

print(f"\nNon-zero OR values per accumulator:")
for acc in [4, 5, 6, 7]:
    print(f"  accum[{acc}]: {accum_nonzero[acc]} non-zero values (need {'=0' if acc == 7 else '!=0'})")

# For success:
# - accum[4] needs at least one non-zero OR
# - accum[5] needs at least one non-zero OR
# - accum[6] needs at least one non-zero OR
# - accum[7] needs ALL ORs to be zero

# Let's see what positions contribute to accum[7]
print(f"\nOR operations to accum[7] (need all to be 0):")
for t in t1:
    if t['accum'] == 7:
        status = "OK" if t['value'] == 0 else "BAD"
        print(f"  idx={t['idx']:2d}: value={t['value']:02x} r13={t['r13']:02x} {status}")

# The value ORed is the result of XOR with table value and r13
# If table[idx] ^ r13 == 0, then value == 0
# So we need table[idx] == r13 for each position

# Read the table values used for accum[7] (first call to 0x401550)
# rsi=0x4022a0, rdx=0x402290, rcx=0x402280
def read_bytes(addr, size=12):
    offset = addr - 0x400000
    return binary[offset:offset+size]

tab7_0 = read_bytes(0x4022a0, 12)
tab7_1 = read_bytes(0x402290, 12)
tab7_2 = read_bytes(0x402280, 12)

print(f"\nTable values for accum[7]:")
print(f"  0-11:  {tab7_0.hex()}")
print(f"  12-21: {tab7_1.hex()}")
print(f"  22-31: {tab7_2.hex()}")

def get_tab7(idx):
    if idx <= 11:
        return tab7_0[idx]
    elif idx <= 21:
        return tab7_1[idx - 12]
    elif idx <= 31:
        return tab7_2[idx - 22]
    return 0

print(f"\nExpected r13 values (from table7):")
for i in range(32):
    print(f"  idx={i:2d}: need r13={get_tab7(i):02x}")
