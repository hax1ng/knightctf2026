#!/usr/bin/env python3
"""
Full Z3 solver for KrackM3
"""
from z3 import *
import struct

# Tables from .rodata
# These are the expected byte sequences used for comparison

# Table at 0x4021f0 (used with 0x401550 call for check 0)
table_0x4021f0 = bytes.fromhex('03f132fed63a22c416e10000000000003' + '8a614f36051fb1fd1e3000000000000')[:-1]

# Let me extract these more carefully from the binary
with open('KrackM3.ks', 'rb') as f:
    binary = f.read()

# Tables used in 0x401550 calls
# Each call uses 3 tables: rsi (bytes 0-11), rdx (bytes 12-21), rcx (bytes 22-31)
# From the disassembly, the calls are:
#
# Call 1 (at 0x40177a): rsi=0x4022a0, rdx=?, rcx=0x402280
#   Actually it's: rcx=0x402280, rdx=0x402290, rsi=0x4022a0
# Call 2 (at 0x40179b): rsi=0x402270, rdx=0x402260, rcx=0x402250
# Call 3 (at 0x4017bc): rsi=0x402240, rdx=0x402230, rcx=0x402220
# Call 4 (at 0x4017dd): rsi=0x402210, rdx=0x402200, rcx=0x4021f0

def read_bytes(addr, size=16):
    offset = addr - 0x400000
    return binary[offset:offset+size]

# The 4 calls have different expected values
# Let's extract them

# For call with rcx=0x402280, rdx=0x402290, rsi=0x4022a0
# This returns byte from one of these tables based on index
tab1_0 = read_bytes(0x4022a0, 12)  # indices 0-11
tab1_1 = read_bytes(0x402290, 12)  # indices 12-21 (offset by 12)
tab1_2 = read_bytes(0x402280, 12)  # indices 22-31 (offset by 22)

# Similar for other calls
tab2_0 = read_bytes(0x402270, 12)
tab2_1 = read_bytes(0x402260, 12)
tab2_2 = read_bytes(0x402250, 12)

tab3_0 = read_bytes(0x402240, 12)
tab3_1 = read_bytes(0x402230, 12)
tab3_2 = read_bytes(0x402220, 12)

tab4_0 = read_bytes(0x402210, 12)
tab4_1 = read_bytes(0x402200, 12)
tab4_2 = read_bytes(0x4021f0, 12)

print("Tables extracted:")
print(f"Tab1: {tab1_0.hex()} | {tab1_1.hex()} | {tab1_2.hex()}")
print(f"Tab2: {tab2_0.hex()} | {tab2_1.hex()} | {tab2_2.hex()}")
print(f"Tab3: {tab3_0.hex()} | {tab3_1.hex()} | {tab3_2.hex()}")
print(f"Tab4: {tab4_0.hex()} | {tab4_1.hex()} | {tab4_2.hex()}")

def get_expected(tables, idx):
    """Get expected byte from 3 tables based on index"""
    if idx <= 11:
        return tables[0][idx]
    elif idx <= 21:
        return tables[1][idx - 12]
    elif idx <= 31:
        return tables[2][idx - 22]
    return 0

# Now let's implement the S-box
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

print(f"\nSbox[0:16]: {bytes(sbox[0:16]).hex()}")
print(f"Keystream[0:16]: {bytes(keystream[0:16]).hex()}")

# Now I need to understand the validation algorithm in detail
# Let me trace through it step by step

# From the disassembly at 0x401590:
# Initial state:
# r8 = 0xb1eb4606f35cf7f9
# r9 = 0x881db3e005d90dff
# rsp+0x20..0x2f = 16 bytes from 0x4022c0 = "4219a75cd30e912f3377b108e94d126a"

init_state = read_bytes(0x4022c0, 16)
print(f"\nInitial state block: {init_state.hex()}")

# The main loop goes from i=0 to i=31 (32 iterations)
# For each iteration, complex operations happen

# Let me try a different approach - use Unicorn to trace through
# and extract the actual constraints per byte

from unicorn import *
from unicorn.x86_const import *

def trace_validation(flag_bytes, verbose=False):
    """Trace the validation with detailed output"""
    BASE_ADDR = 0x400000
    STACK_ADDR = 0x7fff0000
    STACK_SIZE = 0x10000
    FLAG_ADDR = 0x600000
    SBOX_ADDR = 0x600100
    INV_SBOX_ADDR = 0x600200
    KEYSTREAM_ADDR = 0x600300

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

    # Add hook to trace important addresses
    trace_data = []

    def hook_code(uc, address, size, user_data):
        # At comparison point 0x401839
        if address == 0x401839:
            rdi = uc.reg_read(UC_X86_REG_RDI)
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            rax = uc.reg_read(UC_X86_REG_RAX)
            # cmp BYTE PTR [rcx+rdx*1],al
            expected = uc.mem_read(rcx + rdx, 1)[0]
            trace_data.append({
                'idx': rdi,
                'actual': rax & 0xff,
                'expected': expected,
                'match': (rax & 0xff) == expected
            })

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
        rax = mu.reg_read(UC_X86_REG_RAX)
        return rax, trace_data
    except Exception as e:
        return -1, trace_data

# Test with our flag
print("\nTracing with test flag...")
test_flag = b'KCTF{AAAAAAAAAAAAAAAAAAAAAAAAAA}'
result, trace = trace_validation(test_flag, verbose=True)
print(f"Result: {result}")
print(f"Traced {len(trace)} comparisons")

for t in trace[:10]:
    print(f"  idx={t['idx']}: actual={t['actual']:02x} vs expected={t['expected']:02x} {'OK' if t['match'] else 'FAIL'}")

# Now let's try to solve byte by byte
# Since the comparison is at each iteration, we might be able to
# find the expected value for each position

print("\n--- Trying to deduce expected values ---")

# For each position, try all possible bytes and see which gives match
def find_byte_at_pos(pos, known_prefix):
    """Find the byte at position pos that makes comparison pass"""
    for b in range(256):
        test = bytearray(b'KCTF{' + bytes([0x41] * 26) + b'}')
        for i, c in enumerate(known_prefix):
            test[5 + i] = c
        test[5 + pos] = b

        result, trace = trace_validation(bytes(test))

        if len(trace) > pos:
            if trace[pos]['match']:
                return b, trace[pos]
    return None, None

# Try to find each byte
print("Searching for valid bytes...")
found_bytes = []
for pos in range(26):
    b, info = find_byte_at_pos(pos, found_bytes)
    if b is not None:
        found_bytes.append(b)
        print(f"Position {pos}: {chr(b) if 32 <= b < 127 else '?'} (0x{b:02x})")
    else:
        print(f"Position {pos}: NOT FOUND")
        break

if len(found_bytes) == 26:
    flag = b'KCTF{' + bytes(found_bytes) + b'}'
    print(f"\n*** FOUND FLAG: {flag.decode()} ***")

    # Verify
    result, _ = trace_validation(flag)
    print(f"Verification result: {result}")
