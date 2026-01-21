#!/usr/bin/env python3
"""
Genetic algorithm solver - minimize r13 mismatch with tab7
"""
from unicorn import *
from unicorn.x86_const import *
import struct
import random
import string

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

def read_bytes(addr, size=12):
    offset = addr - 0x400000
    return binary[offset:offset+size]

tab7 = read_bytes(0x4022a0, 12) + read_bytes(0x402290, 12) + read_bytes(0x402280, 12)

def get_tab7_value(idx):
    if idx <= 11:
        return tab7[idx]
    elif idx <= 21:
        return tab7[idx]  # Same offset
    elif idx <= 31:
        return tab7[idx + 2]  # Offset by 2
    return 0

expected_r13 = [get_tab7_value(i) for i in range(32)]

def evaluate_flag(flag_bytes):
    """Return list of (r13, matches) for each position"""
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
        if address == 0x401794:  # Before XOR for accum[7]
            rdi = uc.reg_read(UC_X86_REG_RDI)
            r13 = uc.reg_read(UC_X86_REG_R13) & 0xff
            r13_values.append((rdi, r13))

    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(0x401590, return_addr, timeout=10000000)
        result = mu.reg_read(UC_X86_REG_RAX)
    except:
        result = -1

    return result, r13_values

def fitness(flag_bytes):
    """Calculate fitness: lower is better (count of mismatches)"""
    result, r13_values = evaluate_flag(flag_bytes)

    if result == 1:
        return -1000  # Success!

    # Count mismatches
    mismatches = 0
    for idx, r13 in r13_values:
        if idx < 32 and r13 != expected_r13[idx]:
            mismatches += 1

    return mismatches

# Genetic algorithm
POPULATION_SIZE = 100
MUTATION_RATE = 0.15
CHARSET = (string.ascii_letters + string.digits + '_-!@#').encode()

def random_inner():
    """Generate random 26-byte inner flag content"""
    return bytes([random.choice(CHARSET) for _ in range(26)])

def mutate(inner):
    """Mutate one or more bytes"""
    inner = bytearray(inner)
    for i in range(len(inner)):
        if random.random() < MUTATION_RATE:
            inner[i] = random.choice(CHARSET)
    return bytes(inner)

def crossover(p1, p2):
    """Single-point crossover"""
    point = random.randint(1, 25)
    return p1[:point] + p2[point:]

def make_flag(inner):
    return b'KCTF{' + inner + b'}'

# Initialize population
population = [random_inner() for _ in range(POPULATION_SIZE)]

print("Starting genetic algorithm...")
best_ever = 100
best_flag = None

for generation in range(1000):
    # Evaluate fitness
    scored = []
    for inner in population:
        flag = make_flag(inner)
        score = fitness(flag)
        scored.append((score, inner))

        if score == -1000:
            print(f"\n*** FOUND SOLUTION: {flag.decode()} ***")
            exit(0)

    # Sort by fitness (lower is better)
    scored.sort(key=lambda x: x[0])

    best_score = scored[0][0]
    if best_score < best_ever:
        best_ever = best_score
        best_flag = scored[0][1]
        print(f"Gen {generation}: best={best_score} mismatches, flag={make_flag(best_flag)}")

    if generation % 50 == 0:
        print(f"Gen {generation}: best={best_score} mismatches")

    # Selection: keep top 20%
    survivors = [x[1] for x in scored[:POPULATION_SIZE // 5]]

    # Create next generation
    new_population = survivors.copy()

    while len(new_population) < POPULATION_SIZE:
        if random.random() < 0.7:
            # Crossover
            p1, p2 = random.sample(survivors, 2)
            child = crossover(p1, p2)
        else:
            # Clone
            child = random.choice(survivors)

        child = mutate(child)
        new_population.append(child)

    population = new_population

print(f"\nBest found: {best_ever} mismatches")
print(f"Flag: {make_flag(best_flag)}")

# Show the r13 values for best flag
_, r13_vals = evaluate_flag(make_flag(best_flag))
print("\nR13 values vs expected:")
for idx, r13 in r13_vals[:32]:
    exp = expected_r13[idx]
    status = "OK" if r13 == exp else "MISMATCH"
    print(f"  Pos {idx:2d}: got {r13:02x}, expected {exp:02x} {status}")
