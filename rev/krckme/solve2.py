#!/usr/bin/env python3
import angr
import claripy

# Load the binary
proj = angr.Project('./KrackM3.ks', auto_load_libs=False)

# Validation function at 0x401590
# It takes: rdi=flag, rsi=sbox, rdx=inv_sbox, rcx=keystream
# Returns: 0=fail, 1=real success, 2=fake success

# We want return value 1

# Create symbolic flag bytes (just the inner 26 bytes)
flag_chars = [claripy.BVS(f'flag_{i}', 8) for i in range(26)]

# Build the full 32-byte flag
full_flag = claripy.Concat(
    claripy.BVV(b'KCTF{'),
    *flag_chars,
    claripy.BVV(b'}')
)

# We need to setup the S-box and keystream properly
# Let me trace these by running a simpler angr to get concrete tables

# Approach: Start from beginning, let it set up tables, then explore
state = proj.factory.entry_state(
    args=['./KrackM3.ks'],
    stdin=angr.SimFile('/dev/stdin', content=claripy.Concat(full_flag, claripy.BVV(b'\n')))
)

# Constrain to printable ASCII
for c in flag_chars:
    state.solver.add(c >= 0x21)
    state.solver.add(c <= 0x7e)

simgr = proj.factory.simulation_manager(state)

# Step until we hit the validation call at 0x401150
# That calls validation function and returns result in eax
# Then cmp eax, 2 at 0x401155 - we want it to NOT be 2 and NOT be 0

print("Stepping to validation...")
# Use DFS exploration to try harder
simgr.use_technique(angr.exploration_techniques.DFS())

# Find the address right after validation returns with eax=1
# At 0x401158, if eax==2 it jumps to 0x40118d (fake success)
# At 0x40115a-40115d, if (eax-1)!=0 it jumps to 0x4010f5 (fail)
# Otherwise falls through to 0x40115f (real success)

simgr.explore(
    find=0x40115f,  # Real success path
    avoid=[0x4010f5, 0x40118d]  # Fail and fake success
)

if simgr.found:
    found_state = simgr.found[0]
    solution = found_state.solver.eval(full_flag, cast_to=bytes)
    print(f"Flag found: {solution.decode()}")
else:
    print("No solution found with DFS")
    print(f"Active: {len(simgr.active)}")
    print(f"Deadended: {len(simgr.deadended)}")
    print(f"Avoided: {len(simgr.avoid) if hasattr(simgr, 'avoid') else 'N/A'}")
