#!/usr/bin/env python3
import angr
import claripy

# Load the binary
proj = angr.Project('./KrackM3.ks', auto_load_libs=False)

# Flag is 32 bytes: KCTF{...26 chars...}
# We know: KCTF{ at start, } at end
# So we need to find the 26 chars in the middle

# Create symbolic flag (26 printable characters between { and })
flag_chars = [claripy.BVS(f'flag_{i}', 8) for i in range(26)]

# Build the full flag
flag = claripy.Concat(
    claripy.BVV(b'KCTF{'),
    *flag_chars,
    claripy.BVV(b'}')
)

# Start from main with our symbolic input
state = proj.factory.entry_state(
    args=['./KrackM3.ks'],
    stdin=angr.SimFile('/dev/stdin', content=claripy.Concat(flag, claripy.BVV(b'\n')))
)

# Constrain to printable ASCII (0x21-0x7e)
for c in flag_chars:
    state.solver.add(c >= 0x21)
    state.solver.add(c <= 0x7e)

# Create simulation manager
simgr = proj.factory.simulation_manager(state)

# Find: "Success! Real flag accepted." path (address 0x40115f)
# Avoid: "Failed!" (0x4010f5), decoy (0x40118d)
print("Exploring...")
simgr.explore(find=0x40115f, avoid=[0x4010f5, 0x40118d])

if simgr.found:
    found_state = simgr.found[0]
    solution = found_state.solver.eval(flag, cast_to=bytes)
    print(f"Flag found: {solution.decode()}")
else:
    print("No solution found")
    print(f"Active: {len(simgr.active)}, Deadended: {len(simgr.deadended)}")
