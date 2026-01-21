#!/usr/bin/env python3
"""
Check table differences to understand the constraints
"""
with open('KrackM3.ks', 'rb') as f:
    binary = f.read()

def read_bytes(addr, size=12):
    offset = addr - 0x400000
    return binary[offset:offset+size]

# Tables for each accumulator
# accum[7]: rsi=0x4022a0, rdx=0x402290, rcx=0x402280
tab7 = read_bytes(0x4022a0, 12) + read_bytes(0x402290, 12) + read_bytes(0x402280, 12)

# accum[5]: rsi=0x402270, rdx=0x402260, rcx=0x402250
tab5 = read_bytes(0x402270, 12) + read_bytes(0x402260, 12) + read_bytes(0x402250, 12)

# accum[4]: rsi=0x402240, rdx=0x402230, rcx=0x402220
tab4 = read_bytes(0x402240, 12) + read_bytes(0x402230, 12) + read_bytes(0x402220, 12)

# accum[6]: rsi=0x402210, rdx=0x402200, rcx=0x4021f0
tab6 = read_bytes(0x402210, 12) + read_bytes(0x402200, 12) + read_bytes(0x4021f0, 12)

print("Table comparison:")
print(f"Position  tab7  tab5  tab4  tab6  Differences")
print("-" * 60)

for i in range(36):  # 3 * 12 = 36 bytes total per table
    t7, t5, t4, t6 = tab7[i], tab5[i], tab4[i], tab6[i]
    diffs = []
    if t5 != t7: diffs.append("5≠7")
    if t4 != t7: diffs.append("4≠7")
    if t6 != t7: diffs.append("6≠7")

    diff_str = ", ".join(diffs) if diffs else "all same"
    print(f"  {i:2d}      {t7:02x}    {t5:02x}    {t4:02x}    {t6:02x}    {diff_str}")

# The function at 0x401550 maps indices:
# idx 0-11: return table_rsi[idx]
# idx 12-21: return table_rdx[idx-12]
# idx 22-31: return table_rcx[idx-22]

print("\n\nMapped to flag indices (0-31):")
print("Position  tab7  tab5  tab4  tab6  Differences")
print("-" * 60)

def get_table_value(table, idx):
    """Get value from table for given flag index"""
    if idx <= 11:
        return table[idx]
    elif idx <= 21:
        return table[12 + idx - 12]  # = table[idx]
    elif idx <= 31:
        return table[24 + idx - 22]  # = table[idx + 2]
    return 0

for i in range(32):
    t7 = get_table_value(tab7, i)
    t5 = get_table_value(tab5, i)
    t4 = get_table_value(tab4, i)
    t6 = get_table_value(tab6, i)

    diffs = []
    if t5 != t7: diffs.append("5≠7")
    if t4 != t7: diffs.append("4≠7")
    if t6 != t7: diffs.append("6≠7")

    diff_str = ", ".join(diffs) if diffs else "all same"
    print(f"  {i:2d}      {t7:02x}    {t5:02x}    {t4:02x}    {t6:02x}    {diff_str}")

print("\n\nFor REAL SUCCESS we need:")
print("- accum[7] == 0: r13 must equal tab7 at ALL positions")
print("- accum[4] != 0: r13 must NOT equal tab4 at SOME position")
print("- accum[5] != 0: r13 must NOT equal tab5 at SOME position")
print("- accum[6] != 0: r13 must NOT equal tab6 at SOME position")
print("\nSince tables differ at positions 23-31, if r13==tab7 at those positions,")
print("it will automatically differ from tab4/5/6 at some positions!")
