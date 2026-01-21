#!/usr/bin/env python3
"""
rem3.ks Flag Solver
Reverse the transformation in sub_4014c0 to recover the flag.
"""

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xFF

def ror8(val, n):
    n = n & 7
    return ((val >> n) | (val << (8 - n))) & 0xFF

# Expected transformed flag bytes (from data tables)
expected = bytes.fromhex("dc6bbb4dfd25e47ec326f572ab96fc8d551093c1fd81465b7e33838f2f")

# Constants from the binary
CONST1 = 0x2f910ed35ca71942
CONST2 = 0x6a124de908b17733

def transform(flag_bytes):
    """Forward transformation (sub_4014c0)"""
    result = bytearray(29)
    r8 = 0
    rdi = 0
    rsi = -0x3d & 0xFFFFFFFF  # Start with -0x3d (unsigned)

    for i in range(29):
        rbx_3 = (i & 7) << 3

        # Step 1: XOR with constant + counter
        temp = (((CONST1 >> rbx_3) & 0xFF) + rdi) & 0xFF
        temp ^= flag_bytes[i]
        rdi += 0x1d

        # Step 2: Rotate left
        rot1_shift = (CONST2 >> (((i << 3) + 0x10) & 0x38)) & 0xFF
        temp = rol8(temp, rot1_shift)

        # Step 3: XOR with r8-based value
        rcx_7 = ((CONST2 >> rbx_3) & 0xFFFFFFFF) ^ r8
        r8 += 0x11

        # Step 4: Add rsi, XOR, rotate right
        temp = ((temp + (rsi & 0xFF)) ^ (rcx_7 & 0xFF)) & 0xFF
        out_byte = ror8(temp, rsi & 0xFF)

        result[i] = out_byte

        # Update rsi for next iteration
        rcx_10 = ((i << 3) + 0x18) & 0x38
        ssi_add = ((CONST1 >> rcx_10) & 0xFFFFFFFF) ^ 0xffffffa5
        rsi = (out_byte + ssi_add + rsi) & 0xFFFFFFFF

    return bytes(result)

def reverse_transform(transformed):
    """Reverse the transformation to get original flag"""
    flag = bytearray(29)
    r8 = 0
    rdi = 0
    rsi = -0x3d & 0xFFFFFFFF

    for i in range(29):
        rbx_3 = (i & 7) << 3
        out_byte = transformed[i]

        # Reverse step 4: un-rotate right, un-XOR, subtract rsi
        rcx_7 = ((CONST2 >> rbx_3) & 0xFFFFFFFF) ^ r8
        r8 += 0x11

        temp = rol8(out_byte, rsi & 0xFF)  # Reverse ror = rol
        temp = (temp ^ (rcx_7 & 0xFF)) & 0xFF
        temp = (temp - (rsi & 0xFF)) & 0xFF

        # Reverse step 2: un-rotate left
        rot1_shift = (CONST2 >> (((i << 3) + 0x10) & 0x38)) & 0xFF
        temp = ror8(temp, rot1_shift)  # Reverse rol = ror

        # Reverse step 1: un-XOR
        xor_val = (((CONST1 >> rbx_3) & 0xFF) + rdi) & 0xFF
        flag[i] = temp ^ xor_val
        rdi += 0x1d

        # Update rsi for next iteration (same as forward)
        rcx_10 = ((i << 3) + 0x18) & 0x38
        ssi_add = ((CONST1 >> rcx_10) & 0xFFFFFFFF) ^ 0xffffffa5
        rsi = (out_byte + ssi_add + rsi) & 0xFFFFFFFF

    return bytes(flag)

def main():
    print("rem3.ks Solver")
    print("=" * 40)

    # Reverse the transformation
    flag = reverse_transform(expected)

    print(f"Expected transformed: {expected.hex()}")
    print(f"Recovered flag bytes: {flag.hex()}")

    try:
        flag_str = flag.decode('ascii')
        print(f"Flag: {flag_str}")
    except:
        printable = ''.join(chr(c) if 32 <= c < 127 else f'\\x{c:02x}' for c in flag)
        print(f"Flag (printable): {printable}")

    # Verify by transforming back
    print("\nVerifying...")
    re_transformed = transform(flag)
    print(f"Re-transformed: {re_transformed.hex()}")
    print(f"Match: {re_transformed == expected}")

if __name__ == "__main__":
    main()
