import hashlib

# 23 MD5 hashes for KCTF flag (23 character content)
hashes = [
    "781011edfb2127ee5ff82b06bb1d2959",  # 0
    "4cf891e0ddadbcaae8e8c2dc8bb15ea0",  # 1
    "d06d0cbe140d0a1de7410b0b888f22b4",  # 2
    "d44c9a9b9f9d1c28d0904d6a2ee3e109",  # 3
    "e20ab37bee9d2a1f9ca3d914b0e98f09",  # 4
    "d0beea4ce1c12190db64d10a82b96ef8",  # 5
    "ac87da74d381d253820bcf4e5f19fcea",  # 6
    "ce3f3a34a04ba5e5142f5db272b6cb1f",  # 7
    "13843aca227ef709694bbfe4e5a32203",  # 8
    "ca19a4c4eb435cb44d74c1e589e51a10",  # 9
    "19edec8e46bdf97e3018569c0a60baa3",  # 10
    "972e078458ce3cb6e32f795ff4972718",  # 11
    "071824f6039981e9c57725453e005beb",  # 12
    "66cd6098426b0e69e30e7fa360310728",  # 13
    "f78d152df5d277d0ab7d25fb7d1841f3",  # 14
    "dba3a36431c4aaf593566f7421abaa22",  # 15
    "8820bbdad85ebee06632c379231cfb6b",  # 16
    "722bc7cde7d548b81c5996519e1b0f0f",  # 17
    "c2862c390c830eb3c740ade576d64773",  # 18
    "94da978fe383b341f9588f9bab246774",  # 19
    "bea3bb724dbd1704cf45aea8e73c01e1",  # 20
    "ade2289739760fa27fd4f7d4ffbc722d",  # 21
    "3cd0538114fe416b32cdd814e2ee57b3",  # 22
]

# KCTF Salt from binary: "KnightCTF_2026_s@lt"
salt = "KnightCTF_2026_s@lt"

flag = ""

for i, target_hash in enumerate(hashes):
    found = False
    # Try all printable ASCII characters
    for c in range(32, 127):
        char = chr(c)
        # Format: "%s%zu%c" -> salt + index + char
        payload = f"{salt}{i}{char}"
        computed_hash = hashlib.md5(payload.encode()).hexdigest()
        if computed_hash == target_hash:
            flag += char
            print(f"Position {i}: '{char}'")
            found = True
            break
    if not found:
        print(f"Position {i}: NOT FOUND")

print(f"\nFlag: KCTF{{{flag}}}")
