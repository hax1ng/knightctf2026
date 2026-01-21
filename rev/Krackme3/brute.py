#!/usr/bin/env python3
"""
Brute force solver using GDB to find the correct flag characters
"""
import subprocess
import string

# Expected r13_5 values
expected = [
    0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6,
    0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3,
    0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65
]

def test_flag(flag_str):
    """Test a flag and return the r13_5 values for each position"""
    gdb_script = f'''
set pagination off
set confirm off
file ./KrackM3.ks
break *0x40177a

run <<< "{flag_str}"
'''
    # Add continue commands for each position we want to check
    for i in range(32):
        gdb_script += f'''
set $r13_{i} = $r13 & 0xff
continue
'''

    gdb_script += '''
quit
'''

    result = subprocess.run(
        ['gdb', '-batch', '-ex', gdb_script.replace('\n', '\n-ex ')],
        input=flag_str + '\n',
        capture_output=True,
        text=True,
        timeout=10
    )

    return result.stdout

def get_r13_5_at_position(flag_str, target_pos):
    """Get the r13_5 value at a specific position"""
    gdb_script = f'''
set pagination off
set confirm off
file ./KrackM3.ks
break *0x40177a
run
'''
    # Continue until we reach target_pos
    for i in range(target_pos + 1):
        gdb_script += 'continue\n'

    gdb_script += '''
printf "R13_5: %02x\\n", $r13 & 0xff
quit
'''

    result = subprocess.run(
        ['gdb', '-batch', '-x', '/dev/stdin'],
        input=gdb_script,
        capture_output=True,
        text=True,
        timeout=10,
        cwd='/home/kali/knightctf2026/rev/Krackme3',
        env={'TERM': 'dumb'},
        stdin=subprocess.PIPE
    )

    # The input needs to be piped to the program
    cmd = f'echo "{flag_str}" | gdb -batch -ex "set pagination off" -ex "file ./KrackM3.ks" -ex "break *0x40177a" -ex "run"'
    for i in range(target_pos + 1):
        cmd += ' -ex "continue"'
    cmd += ' -ex "printf \\"R13_5: %02x\\\\n\\", $r13 & 0xff" -ex "quit" 2>/dev/null'

    result = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                          cwd='/home/kali/knightctf2026/rev/Krackme3')

    for line in result.stdout.split('\n'):
        if 'R13_5:' in line:
            return int(line.split(':')[1].strip(), 16)
    return None

def solve():
    # Start with known prefix
    flag = list('KCTF{' + '?' * 26 + '}')
    charset = string.printable[:-5]  # Printable minus whitespace

    print("Brute forcing flag characters...")

    for pos in range(5, 31):
        print(f"Position {pos}: ", end='', flush=True)
        found = False

        for c in charset:
            test_flag = flag.copy()
            test_flag[pos] = c
            test_str = ''.join(test_flag)

            r13_5 = get_r13_5_at_position(test_str, pos)

            if r13_5 == expected[pos]:
                flag[pos] = c
                print(f"'{c}' (r13_5=0x{r13_5:02x})")
                found = True
                break

        if not found:
            print(f"NOT FOUND (expected 0x{expected[pos]:02x})")

    print(f"\nFLAG: {''.join(flag)}")

if __name__ == "__main__":
    solve()
