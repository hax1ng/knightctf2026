# KnightCTF 2026 - Writeups

<div align="center">

![KnightCTF](https://img.shields.io/badge/CTF-KnightCTF%202026-blue)
![Challenges](https://img.shields.io/badge/Challenges-Solved-green)
![Category](https://img.shields.io/badge/Categories-5-orange)

</div>

## About

This repository contains writeups and solutions for **KnightCTF 2026**, an international Capture The Flag competition hosted at [https://2026.knightctf.com](https://2026.knightctf.com).

KnightCTF is an exciting cybersecurity competition featuring challenges across multiple domains including web exploitation, binary exploitation, reverse engineering, forensics, and reconnaissance.

---

## Table of Contents

- [Categories](#categories)
  - [Web Exploitation](#web-exploitation)
  - [PWN (Binary Exploitation)](#pwn-binary-exploitation)
  - [Reverse Engineering](#reverse-engineering)
  - [Forensics](#forensics)
  - [Reconnaissance](#reconnaissance)
- [Challenge List](#challenge-list)
- [Tools Used](#tools-used)
- [Repository Structure](#repository-structure)
- [Contributing](#contributing)

---

## Categories

### Web Exploitation

Web challenges focusing on vulnerabilities in web applications, including SQL injection, authentication bypasses, and more.

| Challenge | Points | Writeup |
|-----------|--------|---------|
| Admin Panel | 100 | [📝 Writeup](web/AdminPanel/Admin_Panel_writeup.md) |
| KnightCloud | TBD | [📝 Writeup](web/knightcloud/KnightCloud_writeup.md) |
| Knight Shop Again | TBD | [📝 Writeup](web/knightcloud2/knight_shop_again_writeup.md) |
| WaF | TBD | [📝 Writeup](web/waf2/WaF_writeup.md) |

**Key Techniques:**
- SQL Injection (Backslash Escape, UNION-based)
- Filter Bypasses
- Double URL Encoding
- Authentication Bypass

### PWN (Binary Exploitation)

Binary exploitation challenges involving stack/heap vulnerabilities, jail escapes, and system exploitation.

| Challenge | Points | Writeup |
|-----------|--------|---------|
| Knight Squad Academy Jail | TBD | [📝 Writeup](pwn/ksaj/knight_squad_academy_jail_writeup.md) |
| KSA Kiosk | TBD | [📝 Writeup](pwn/ksa/ksa_kiosk_writeup.md) |

**Key Techniques:**
- Python Jail Escape
- Boolean Arithmetic
- Binary Search Oracle
- Constrained Expression Building

### Reverse Engineering

Challenges requiring analysis and understanding of compiled binaries and obfuscated code.

| Challenge | Points | Writeup |
|-----------|--------|---------|
| E4sy P3asy | TBD | [📝 Writeup](rev/easyp/E4sy_P3asy_writeup.md) |
| KrackM3 | TBD | [📝 Writeup](rev/Krackme3/KrackM3_writeup.md) |
| rem | TBD | [📝 Writeup](rev/rem/rem_writeup.md) |

**Key Techniques:**
- Static Analysis
- Dynamic Analysis
- Decompilation
- Algorithm Recovery

### Forensics

Digital forensics challenges involving disk images, memory dumps, network captures, and log analysis.

| Challenge | Points | Writeup |
|-----------|--------|---------|
| Event Horizon | 500 | [📝 Writeup](forensics/Event_Horizon_writeup.md) |
| Void IT Solutions | TBD | [📝 Writeup](forensics/Void%20IT%20Solutions/readme.md) |

**Key Techniques:**
- Windows Disk Forensics (VMDK Analysis)
- Event Log Analysis (EVTX Parsing)
- PowerShell Forensics
- Registry Analysis
- Persistence Mechanism Detection
- Timeline Analysis

**Highlighted Challenge - Event Horizon:**
A complex Windows forensics challenge involving:
- VMDK disk image analysis using Sleuth Kit
- PowerShell Operational log investigation
- Registry persistence mechanism discovery
- Noise filtering (1000+ fake event logs)
- Multi-user account forensics

### Reconnaissance

Network reconnaissance and OSINT challenges focusing on information gathering and post-exploitation.

| Challenge | Points | Writeup |
|-----------|--------|---------|
| Reconnaissance | TBD | [📝 Writeup](reconancance/Reconnaissance_writeup.md) |
| Gateway Identification | TBD | [📝 Writeup](reconancance/Gateway_Identification_writeup.md) |
| Exploitation | TBD | [📝 Writeup](reconancance/New%20Folder/Exploitation_writeup.md) |
| Vulnerability Exploitation | TBD | [📝 Writeup](reconancance/New%20Folder/Vulnerability_Exploitation_writeup.md) |
| Database Credentials Theft | TBD | [📝 Writeup](reconancance/post%20exploitation/Database_Credentials_Theft_writeup.md) |
| Post-Exploitation | TBD | [📝 Writeup](reconancance/post%20exploitation/Post-Exploitation_writeup.md) |

**Key Techniques:**
- Network Traffic Analysis
- PCAP File Analysis
- Post-Exploitation Techniques
- Credential Extraction
- Gateway Identification

---

## Challenge List

### Quick Access

**Web:**
- 🌐 [Admin Panel](web/AdminPanel/Admin_Panel_writeup.md) - SQL injection with backslash escape
- 🌐 [KnightCloud](web/knightcloud/KnightCloud_writeup.md)
- 🌐 [Knight Shop Again](web/knightcloud2/knight_shop_again_writeup.md)
- 🌐 [WaF](web/waf2/WaF_writeup.md)

**PWN:**
- 💥 [Knight Squad Academy Jail](pwn/ksaj/knight_squad_academy_jail_writeup.md) - Python jail with oracle functions
- 💥 [KSA Kiosk](pwn/ksa/ksa_kiosk_writeup.md)

**Reverse Engineering:**
- 🔄 [E4sy P3asy](rev/easyp/E4sy_P3asy_writeup.md)
- 🔄 [KrackM3](rev/Krackme3/KrackM3_writeup.md)
- 🔄 [rem](rev/rem/rem_writeup.md)

**Forensics:**
- 🔍 [Event Horizon](forensics/Event_Horizon_writeup.md) - Windows VMDK forensics with persistence analysis
- 🔍 [Void IT Solutions](forensics/Void%20IT%20Solutions/readme.md)

**Reconnaissance:**
- 🎯 [Reconnaissance](reconancance/Reconnaissance_writeup.md)
- 🎯 [Gateway Identification](reconancance/Gateway_Identification_writeup.md)
- 🎯 [Post-Exploitation Series](reconancance/post%20exploitation/)

---

## Tools Used

### Forensics & Analysis
- **Sleuth Kit** (fls, icat, mmls) - Disk forensics
- **python-evtx** - Windows Event Log parsing
- **Volatility** - Memory forensics
- **Wireshark** - Network traffic analysis
- **strings** / **xxd** - Binary analysis

### Web Exploitation
- **curl** - HTTP requests
- **Burp Suite** - Web proxy
- **sqlmap** - SQL injection automation
- **Browser DevTools** - Client-side analysis

### Binary Exploitation
- **pwntools** - Exploit development
- **gdb** / **gef** - Debugging
- **radare2** / **Ghidra** - Reverse engineering
- **checksec** - Binary security checks

### General
- **Python** - Scripting and automation
- **Bash** - Shell scripting
- **xxd** / **hexdump** - Hex analysis

---

## Repository Structure

```
knightctf2026/
├── README.md                    # This file
├── web/                         # Web exploitation challenges
│   ├── AdminPanel/
│   ├── knightcloud/
│   ├── knightcloud2/
│   └── waf2/
├── pwn/                         # Binary exploitation challenges
│   ├── ksa/
│   └── ksaj/
├── rev/                         # Reverse engineering challenges
│   ├── easyp/
│   ├── Krackme3/
│   ├── krckme/
│   └── rem/
├── forensics/                   # Forensics challenges
│   ├── extracted/
│   ├── Void IT Solutions/
│   └── *.md
└── reconancance/                # Reconnaissance challenges
    ├── New Folder/
    └── post exploitation/
```

Each challenge directory typically contains:
- `*_writeup.md` - Detailed writeup with solution
- Challenge files (binaries, images, PCAPs, etc.)
- Exploit scripts
- Additional notes and findings

---

## Key Learnings

### Web Security
- Backslash escape injection can bypass quote-based filters
- Always test multiple injection vectors beyond standard payloads
- Double URL encoding can bypass WAF filters
- Don't over-engineer - simple solutions often work best

### Binary Exploitation
- Python jail escapes can leverage boolean arithmetic for building values
- Oracle functions enable binary search extraction even with limited primitives
- Expression length constraints require creative number construction

### Forensics
- PowerShell Operational logs are critical for Windows forensics
- Attackers can flood logs with fake events to hide evidence
- Always check multiple data sources (registry, logs, file artifacts)
- Red herrings are intentional - verify findings across multiple sources

### General CTF Strategy
- Enumerate thoroughly before diving deep into one approach
- Read challenge hints carefully - they often reveal the intended solution path
- Step back when stuck - fresh perspective > grinding on wrong approach
- Document everything - future you will thank present you

---

## About the Author

These writeups document my journey through KnightCTF 2026. Each writeup includes:
- Detailed solution methodology
- Dead ends and rabbit holes (learning from mistakes)
- Tool usage and commands
- Key takeaways and lessons learned

The goal is to help others learn from both successes and failures, showing the actual thought process behind solving CTF challenges.

---

## Contributing

Found an error or have a better solution? Feel free to:
1. Open an issue
2. Submit a pull request
3. Share alternative approaches

---

## Disclaimer

These writeups are for educational purposes only. All challenges were completed during the official KnightCTF 2026 competition or with explicit permission. Do not use these techniques against systems without authorization.

---

## Acknowledgments

- **KnightCTF Team** - For organizing an excellent CTF
- **Challenge Authors** - For creating educational and challenging problems
- **CTF Community** - For fostering a learning environment

---

<div align="center">

**Happy Hacking!** 🚩

[Report Issues](https://github.com/yourusername/knightctf2026/issues) | [KnightCTF Website](https://2026.knightctf.com)

</div>
