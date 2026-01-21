# KnightCTF 2026 Forensics Analysis Notebook

**Disk Image:** `Windowsk-disk001.vmdk`
**Partition Offset:** 2048 sectors
**File System:** NTFS
**Last Updated:** 2026-01-20

---

## Table of Contents
1. [System Overview](#system-overview)
2. [Challenge Status](#challenge-status)
3. [Known Facts & Verified Behaviors](#known-facts--verified-behaviors)
4. [Observed Artifacts & Evidence](#observed-artifacts--evidence)
5. [Techniques Attempted](#techniques-attempted)
6. [Invalid Hypotheses & Misdirections](#invalid-hypotheses--misdirections)
7. [Remaining Uncertainties](#remaining-uncertainties)
8. [Prioritized Next Steps](#prioritized-next-steps)
9. [Quick Reference](#quick-reference)

---

## System Overview

### Disk Image Details
- **Source:** `Windowsk.ova` (VirtualBox OVA)
- **Disk:** `Windowsk-disk001.vmdk`
- **OS:** Windows 10 Home (Build 19045, 22H2)
- **Computer Name:** WINDOWS

### User Accounts
| Username | SID (Last Part) | Profile Created | Notes |
|----------|-----------------|-----------------|-------|
| vboxuser | 1000 | 2026-01-12 | Original admin, created all other accounts |
| Admin2 | 1001 | 2026-01-14 17:08:10 | Password leaked in User5's account |
| Admin3 | 1002 | 2026-01-14 17:08:12 | Created by vboxuser |
| User1 | 1003 | 2026-01-14 17:08:13 | Password: iknowyougoat |
| User2 | 1004 | 2026-01-14 17:08:13 | Password: catdog2211 - Visited Telegram bot |
| User3 | 1005 | 2026-01-14 17:08:14 | Password: ksacademy3321 - **RENAMED TO "robert"** |
| User4 | 1006 | 2026-01-14 17:08:32 | Password: bdismyhometown404 - Attacker left evidence here |
| User5 | 1007 | 2026-01-14 17:08:33 | Password: dontgo1337 - Contains Admin2's leaked password |

### Key Directories (Inodes)
| Path | Inode |
|------|-------|
| Users | 130271-144-5 |
| User2 | 3670-144-5 |
| User4 | 34585-144-5 |
| User4 Documents | 35437-144-6 |
| User4 Recycle Bin | 287816 (via $Recycle.Bin/S-1-5-21-...-1006) |
| User4 Contacts | 287168-144-1 |
| Windows Event Logs | 133051-144-6 |
| Security.evtx | 231294-128-4 |
| PowerShell Operational | 413481-128-4 |

---

## Challenge Status

| Challenge | Points | Status | Flag |
|-----------|--------|--------|------|
| **Event Horizon** | 500 | SOLVED (out of guesses) | `KCTF{robert_Establishes_Persistence}` |
| **Echoes of 127** | ? | SOLVED | WiFi: `Intern-Guest-Wifi` / `Il0vesomeone1337` |
| **Hidden Contracts** | ? | FLAG READY | `KCTF{rec0v3r_Us3r4_h1dden_c0ntr4ct5}` |
| **DNS Challenge** | ? | Partial | Found `54ck3r-r0b3rt.local` (red herring) |
| **Password Challenge** | ? | Partial | Admin2 NTLM hash found |
| **Void Echo** | 0 | SOLVED | User3 password: `ksacademy3321` |

---

## Known Facts & Verified Behaviors

### Event Horizon Challenge (SOLVED)
- **Attacker username:** `robert` (verified via PowerShell logs)
- **Attack method:** User3's account was renamed to "robert"
- **Persistence mechanism:** OEMInformation SupportURL registry key
- **Persistence token:** `_Establishes_Persistence`
- **Evasion technique:** Generated 1000 fake Application event logs to hide evidence
- **Evidence location:** PowerShell Operational log (Event ID 4104)
- **Flag:** `KCTF{robert_Establishes_Persistence}`

**Critical Evidence - PowerShell Script:**
```powershell
# Found in PowerShell Operational Log (Event ID 4104)
# Script generated 1000 fake events with ONE hidden message:
if ($i -eq $robertIndex) {
    $message = "user3 logged in and changed the username with robert"
}
```

### Echoes of 127 Challenge (SOLVED)
- **Hidden data location:** NTFS Alternate Data Stream
- **File with ADS:** `ReadMe.txt:wifi` (in AppData)
- **WiFi Profile SSID:** `Intern-Guest-Wifi`
- **WiFi Password:** `Il0vesomeone1337`
- **Challenge Hint:** "Attacker concealed their WiFi profile as an invisible stream attached to a file deep within the application data"

### Hidden Contracts Challenge (FLAG READY)
- **Flag Part 1 Location:** User4's Recycle Bin → `$R_InternSecret.txt`
- **Flag Part 1 Content:** Hex `4B4354467B726563307633725F55733372345F` = `KCTF{rec0v3r_Us3r4_`
- **Flag Part 2 Location:** User4/Contacts/Dr. Yunus.contact → `<c:Notes>` field
- **Flag Part 2 Content:** `h1dden_c0ntr4ct5`
- **Complete Flag:** `KCTF{rec0v3r_Us3r4_h1dden_c0ntr4ct5}`
- **Hint chain:** "I have extra docs weight" → docx note → "see my contacts message" → contact file

### Registry Artifacts
| Key | Value | Significance |
|-----|-------|--------------|
| OEMInformation\SupportURL | `http://update-window-service.com/auth?token=_Establishes_Persistence` | Persistence mechanism |
| Hosts file | `54ck3r-r0b3rt.local` → 127.0.0.1 | DNS redirect (RED HERRING for Event Horizon) |

### Network/DNS Findings
- **Hosts file entry:** `127.0.0.1  54ck3r-r0b3rt.local` (hidden with tabs at end of line)
- **Malicious URL:** `http://update-window-service.com/auth?token=_Establishes_Persistence`
- **Telegram bot:** `comrade404_bot` (visited by User2)

---

## Observed Artifacts & Evidence

### User4's Recycle Bin Contents
| File | Inode | Content/Purpose |
|------|-------|-----------------|
| $I0IN63I.docx | 41855-128-1 | Metadata for Work_Doc_4_13717.docx |
| $R_InternSecret.txt | 38632-128-1 | Hex-encoded partial flag + hint |
| $RRGIRFE.searchconnector-ms | 287789-128-4 | Deleted search connector |
| $RAU0PZG.docx | 297658-128-12 | "see my contacts message" hint |

### User4's Contact File
- **File:** Dr. Yunus.contact (inode 38655-128-4)
- **Critical field:** `<c:Notes>h1dden_c0ntr4ct5</c:Notes>`
- **Created:** 2026-01-16T17:57:46Z

### Browser History (User2)
| URL | Title | Significance |
|-----|-------|--------------|
| `https://t.me/comrade404_bot` | Telegram: Launch @comrade404_bot | User2 contacted attacker's bot |

### Timeline of Key Events
| Date/Time | Event |
|-----------|-------|
| 2026-01-12 16:09 | vboxuser account created |
| 2026-01-12 16:16 | NcbService crash |
| 2026-01-14 17:08 | All user accounts created by vboxuser |
| 2026-01-15 08:54 | User4 profile folder created |
| 2026-01-15 09:00 | Admin3 profile folder created |
| 2026-01-15 14:46 | PowerShell script executed (fake log generator) |
| 2026-01-16 14:33 | Second PowerShell script executed |
| 2026-01-16 17:57 | Dr. Yunus.contact created |
| 2026-01-16 20:29 | OEMInformation modified (backdoor installed) |

---

## Techniques Attempted

### Successful Techniques
| Technique | Tool | Result |
|-----------|------|--------|
| NTFS ADS extraction | `icat` with ADS notation | Found WiFi profile |
| Recycle Bin forensics | `fls` + `icat` | Found deleted evidence |
| Windows Event Log parsing | `python-evtx` | **Found attacker script revealing "robert"** |
| Hex decoding | Python | Decoded partial flag |
| XML parsing of .contact files | `icat` | Found hidden note in contacts |
| Registry analysis | `regipy` / manual | Found persistence token |
| PowerShell log analysis | `python-evtx` | **KEY BREAKTHROUGH** |

### Partially Successful Techniques
| Technique | Tool | Result |
|-----------|------|--------|
| Security.evtx analysis | `python-evtx` | Found account creation events, but NO rename events |
| Browser history SQLite | `sqlite3` | Found Telegram URL, but no username |
| SAM registry analysis | - | Found user SIDs, but no rename history |

### Techniques That Hit Dead Ends
| Technique | Why It Failed |
|-----------|---------------|
| Searching for Event ID 4781 (account rename) | Rename wasn't logged in Security.evtx |
| Grepping for "comrade404" as username | It's the bot name, not attacker username |
| Browser cache analysis | Compressed data, no useful strings |
| ActivitiesCache.db analysis | Only showed app usage, no usernames |
| Terminal Services logs | Empty/no useful data |
| Searching hosts file for username | Found `54ck3r-r0b3rt` but this was a RED HERRING |

---

## Invalid Hypotheses & Misdirections

### Hypothesis 1: `54ck3r-r0b3rt` is the attacker (WRONG)
- **Why we thought this:** Found hidden in hosts file with tab obfuscation, looks like "hacker robert"
- **Why it's wrong:** This was a DNS redirect setup, NOT the attacker's actual username
- **Actual answer:** `robert` (found in PowerShell logs)
- **Lesson:** Don't assume leet-speak strings are the answer; check ALL log sources

### Hypothesis 2: Admin3 is the attacker (WRONG)
- **Why we thought this:** Created shortly after User4, suspicious timing
- **Why it's wrong:** Admin3 was legitimately created by vboxuser during initial setup
- **Lesson:** Check WHO created accounts (SubjectUserName), not just WHEN

### Hypothesis 3: User4 is the attacker (WRONG)
- **Why we thought this:** All evidence was in User4's profile/Recycle Bin
- **Why it's wrong:** User4 is where attacker LEFT evidence, not the attacker's account
- **Lesson:** Distinguish between attacker's account and compromised accounts

### Hypothesis 4: Attacker username in Telegram data (WRONG)
- **Why we thought this:** User2 visited comrade404_bot
- **Why it's wrong:** Bot name ≠ attacker username; no chat logs saved in browser
- **Lesson:** Telegram web visits don't capture conversation data

### Hypothesis 5: The rename would be in Security.evtx (WRONG)
- **Why we thought this:** Event ID 4781 logs account renames
- **Why it's wrong:** Attacker used PowerShell and hid evidence in fake Application logs
- **Lesson:** Attackers don't always use standard APIs; CHECK POWERSHELL LOGS FIRST

### Red Herrings Encountered
| Item | What It Looked Like | Reality |
|------|---------------------|---------|
| `54ck3r-r0b3rt.local` | Attacker username | DNS redirect entry |
| `$R_InternSecret.txt` | Event Horizon flag | Different challenge flag |
| Admin3 account | Suspicious creation | Normal VM setup |
| comrade404_bot | Attacker identity | Just the bot name |

---

## Remaining Uncertainties

### Unresolved Questions
1. **How did the attacker initially gain access?**
   - Setup.exe files in User2's Downloads are suspicious but not analyzed

2. **What was Admin2's leaked password?**
   - NTLM hash was found but not cracked
   - Location in User5's account not fully explored

3. **Full attack timeline**
   - We know key events but not complete sequence

4. **comrade404_bot purpose**
   - What information did User2 receive from the bot?
   - Was this the initial infection vector?

5. **Other persistence mechanisms**
   - We found OEMInformation, but are there others?
   - Scheduled tasks? Services? Startup items?

### Files Not Fully Analyzed
- User5's profile (contains Admin2's password leak)
- Setup_v*.exe files in User2's Downloads (possible malware)
- Application.evtx (contains the 1000 fake logs)
- Various Work_Doc_*.docx files across users

---

## Prioritized Next Steps

### High Priority
1. **Submit `KCTF{rec0v3r_Us3r4_h1dden_c0ntr4ct5}`** to next available challenge
2. **Analyze User5's profile** for Admin2 password leak
3. **Extract and analyze Setup.exe files** from User2's Downloads (possible malware)

### Medium Priority
4. **Crack Admin2's NTLM hash** if challenge requires password
5. **Map complete attack timeline** from all event sources
6. **Check for additional persistence** (scheduled tasks, services, Run keys)

### Low Priority
7. **Analyze all Work_Doc files** for hidden content
8. **Full browser forensics** on all user profiles
9. **Memory analysis** if RAM dump available

---

## Quick Reference

### Flags Summary
```
Event Horizon:     KCTF{robert_Establishes_Persistence}        [SOLVED - out of guesses]
Hidden Contracts:  KCTF{rec0v3r_Us3r4_h1dden_c0ntr4ct5}        [READY TO SUBMIT]
Echoes of 127:     WiFi: Intern-Guest-Wifi / Il0vesomeone1337  [SOLVED]
Void Echo:         User3 password: ksacademy3321               [SOLVED]
```

### Useful Commands
```bash
# List files in directory
fls -o 2048 Windowsk-disk001.vmdk <inode>

# Extract file content
icat -o 2048 Windowsk-disk001.vmdk <inode>

# Extract ADS content
icat -o 2048 Windowsk-disk001.vmdk <inode>:<ads_name>

# Search recursively
fls -o 2048 -r Windowsk-disk001.vmdk <inode> | grep -i "pattern"

# Parse Windows Event Log
python3 -c "
import Evtx.Evtx as evtx
with evtx.Evtx('file.evtx') as log:
    for record in log.records():
        print(record.xml())
"

# Search PowerShell logs for keywords
python3 -c "
import Evtx.Evtx as evtx
with evtx.Evtx('/tmp/ps_operational.evtx') as log:
    for record in log.records():
        xml = record.xml()
        if 'keyword' in xml.lower():
            print(xml)
"
```

### Key Inodes Cheat Sheet
```
Root:              Use path notation
Users:             130271-144-5
User2:             3670-144-5
User4:             34585-144-5
User4 Recycle:     287816
User4 Contacts:    287168-144-1
Security.evtx:     231294-128-4
PS Operational:    413481-128-4
Application.evtx:  231293-128-4
```

---

## Lessons Learned

1. **ALWAYS check PowerShell logs early** - Attackers love PowerShell and it logs everything
2. **Don't trust obvious-looking evidence** - `54ck3r-r0b3rt` was a deliberate red herring
3. **Fake events are a real technique** - Attackers can flood logs with noise
4. **Multiple challenges share artifacts** - One file may contain flags for different challenges
5. **Security.evtx isn't everything** - Application and PowerShell logs often have more useful data

---

*This is a living document. Update as analysis continues.*
*Last updated: 2026-01-20*
*Analyst: Claude Code*
