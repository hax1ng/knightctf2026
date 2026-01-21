# Event Horizon - KnightCTF 2026 Writeup

**Category:** Forensics
**Points:** 500
**Flag:** `KCTF{robert_Establishes_Persistence}`

---

## Challenge Description

We're given a Windows VM disk image (`Windowsk-disk001.vmdk`) and told that an attacker compromised the system. The attacker supposedly:
- Changed a user's name to their own
- Established persistence on the system
- Left traces in another user's account

Our job? Find the attacker's username and figure out how they established persistence.

---

## Initial Recon

First things first - let's mount and explore the disk image using Sleuth Kit tools:

```bash
mmls Windowsk-disk001.vmdk
```

This shows us the NTFS partition starts at offset 2048. Now we can poke around:

```bash
fls -o 2048 Windowsk-disk001.vmdk
```

The disk has a standard Windows structure with multiple user accounts: User1-5, Admin2, Admin3, and vboxuser.

---

## The Wild Goose Chase

Here's where things got interesting (and frustrating). We found several red herrings:

### Red Herring #1: The Hosts File
Found a suspicious domain `54ck3r-r0b3rt.local` hidden in the hosts file. Looks like "hacker robert" right? **Nope, wrong answer.**

### Red Herring #2: User4's Recycle Bin
Discovered deleted files in User4's Recycle Bin (SID 1006):
- `InternSecret.txt` - contained hex-encoded partial flag
- A deleted docx with hints about "contacts"

The hex `4B4354467B726563307633725F55733372345F` decoded to `KCTF{rec0v3r_Us3r4_` - but this was actually a flag for a **different challenge** that unlocks after solving this one!

### Red Herring #3: Admin3
We spent time investigating Admin3 since they were created suspiciously close to User4's profile creation. The Security event logs showed vboxuser created Admin3... but that was just normal system setup.

---

## The Breakthrough: PowerShell Logs

After exhausting the obvious places (Security.evtx, SAM registry, browser history), we finally checked the **PowerShell Operational logs**.

```bash
# Extract the PowerShell log
icat -o 2048 Windowsk-disk001.vmdk 413481-128-4 > ps_operational.evtx
```

Parsing through it with python-evtx revealed a sneaky script:

```powershell
# --- THE SECRET LOG ---
if ($i -eq $robertIndex) {
    $message = "user3 logged in and changed the username with robert"
}
```

**BOOM.** The attacker's name is **robert**.

---

## Understanding the Attack

The attacker was clever. They:

1. **Renamed User3's account to "robert"** - making it their "own name"
2. **Generated 1000 fake Application event logs** using a PowerShell script
3. **Buried the real evidence** at a random index among the noise
4. **Established persistence** via the OEMInformation registry key

The fake logs all looked identical:
- Event ID: 1001
- Type: Information
- Message: "[random_user] logged in successfully."

But hidden at a random index (between 100-900) was the real message revealing the username change to "robert".

### The Persistence Mechanism

We also found evidence of persistence in the Windows Registry:

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation\SupportURL
```

Value: `http://update-window-service.com/auth?token=_Establishes_Persistence`

This is a classic persistence technique - the attacker modified OEM info to point to their C2 server.

---

## Building the Flag

Combining what we found:
- **Attacker username:** robert
- **Persistence token:** _Establishes_Persistence

**Flag:** `KCTF{robert_Establishes_Persistence}`

---

## Key Takeaways

1. **Don't trust the obvious** - The "54ck3r-r0b3rt" in hosts file was a deliberate red herring
2. **Check PowerShell logs** - Attackers often use PowerShell, and it logs script blocks by default
3. **Fake events are a thing** - Attackers can flood logs with noise to hide their tracks
4. **Multiple flags exist** - The hex-encoded flag in User4's Recycle Bin was for a follow-up challenge

---

## Tools Used

- **Sleuth Kit** (fls, icat, mmls) - Disk image forensics
- **python-evtx** - Windows Event Log parsing
- **sqlite3** - Browser history analysis
- **strings/xxd** - Binary analysis

---

## The Frustrating Part

We actually found this flag... but only after using up all our guess attempts on wrong answers. The lesson? **Always check PowerShell logs early in Windows forensics challenges.** Attackers love PowerShell.

---

*Writeup by someone who learned the hard way that "robert" was hiding in plain sight the whole time.*
