# Reconnaissance - Writeup

**Category:** Forensics / Network Analysis
**Points:** 470
**Author:** TareqAhamed (0xt4req)

## The Challenge

We're playing the role of a forensic analyst investigating suspicious network activity at "Knight Blog", an e-learning company. The IT team hands us a packet capture file and tells us their IDS (Intrusion Detection System) flagged some sketchy scanning activity. Our job? Figure out how many ports the attacker found open on the target system.

## What's Going On Here?

When attackers want to break into a system, they usually start by figuring out what's running on it. They do this through **port scanning** - basically knocking on every door to see which ones open. Tools like Nmap make this super easy.

The most common type of scan is a **SYN scan** (also called a "half-open" scan). Here's how it works:

1. Attacker sends a SYN packet (a "hello, wanna connect?") to a port
2. If the port is **open**, the target responds with SYN-ACK ("sure, let's talk!")
3. If the port is **closed**, the target sends back RST ("nope, go away")

So to find open ports, we just need to look for SYN-ACK responses from the target.

## Solving It

First, I extracted the pcap file from the zip:

```bash
unzip pcap1.zip
```

Then I used `tshark` (the command-line version of Wireshark) to find the scan. I looked for which IP was sending a ton of SYN packets to another:

```bash
tshark -r pcap1.pcapng -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | \
  awk '{print $1" -> "$2}' | sort | uniq -c | sort -rn | head -5
```

Output:
```
65558 192.168.1.104 -> 192.168.1.102
    7 192.168.1.110 -> 192.168.1.102
    ...
```

65,558 SYN packets from one IP to another? That's definitely a port scan.

- **Attacker:** 192.168.1.104
- **Target:** 192.168.1.102

Now let's see which ports responded with SYN-ACK (meaning they're open):

```bash
tshark -r pcap1.pcapng \
  -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==192.168.1.102 && ip.dst==192.168.1.104" \
  -T fields -e tcp.srcport | sort -n | uniq
```

Output:
```
22
80
```

Two ports responded as open:
- **Port 22** - SSH (remote login)
- **Port 80** - HTTP (web server)

## Flag

**`KCTF{2}`**

## Key Takeaways

- Port scans are usually the first step in an attack - reconnaissance before the real action
- SYN-ACK responses = open ports
- When you see thousands of connection attempts from one IP to another hitting different ports, that's a scan
- Having SSH (22) and HTTP (80) open gives attackers potential entry points to explore further
