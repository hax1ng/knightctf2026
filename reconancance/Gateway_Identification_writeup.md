# Gateway Identification - Writeup

**Category:** Forensics / Network Analysis
**Points:** 495
**Author:** TareqAhamed (0xt4req)

## The Challenge

Continuing our investigation at Knight Blog, we need to figure out what brand/vendor made the router (default gateway) on the network. Why does this matter? Different router vendors have different vulnerabilities. If the attacker knew what router was being used, they might have exploited a known bug specific to that brand.

## What's a Default Gateway?

Think of the default gateway as the "exit door" of your local network. When your computer wants to talk to something on the internet, it sends the traffic to the gateway (usually your router), which then forwards it out to the world. On most home/office networks, the gateway has an IP address ending in `.1` - like `192.168.1.1`.

## How Do We Identify the Vendor?

Every network device has a **MAC address** - a unique hardware identifier. The first half of a MAC address (called the OUI - Organizationally Unique Identifier) tells you who manufactured the device. It's like a serial number prefix that's registered to each company.

For example:
- `00:00:0C` = Cisco
- `88:BD:09` = Netis Technology
- `08:00:27` = Oracle VirtualBox

So our plan: find the gateway's MAC address, then look up who owns that OUI.

## Solving It

I looked at ARP (Address Resolution Protocol) traffic in the pcap. ARP is how devices figure out "what MAC address belongs to this IP?" - perfect for finding our gateway.

```bash
tshark -r pcap1.pcapng -Y "arp && arp.src.proto_ipv4 == 192.168.1.1" \
  -T fields -e arp.src.hw_mac -e arp.src.proto_ipv4 | sort | uniq
```

Output:
```
88:bd:09:38:d7:a0    192.168.1.1
```

Got it! The gateway at `192.168.1.1` has MAC address `88:bd:09:38:d7:a0`.

Now let's look up the OUI `88:BD:09`:

```bash
grep -i "88BD09" /usr/share/nmap/nmap-mac-prefixes
```

Output:
```
88BD09 Netis Technology
```

The router is made by **Netis Technology** - a Chinese company that makes budget routers and networking gear. They've actually had some pretty serious vulnerabilities in the past, including hardcoded backdoor passwords in some models. Knowing this could definitely help an attacker plan their next move.

## Flag

**`KCTF{Netis}`**

## Key Takeaways

- MAC addresses reveal device manufacturers through their OUI prefix
- ARP traffic in packet captures is great for mapping IPs to MAC addresses
- Identifying network equipment helps attackers (and defenders!) understand potential vulnerabilities
- Tools like Wireshark's manufacturer database or online OUI lookups make vendor identification easy
- Budget/lesser-known router brands sometimes have more security issues than enterprise gear
