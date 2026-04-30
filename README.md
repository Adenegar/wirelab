# Security

Personal experiments in systems and network security, written in C.

---

## `sniffer` — Passive Network Analyzer

A libpcap-based packet sniffer that parses Ethernet, IPv4, TCP, UDP, and ICMP headers directly from raw bytes, with passive OS fingerprinting on inbound TCP SYN packets.

### Build

```bash
make
```

Requires `libpcap`. On macOS: `brew install libpcap`. On Linux: `sudo apt install libpcap-dev`.

### Usage

```bash
sudo ./sniffer -i en0                          # capture on interface
sudo ./sniffer -i en0 -f "tcp port 443"        # BPF filter
sudo ./sniffer -i en0 -c 100                   # stop after 100 packets
sudo ./sniffer -i en0 -f "icmp"               # ping traffic only
```

| Flag | Description |
|---|---|
| `-i <iface>` | Interface to capture on (default: auto-detect) |
| `-f <expr>` | BPF filter expression |
| `-c <n>` | Stop after N packets |
| `-s <bytes>` | Snapshot length (default: 65535) |

### Sample output

```
[14:32:01.482910]   74 B  TCP  192.168.1.5:54321 -> 142.250.80.46:443  [SYN ]  seq=0  win=65535  [OS guess: macOS 12+]
[14:32:01.521043]   74 B  TCP  142.250.80.46:443 -> 192.168.1.5:54321  [SYN ACK ]  seq=0  win=65535
[14:32:01.521198]   66 B  TCP  192.168.1.5:54321 -> 142.250.80.46:443  [ACK ]  seq=1  win=65535
[14:32:02.001847]   98 B  ICMP 192.168.1.5 -> 8.8.8.8  type=ECHO_REQUEST(8) code=0 id=1 seq=4
```

### How OS fingerprinting works

On a TCP SYN packet (the first packet in every connection), the kernel exposes three signals that vary by OS:

- **TTL** — initial hop count, normalized to the nearest boundary (64 → Linux/macOS, 128 → Windows)
- **Window size** — initial receive buffer advertised by the sender
- **DF bit** — whether the IP "Don't Fragment" flag is set

These are matched against a static table. No packets are sent — this is entirely passive.

### BPF filter syntax

BPF (Berkeley Packet Filter) expressions run in the kernel before packets reach the program. Same syntax as `tcpdump` and Wireshark:

```
tcp                      # all TCP
host 1.2.3.4             # to or from an IP
src host 1.2.3.4         # from a specific IP
port 443                 # src or dst port
tcp and port 80          # combine with and / or / not
not arp                  # exclude a protocol
```
