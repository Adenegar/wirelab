#!/usr/bin/env python3
"""
Generate a synthetic pcap file with a few crafted Ethernet/IPv4/TCP packets
so we can verify the IDS rule engine end-to-end without a network.

Writes to /tmp/test.pcap.
"""
import struct
import socket
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/test.pcap"

# ── pcap global header (libpcap, little-endian, microsecond timestamps) ──
PCAP_GLOBAL = struct.pack(
    "<IHHIIII",
    0xA1B2C3D4,  # magic
    2, 4,        # version 2.4
    0,           # thiszone
    0,           # sigfigs
    65535,       # snaplen
    1,           # DLT_EN10MB
)

def ip_checksum(data: bytes) -> int:
    s = 0
    if len(data) % 2:
        data += b"\x00"
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def make_packet(src_ip, dst_ip, src_port, dst_port, payload, proto="tcp"):
    eth = (b"\x00\x11\x22\x33\x44\x55"
           b"\xaa\xbb\xcc\xdd\xee\xff"
           b"\x08\x00")  # ethertype IPv4

    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)

    if proto == "tcp":
        # TCP header (20 bytes, no options): seq=0, ack=0, doff=5, flags=PSH|ACK, win=8192
        tcp = struct.pack(
            "!HHIIBBHHH",
            src_port, dst_port,
            0, 0,
            5 << 4,        # data offset = 5 words
            0x18,          # PSH | ACK
            8192,
            0, 0,
        ) + payload
        ip_proto = 6
        l4 = tcp
    else:  # udp
        udp = struct.pack(
            "!HHHH",
            src_port, dst_port,
            8 + len(payload),
            0,
        ) + payload
        ip_proto = 17
        l4 = udp

    total_len = 20 + len(l4)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,           # version 4, IHL 5
        0,              # tos
        total_len,
        0x1234,         # id
        0x4000,         # DF set
        64,             # TTL
        ip_proto,
        0,              # checksum placeholder
        src_b, dst_b,
    )
    cksum = ip_checksum(ip)
    ip = ip[:10] + struct.pack("!H", cksum) + ip[12:]

    return eth + ip + l4

def write_pcap_record(f, packet, ts_sec, ts_usec):
    f.write(struct.pack("<IIII", ts_sec, ts_usec, len(packet), len(packet)))
    f.write(packet)

# Test packets exercising several rules
packets = [
    # HTTP GET on port 80 → sids 1001 (GET) + 1003 (Host:)
    make_packet("10.0.0.5", "93.184.216.34", 50000, 80,
                b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),

    # SSH on port 22 → sid 2001 (port-only rule)
    make_packet("10.0.0.5", "10.0.0.99", 50001, 22,
                b"SSH-2.0-OpenSSH_8.9\r\n"),

    # DNS query on UDP 53 → sid 3001 (port-only)
    make_packet("10.0.0.5", "8.8.8.8", 50002, 53,
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", proto="udp"),

    # SQL injection (case-insensitive) → sid 4004
    make_packet("10.0.0.5", "203.0.113.10", 50003, 8080,
                b"GET /login?u=admin' or '1'='1 HTTP/1.0\r\n\r\n"),

    # Directory traversal → sid 4005
    make_packet("10.0.0.5", "203.0.113.10", 50004, 8080,
                b"GET /static/../../etc/passwd HTTP/1.0\r\n\r\n"),

    # NOP sled hex → sid 4001
    make_packet("10.0.0.5", "203.0.113.10", 50005, 9999,
                b"\x90\x90\x90\x90\x90\x90\xeb\x1f"),

    # /bin/sh nocase → sid 4002
    make_packet("10.0.0.5", "203.0.113.10", 50006, 9999,
                b"exploit/BIN/SH/something"),
]

with open(OUT, "wb") as f:
    f.write(PCAP_GLOBAL)
    for i, p in enumerate(packets):
        write_pcap_record(f, p, 1700000000 + i, 0)

print(f"[+] Wrote {len(packets)} packets to {OUT}")
