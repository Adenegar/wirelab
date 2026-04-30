# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project overview

Personal security engineering experiments in C. Currently contains a passive network packet analyzer with OS fingerprinting. Future additions will cover intrusion detection, binary analysis, exploit development, and vulnerability scanning.

## Build

```bash
make          # builds ./sniffer
make clean
make run      # sudo ./sniffer (requires libpcap)
make run-icmp # capture only ICMP
make run-tcp  # capture only TCP
```

Requires `libpcap-dev` (Linux) or Xcode command-line tools + `brew install libpcap` (macOS).

## Architecture

```
include/protocols.h     — packed structs for Ethernet / IPv4 / TCP / UDP / ICMP
src/main.c              — CLI arg parsing, signal handling, entry point
src/capture.{c,h}       — libpcap lifecycle (init, loop, cleanup)
src/parsers.{c,h}       — walks the packet from Ethernet → IP → transport
src/fingerprint.{c,h}   — passive OS fingerprinting from TCP SYN fields
```

**Data flow:** `pcap_loop` calls `on_packet` → `parse_packet` → `parse_ipv4` → `parse_tcp/udp/icmp`. Each layer casts the raw `uint8_t *` pointer to its protocol struct using the packed typedefs in `protocols.h`. No copying — the structs are overlaid directly on the pcap buffer.

**OS fingerprinting** matches three signals on inbound SYN packets: normalized TTL (rounded up to 64/128/255), advertised TCP window size, and the DF bit. Lookup runs in `fingerprint.c` against a static table; partial match falls back to TTL+DF only.

## Coding conventions

- All protocol header structs use `__attribute__((packed))` to prevent padding — mandatory when casting raw bytes.
- Network-order fields must be converted with `ntohs`/`ntohl` before arithmetic.
- The `IP_IHL` and `TCP_DOFF` macros extract 4-bit fields that encode lengths in 32-bit words; always multiply by 4 for byte offsets.
- Bounds-check every layer before dereferencing: compare `caplen` against the struct size, then against the length fields inside the struct.
