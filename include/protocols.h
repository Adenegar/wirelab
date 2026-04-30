#ifndef PROTOCOLS_H
#define PROTOCOLS_H

#include <stdint.h>

/* ── Ethernet ─────────────────────────────────────────────────────────────── */
#define ETHER_ADDR_LEN  6
#define ETHER_TYPE_IP   0x0800
#define ETHER_TYPE_ARP  0x0806
#define ETHER_TYPE_IPV6 0x86DD

typedef struct {
    uint8_t  dst[ETHER_ADDR_LEN];
    uint8_t  src[ETHER_ADDR_LEN];
    uint16_t type;
} __attribute__((packed)) eth_hdr_t;

/* ── IPv4 ─────────────────────────────────────────────────────────────────── */
#define IP_PROTO_ICMP 1
#define IP_PROTO_TCP  6
#define IP_PROTO_UDP  17

typedef struct {
    uint8_t  ver_ihl;       /* version (high 4) | IHL in 32-bit words (low 4) */
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;    /* DF/MF flags (high 3) | fragment offset (low 13) */
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t checksum;
    uint32_t src;
    uint32_t dst;
} __attribute__((packed)) ip_hdr_t;

#define IP_VER(ip)  ((ip)->ver_ihl >> 4)
#define IP_IHL(ip)  ((ip)->ver_ihl & 0x0F)
/* DF bit lives at bit 14 of the network-order flags_frag field */
#define IP_DF(ip)   (ntohs((ip)->flags_frag) & 0x4000)
#define IP_MF(ip)   (ntohs((ip)->flags_frag) & 0x2000)

/* ── TCP ──────────────────────────────────────────────────────────────────── */
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_off;      /* data offset in 32-bit words (high 4) | reserved */
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
} __attribute__((packed)) tcp_hdr_t;

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20
#define TCP_ECE 0x40
#define TCP_CWR 0x80

#define TCP_DOFF(tcp) ((tcp)->data_off >> 4)

/* ── UDP ──────────────────────────────────────────────────────────────────── */
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed)) udp_hdr_t;

/* ── ICMP ─────────────────────────────────────────────────────────────────── */
typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} __attribute__((packed)) icmp_hdr_t;

#define ICMP_ECHO_REPLY   0
#define ICMP_ECHO_REQUEST 8

#endif /* PROTOCOLS_H */
