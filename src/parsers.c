#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <time.h>
#include <sys/time.h>
#include "parsers.h"
#include "../include/protocols.h"
#include "fingerprint.h"
#include "detect.h"

/* Packet timestamp saved at entry of parse_packet, used by transport parsers */
static struct timeval g_pkt_ts;

/* ── helpers ──────────────────────────────────────────────────────────────── */

static void print_mac(const uint8_t *m) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void print_tcp_flags(uint8_t f) {
    putchar('[');
    if (f & TCP_SYN) fputs("SYN ", stdout);
    if (f & TCP_ACK) fputs("ACK ", stdout);
    if (f & TCP_FIN) fputs("FIN ", stdout);
    if (f & TCP_RST) fputs("RST ", stdout);
    if (f & TCP_PSH) fputs("PSH ", stdout);
    if (f & TCP_URG) fputs("URG ", stdout);
    if (f & TCP_ECE) fputs("ECE ", stdout);
    if (f & TCP_CWR) fputs("CWR ", stdout);
    putchar(']');
}

/* ── transport-layer parsers ──────────────────────────────────────────────── */

static void parse_tcp(const ip_hdr_t *ip,
                      const uint8_t  *seg,
                      uint32_t        seg_len) {
    if (seg_len < sizeof(tcp_hdr_t)) return;

    const tcp_hdr_t *tcp = (const tcp_hdr_t *)seg;
    char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->dst, dip, sizeof(dip));

    printf("  TCP  %s:%-5u -> %s:%-5u  ",
           sip, ntohs(tcp->src_port), dip, ntohs(tcp->dst_port));
    print_tcp_flags(tcp->flags);
    printf("  seq=%-10u  win=%u", ntohl(tcp->seq), ntohs(tcp->window));

    /* Passive OS fingerprinting only on SYN (no ACK) — initial handshake pkt */
    if ((tcp->flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
        const char *os = fingerprint_os(ip, tcp);
        if (os) printf("  [OS guess: %s]", os);
    }

    /* Compute payload size: total_len - IP header - TCP header */
    uint32_t ihl      = IP_IHL(ip) * 4;
    uint32_t tcp_hlen = TCP_DOFF(tcp) * 4;
    uint32_t ip_total = ntohs(ip->total_len);
    uint32_t payload_len = 0;
    const uint8_t *payload_ptr = NULL;
    if (ip_total > ihl + tcp_hlen) {
        payload_len = ip_total - ihl - tcp_hlen;
        /* payload starts at seg + tcp_hlen (within the segment we received) */
        if (seg_len >= tcp_hlen) {
            payload_ptr = seg + tcp_hlen;
            /* Clamp to what was actually captured */
            if (payload_len > seg_len - tcp_hlen)
                payload_len = seg_len - tcp_hlen;
        }
        printf("  payload=%u B", payload_len);
    }

    putchar('\n');

    detect_packet(&g_pkt_ts, IP_PROTO_TCP,
                  ip->src, ntohs(tcp->src_port),
                  ip->dst, ntohs(tcp->dst_port),
                  payload_ptr, payload_len);
}

static void parse_udp(const ip_hdr_t *ip,
                      const uint8_t  *seg,
                      uint32_t        seg_len) {
    if (seg_len < sizeof(udp_hdr_t)) return;

    const udp_hdr_t *udp = (const udp_hdr_t *)seg;
    char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->dst, dip, sizeof(dip));

    uint16_t udp_data_len = 0;
    const uint8_t *udp_payload = NULL;
    uint16_t udp_len = ntohs(udp->length);
    if (udp_len > (uint16_t)sizeof(udp_hdr_t)) {
        udp_data_len = udp_len - (uint16_t)sizeof(udp_hdr_t);
        if (seg_len > sizeof(udp_hdr_t)) {
            udp_payload = seg + sizeof(udp_hdr_t);
            uint32_t avail = seg_len - (uint32_t)sizeof(udp_hdr_t);
            if ((uint32_t)udp_data_len > avail)
                udp_data_len = (uint16_t)avail;
        }
    }

    printf("  UDP  %s:%-5u -> %s:%-5u  len=%u\n",
           sip, ntohs(udp->src_port),
           dip, ntohs(udp->dst_port),
           udp_data_len);

    detect_packet(&g_pkt_ts, IP_PROTO_UDP,
                  ip->src, ntohs(udp->src_port),
                  ip->dst, ntohs(udp->dst_port),
                  udp_payload, (uint32_t)udp_data_len);
}

static void parse_icmp(const ip_hdr_t *ip,
                       const uint8_t  *seg,
                       uint32_t        seg_len) {
    if (seg_len < sizeof(icmp_hdr_t)) return;

    const icmp_hdr_t *icmp = (const icmp_hdr_t *)seg;
    char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->dst, dip, sizeof(dip));

    const char *type_str;
    switch (icmp->type) {
        case ICMP_ECHO_REQUEST: type_str = "ECHO_REQUEST"; break;
        case ICMP_ECHO_REPLY:   type_str = "ECHO_REPLY";   break;
        default:                type_str = "OTHER";         break;
    }

    printf("  ICMP %s -> %s  type=%s(%u) code=%u id=%u seq=%u\n",
           sip, dip, type_str, icmp->type, icmp->code,
           ntohs(icmp->id), ntohs(icmp->seq));

    detect_packet(&g_pkt_ts, IP_PROTO_ICMP,
                  ip->src, 0,
                  ip->dst, 0,
                  NULL, 0);
}

/* ── network-layer parser ─────────────────────────────────────────────────── */

static void parse_ipv4(const uint8_t *payload, uint32_t len) {
    if (len < sizeof(ip_hdr_t)) return;

    const ip_hdr_t *ip = (const ip_hdr_t *)payload;

    if (IP_VER(ip) != 4) return;

    uint32_t ihl     = IP_IHL(ip) * 4;
    uint32_t ip_len  = ntohs(ip->total_len);

    /* Sanity: IHL must be at least 5 words (20 bytes); ip_len must fit */
    if (ihl < 20 || ip_len < ihl || ip_len > len) return;

    const uint8_t *transport     = payload + ihl;
    uint32_t       transport_len = ip_len  - ihl;

    switch (ip->proto) {
        case IP_PROTO_TCP:  parse_tcp (ip, transport, transport_len); break;
        case IP_PROTO_UDP:  parse_udp (ip, transport, transport_len); break;
        case IP_PROTO_ICMP: parse_icmp(ip, transport, transport_len); break;
        default:
            printf("  IP   proto=%u (unhandled)\n", ip->proto);
            break;
    }
}

/* ── entry point called by pcap ───────────────────────────────────────────── */

void parse_packet(const struct pcap_pkthdr *header, const uint8_t *data) {
    if (header->caplen < sizeof(eth_hdr_t)) return;

    /* Save packet timestamp for detection engine */
    g_pkt_ts = header->ts;

    /* Timestamp prefix */
    struct tm *t = localtime(&header->ts.tv_sec);
    char tsbuf[16];
    strftime(tsbuf, sizeof(tsbuf), "%H:%M:%S", t);
    printf("[%s.%06ld] %4u B", tsbuf, (long)header->ts.tv_usec, header->len);

    const eth_hdr_t *eth = (const eth_hdr_t *)data;
    uint16_t etype = ntohs(eth->type);

    switch (etype) {
        case ETHER_TYPE_IP:
            parse_ipv4(data + sizeof(eth_hdr_t),
                       header->caplen - (uint32_t)sizeof(eth_hdr_t));
            break;
        case ETHER_TYPE_ARP:
            printf("  ARP  ");
            print_mac(eth->src);
            printf(" -> ");
            print_mac(eth->dst);
            putchar('\n');
            break;
        case ETHER_TYPE_IPV6:
            printf("  IPv6 (not parsed)\n");
            break;
        default:
            printf("  ETH  ethertype=0x%04x\n", etype);
            break;
    }
}
