#include <stddef.h>
#include <arpa/inet.h>
#include "fingerprint.h"

typedef struct {
    const char *os;
    uint8_t     ttl;
    uint16_t    window;
    int         df;
    int         ecn;
} fp_entry_t;

/*
 * Abbreviated fingerprint database. Real-world tools (p0f, nmap) use thousands
 * of entries; this teaches the matching technique with representative samples.
 *
 * Sources: p0f v3 fingerprint database, nmap-os-db.
 */
static const fp_entry_t DB[] = {
    /* OS                   TTL   Window  DF  ECN */
    { "Linux 5.x",           64,  29200,   1,  1 },
    { "Linux 5.x",           64,  65535,   1,  1 },
    { "Linux 4.x",           64,  29200,   1,  0 },
    { "Linux 4.x",           64,  65535,   1,  0 },
    { "Windows 10/11",      128,  65535,   1,  0 },
    { "Windows 10/11",      128,   8192,   1,  0 },
    { "Windows Server 2019",128,  65535,   1,  1 },
    { "macOS 12+",           64,  65535,   1,  1 },
    { "macOS 10.x",          64,  65535,   1,  0 },
    { "FreeBSD 13.x",        64,  65535,   1,  0 },
    { "OpenBSD 7.x",         64,  16384,   1,  0 },
    { NULL, 0, 0, 0, 0 }
};

/* Packets in flight reduce TTL; round up to nearest OS-typical boundary. */
static uint8_t normalize_ttl(uint8_t ttl) {
    if (ttl <= 64)  return 64;
    if (ttl <= 128) return 128;
    return 255;
}

const char *fingerprint_os(const ip_hdr_t *ip, const tcp_hdr_t *tcp) {
    uint8_t  ttl    = normalize_ttl(ip->ttl);
    uint16_t window = ntohs(tcp->window);
    int      df     = IP_DF(ip) ? 1 : 0;
    int      ecn    = (tcp->flags & (TCP_ECE | TCP_CWR)) ? 1 : 0;

    /* Full match: TTL + window + DF + ECN */
    for (int i = 0; DB[i].os; i++) {
        if (DB[i].ttl == ttl && DB[i].window == window &&
            DB[i].df == df   && DB[i].ecn == ecn)
            return DB[i].os;
    }

    /* Partial match: TTL + DF (window can vary per kernel tuning) */
    for (int i = 0; DB[i].os; i++) {
        if (DB[i].ttl == ttl && DB[i].df == df)
            return DB[i].os;
    }

    return NULL;
}
