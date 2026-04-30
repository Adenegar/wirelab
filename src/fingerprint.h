#ifndef FINGERPRINT_H
#define FINGERPRINT_H

#include "../include/protocols.h"

/*
 * Passive OS fingerprinting from TCP SYN characteristics.
 * Returns a static string naming the likely OS, or NULL if unrecognized.
 *
 * Key signals used:
 *   TTL      — initial hop count (normalized to 64 / 128 / 255 boundary)
 *   Window   — initial TCP receive window advertised in the SYN
 *   DF bit   — "Don't Fragment" in the IP flags
 *   ECN bits — Explicit Congestion Notification (TCP_ECE | TCP_CWR in SYN)
 */
const char *fingerprint_os(const ip_hdr_t *ip, const tcp_hdr_t *tcp);

#endif /* FINGERPRINT_H */
