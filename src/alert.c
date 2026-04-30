#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <time.h>
#include "alert.h"

static FILE *g_logfile     = NULL;
static int   g_alert_count = 0;

void alert_init(const char *logfile) {
    g_alert_count = 0;
    if (logfile) {
        g_logfile = fopen(logfile, "a");
        if (!g_logfile) {
            fprintf(stderr, "[-] Cannot open alert log: %s\n", logfile);
        }
    }
}

void alert_fire(const rule_t *r, const struct timeval *ts,
                uint8_t proto,
                uint32_t src_ip, uint16_t src_port,
                uint32_t dst_ip, uint16_t dst_port) {
    g_alert_count++;

    /* Format timestamp */
    char tsbuf[32];
    struct tm *tm_info = localtime(&ts->tv_sec);
    strftime(tsbuf, sizeof(tsbuf), "%H:%M:%S", tm_info);

    /* Protocol name */
    const char *proto_name;
    switch (proto) {
        case 6:  proto_name = "TCP";  break;
        case 17: proto_name = "UDP";  break;
        case 1:  proto_name = "ICMP"; break;
        default: proto_name = "IP";   break;
    }

    /* Convert IPs to dotted-quad (IPs are stored in network byte order) */
    char sip[INET_ADDRSTRLEN];
    char dip[INET_ADDRSTRLEN];
    struct in_addr sa, da;
    sa.s_addr = src_ip;
    da.s_addr = dst_ip;
    inet_ntop(AF_INET, &sa, sip, sizeof(sip));
    inet_ntop(AF_INET, &da, dip, sizeof(dip));

    /* Print to stdout */
    printf("[ALERT] %s.%06ld  sid:%-6u  \"%s\"  %s %s:%u -> %s:%u\n",
           tsbuf, (long)ts->tv_usec,
           r->sid, r->msg,
           proto_name,
           sip, (unsigned)src_port,
           dip, (unsigned)dst_port);

    /* Mirror to logfile if open */
    if (g_logfile) {
        fprintf(g_logfile,
                "[ALERT] %s.%06ld  sid:%-6u  \"%s\"  %s %s:%u -> %s:%u\n",
                tsbuf, (long)ts->tv_usec,
                r->sid, r->msg,
                proto_name,
                sip, (unsigned)src_port,
                dip, (unsigned)dst_port);
        fflush(g_logfile);
    }
}

void alert_close(void) {
    if (g_logfile) {
        fclose(g_logfile);
        g_logfile = NULL;
    }
}

int alert_count(void) {
    return g_alert_count;
}
