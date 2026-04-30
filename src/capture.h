#ifndef CAPTURE_H
#define CAPTURE_H

#include <pcap.h>

typedef struct {
    const char *interface;  /* NULL → auto-detect first non-loopback device */
    const char *filter;     /* BPF filter string, NULL → capture everything  */
    const char *pcap_file;  /* NULL = live capture; non-NULL = offline file  */
    int snaplen;
    int promisc;
    int timeout_ms;
    int packet_count;       /* 0 = loop forever                              */
    int verbose;
} capture_config_t;

int  capture_init(capture_config_t *cfg, pcap_t **out);
void capture_loop(pcap_t *handle, int count);
void capture_cleanup(pcap_t *handle);

#endif /* CAPTURE_H */
