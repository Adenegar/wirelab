#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include "capture.h"
#include "parsers.h"

/* pcap callback — signature required by pcap_loop */
static void on_packet(u_char *user,
                      const struct pcap_pkthdr *header,
                      const u_char *data) {
    (void)user;
    parse_packet(header, data);
}

int capture_init(capture_config_t *cfg, pcap_t **out) {
    char errbuf[PCAP_ERRBUF_SIZE];

    if (cfg->pcap_file) {
        /* Offline mode: read from saved pcap file */
        *out = pcap_open_offline(cfg->pcap_file, errbuf);
        if (!*out) {
            fprintf(stderr, "[-] pcap_open_offline(%s): %s\n",
                    cfg->pcap_file, errbuf);
            return -1;
        }
        /* Check link layer — offline pcaps from tcpdump are typically Ethernet */
        if (pcap_datalink(*out) != DLT_EN10MB) {
            fprintf(stderr, "[-] %s does not contain Ethernet frames\n",
                    cfg->pcap_file);
            pcap_close(*out);
            *out = NULL;
            return -1;
        }
    } else {
        /* Live capture mode */

        /* Auto-select first non-loopback device when no interface given */
        if (!cfg->interface) {
            pcap_if_t *devs;
            if (pcap_findalldevs(&devs, errbuf) == -1 || !devs) {
                fprintf(stderr, "[-] pcap_findalldevs: %s\n", errbuf);
                return -1;
            }
            /* pcap_findalldevs puts loopback last on most platforms;
               pick the first entry and copy the name so we can free the list. */
            static char iface_buf[64];
            strncpy(iface_buf, devs->name, sizeof(iface_buf) - 1);
            pcap_freealldevs(devs);
            cfg->interface = iface_buf;
        }

        *out = pcap_open_live(cfg->interface, cfg->snaplen,
                              cfg->promisc, cfg->timeout_ms, errbuf);
        if (!*out) {
            fprintf(stderr, "[-] pcap_open_live(%s): %s\n",
                    cfg->interface, errbuf);
            return -1;
        }

        /* Enforce Ethernet — this tool doesn't handle other link layers */
        if (pcap_datalink(*out) != DLT_EN10MB) {
            fprintf(stderr, "[-] %s is not an Ethernet interface\n",
                    cfg->interface);
            pcap_close(*out);
            *out = NULL;
            return -1;
        }
    }

    /* Compile and install BPF filter if one was provided */
    if (cfg->filter) {
        struct bpf_program fp;
        bpf_u_int32 net = 0, mask = 0;

        /* Best-effort: failure just means we use net=0/mask=0 */
        if (cfg->interface)
            pcap_lookupnet(cfg->interface, &net, &mask, errbuf);

        if (pcap_compile(*out, &fp, cfg->filter, 1, mask) == -1) {
            fprintf(stderr, "[-] Bad BPF filter \"%s\": %s\n",
                    cfg->filter, pcap_geterr(*out));
            pcap_close(*out);
            *out = NULL;
            return -1;
        }
        if (pcap_setfilter(*out, &fp) == -1) {
            fprintf(stderr, "[-] pcap_setfilter: %s\n", pcap_geterr(*out));
            pcap_freecode(&fp);
            pcap_close(*out);
            *out = NULL;
            return -1;
        }
        pcap_freecode(&fp);
    }

    return 0;
}

void capture_loop(pcap_t *handle, int count) {
    /* count=0 means loop until SIGINT sets pcap_breakloop */
    pcap_loop(handle, count, on_packet, NULL);

    struct pcap_stat st;
    if (pcap_stats(handle, &st) == 0) {
        printf("\n[*] %u captured  %u dropped by kernel  %u dropped by iface\n",
               st.ps_recv, st.ps_drop, st.ps_ifdrop);
    }
}

void capture_cleanup(pcap_t *handle) {
    if (handle) pcap_close(handle);
}
