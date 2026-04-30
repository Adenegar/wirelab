#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <pcap.h>
#include "capture.h"
#include "detect.h"
#include "alert.h"

static pcap_t *g_handle = NULL;

static void on_sigint(int sig) {
    (void)sig;
    /* pcap_breakloop is async-signal-safe per POSIX */
    if (g_handle) pcap_breakloop(g_handle);
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "\n"
        "Capture options:\n"
        "  -i <iface>   interface to capture on (default: first non-loopback)\n"
        "  -r <pcap>    read from offline pcap file (replay mode)\n"
        "  -f <expr>    BPF filter  e.g. \"tcp port 80\" or \"host 1.2.3.4\"\n"
        "  -c <n>       stop after N packets  (default: 0 = run until Ctrl-C)\n"
        "  -s <bytes>   snapshot length       (default: 65535)\n"
        "  -v           verbose / extra output\n"
        "\n"
        "IDS options:\n"
        "  -R <rules>   Snort-style rules file for intrusion detection\n"
        "  -l <log>     append alerts to logfile (default: stdout only)\n"
        "\n"
        "General:\n"
        "  -h           show this help\n"
        "\n"
        "Examples:\n"
        "  sudo %s -i eth0\n"
        "  sudo %s -i eth0 -f \"tcp and port 443\" -c 100\n"
        "  sudo %s -i eth0 -R rules/local.rules -l alerts.log\n"
        "  %s -r capture.pcap -R rules/local.rules\n",
        prog, prog, prog, prog, prog);
}

int main(int argc, char *argv[]) {
    capture_config_t cfg = {
        .interface    = NULL,
        .filter       = NULL,
        .pcap_file    = NULL,
        .snaplen      = 65535,
        .promisc      = 1,
        .timeout_ms   = 1000,
        .packet_count = 0,
        .verbose      = 0,
    };

    const char *rules_file = NULL;
    const char *alert_log  = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "i:r:f:c:s:R:l:vh")) != -1) {
        switch (opt) {
            case 'i': cfg.interface    = optarg;        break;
            case 'r': cfg.pcap_file    = optarg;        break;
            case 'f': cfg.filter       = optarg;        break;
            case 'c': cfg.packet_count = atoi(optarg);  break;
            case 's': cfg.snaplen      = atoi(optarg);  break;
            case 'R': rules_file       = optarg;        break;
            case 'l': alert_log        = optarg;        break;
            case 'v': cfg.verbose      = 1;             break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 1;
        }
    }

    signal(SIGINT,  on_sigint);
    signal(SIGTERM, on_sigint);

    /* Initialise detection engine (handles rules_file==NULL gracefully) */
    if (detect_init(rules_file, alert_log) != 0)
        return 1;

    if (capture_init(&cfg, &g_handle) != 0) {
        detect_cleanup();
        return 1;
    }

    if (cfg.pcap_file) {
        printf("[*] Replaying %s", cfg.pcap_file);
    } else {
        printf("[*] Listening on %s", cfg.interface);
    }
    if (cfg.filter)       printf("  filter: \"%s\"", cfg.filter);
    if (cfg.packet_count) printf("  limit: %d pkts", cfg.packet_count);
    if (rules_file)       printf("  rules: %s", rules_file);
    printf("\n");
    printf("%-26s %-5s  %s\n", "Timestamp", "Len", "Summary");
    printf("%-26s %-5s  %s\n",
           "-------------------------", "-----",
           "-------------------------------------------------------");

    capture_loop(g_handle, cfg.packet_count);
    capture_cleanup(g_handle);

    detect_cleanup();

    if (rules_file) {
        printf("[*] %d alert(s) fired\n", alert_count());
    }

    return 0;
}
