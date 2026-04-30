#ifndef PARSERS_H
#define PARSERS_H

#include <stdint.h>
#include <pcap.h>

void parse_packet(const struct pcap_pkthdr *header, const uint8_t *data);

#endif /* PARSERS_H */
