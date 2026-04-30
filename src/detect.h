#ifndef DETECT_H
#define DETECT_H
#include <stdint.h>
#include <sys/time.h>

int  detect_init(const char *rules_file, const char *alert_log);

/* IPs in network byte order (as they appear in the IP header).
   Ports in host byte order. payload may be NULL with payload_len == 0. */
void detect_packet(const struct timeval *ts,
                   uint8_t proto,
                   uint32_t src_ip, uint16_t src_port,
                   uint32_t dst_ip, uint16_t dst_port,
                   const uint8_t *payload, uint32_t payload_len);
void detect_cleanup(void);
#endif /* DETECT_H */
