#ifndef ALERT_H
#define ALERT_H
#include <stdint.h>
#include <sys/time.h>
#include "rules.h"

void alert_init(const char *logfile);
void alert_fire(const rule_t *r, const struct timeval *ts,
                uint8_t proto,
                uint32_t src_ip, uint16_t src_port,
                uint32_t dst_ip, uint16_t dst_port);
void alert_close(void);
int  alert_count(void);
#endif /* ALERT_H */
