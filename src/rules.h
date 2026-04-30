#ifndef RULES_H
#define RULES_H
#include <stdint.h>

#define RULE_MAX_MSG     256
#define RULE_MAX_CONTENT 512
#define RULE_MAX         512

typedef struct {
    char     msg[RULE_MAX_MSG];
    uint8_t  content[RULE_MAX_CONTENT];
    int      content_len;   /* 0 = no content constraint */
    int      nocase;
    uint8_t  proto;         /* 0=any, 6=TCP, 17=UDP, 1=ICMP */
    uint32_t src_ip;        /* network byte order; 0=any */
    uint32_t src_mask;      /* 0=any (match all) */
    uint32_t dst_ip;
    uint32_t dst_mask;
    uint16_t src_port;      /* host byte order; 0=any */
    uint16_t dst_port;
    uint32_t sid;
} rule_t;

int     rules_load(const char *path);
int     rules_count(void);
rule_t *rules_get(int idx);
void    rules_free(void);
#endif /* RULES_H */
