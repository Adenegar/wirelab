#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "detect.h"
#include "rules.h"
#include "alert.h"
#include "aho_corasick.h"

/* ── module state ─────────────────────────────────────────────────────────── */

static ac_t *g_cs_ac = NULL;   /* case-sensitive automaton */
static ac_t *g_ci_ac = NULL;   /* case-insensitive (lowercased patterns) automaton */

/* Rules with no content constraint (matched on IP/port only) */
static int g_no_content_rules[RULE_MAX];
static int g_no_content_cnt = 0;

/* Per-packet match flags; index == rule index in g_rules[] */
static int g_matched[RULE_MAX];

static int g_rules_loaded = 0;

/* ── match callback ───────────────────────────────────────────────────────── */

static void on_match(int rule_id, size_t end_pos, void *user) {
    (void)end_pos;
    (void)user;
    if (rule_id >= 0 && rule_id < RULE_MAX) {
        g_matched[rule_id] = 1;
    }
}

/* ── IP/port matching ─────────────────────────────────────────────────────── */

/* Returns 1 if the packet fields satisfy rule constraints */
static int ip_port_match(const rule_t *r,
                         uint8_t proto,
                         uint32_t src_ip, uint16_t src_port,
                         uint32_t dst_ip, uint16_t dst_port) {
    /* Protocol check: 0 = any */
    if (r->proto != 0 && r->proto != proto) return 0;

    /* Source IP check (network byte order, mask=0 means any) */
    if (r->src_mask != 0) {
        if ((src_ip & r->src_mask) != (r->src_ip & r->src_mask)) return 0;
    }

    /* Destination IP check */
    if (r->dst_mask != 0) {
        if ((dst_ip & r->dst_mask) != (r->dst_ip & r->dst_mask)) return 0;
    }

    /* Source port check: 0 = any */
    if (r->src_port != 0 && r->src_port != src_port) return 0;

    /* Destination port check: 0 = any */
    if (r->dst_port != 0 && r->dst_port != dst_port) return 0;

    return 1;
}

/* ── public API ───────────────────────────────────────────────────────────── */

int detect_init(const char *rules_file, const char *alert_log) {
    g_rules_loaded    = 0;
    g_no_content_cnt  = 0;
    memset(g_matched, 0, sizeof(g_matched));

    /* Load rules (optional) */
    if (rules_file) {
        if (rules_load(rules_file) == 0) {
            g_rules_loaded = 1;
        }
    }

    alert_init(alert_log);

    /* Build automata */
    g_cs_ac = ac_create();
    g_ci_ac = ac_create();
    if (!g_cs_ac || !g_ci_ac) {
        fprintf(stderr, "[-] Failed to create Aho-Corasick automata\n");
        return -1;
    }

    int n = rules_count();
    for (int i = 0; i < n; i++) {
        rule_t *r = rules_get(i);
        if (!r) continue;

        if (r->content_len == 0) {
            /* No content — match on IP/port only */
            if (g_no_content_cnt < RULE_MAX) {
                g_no_content_rules[g_no_content_cnt++] = i;
            }
        } else if (r->nocase) {
            /* Lowercase the pattern before inserting */
            uint8_t lc_pat[RULE_MAX_CONTENT];
            for (int j = 0; j < r->content_len; j++) {
                lc_pat[j] = (uint8_t)tolower((unsigned char)r->content[j]);
            }
            ac_add_pattern(g_ci_ac, lc_pat, r->content_len, i);
        } else {
            ac_add_pattern(g_cs_ac, r->content, r->content_len, i);
        }
    }

    ac_build(g_cs_ac);
    ac_build(g_ci_ac);

    return 0;
}

void detect_packet(const struct timeval *ts,
                   uint8_t proto,
                   uint32_t src_ip, uint16_t src_port,
                   uint32_t dst_ip, uint16_t dst_port,
                   const uint8_t *payload, uint32_t payload_len) {
    /* If no rules were loaded, do nothing */
    if (!g_rules_loaded) return;

    /* Reset per-packet match flags */
    memset(g_matched, 0, sizeof(g_matched));

    /* Run pattern matching on payload */
    if (payload && payload_len > 0) {
        /* Case-sensitive search */
        ac_search(g_cs_ac, payload, payload_len, on_match, NULL);

        /* Case-insensitive search: lowercase a copy of the payload */
        uint8_t *lc_payload = malloc(payload_len);
        if (lc_payload) {
            for (uint32_t i = 0; i < payload_len; i++) {
                lc_payload[i] = (uint8_t)tolower((unsigned char)payload[i]);
            }
            ac_search(g_ci_ac, lc_payload, payload_len, on_match, NULL);
            free(lc_payload);
        }
    }

    /* Fire alerts for no-content rules matching on IP/port */
    for (int i = 0; i < g_no_content_cnt; i++) {
        int ri = g_no_content_rules[i];
        rule_t *r = rules_get(ri);
        if (!r) continue;
        if (ip_port_match(r, proto, src_ip, src_port, dst_ip, dst_port)) {
            alert_fire(r, ts, proto, src_ip, src_port, dst_ip, dst_port);
        }
    }

    /* Fire alerts for content rules where pattern matched AND IP/port matches */
    int n = rules_count();
    for (int i = 0; i < n; i++) {
        rule_t *r = rules_get(i);
        if (!r) continue;
        if (r->content_len == 0) continue;  /* handled above */
        if (g_matched[i] &&
            ip_port_match(r, proto, src_ip, src_port, dst_ip, dst_port)) {
            alert_fire(r, ts, proto, src_ip, src_port, dst_ip, dst_port);
        }
    }
}

void detect_cleanup(void) {
    if (g_cs_ac) { ac_destroy(g_cs_ac); g_cs_ac = NULL; }
    if (g_ci_ac) { ac_destroy(g_ci_ac); g_ci_ac = NULL; }
    alert_close();
    rules_free();
    g_rules_loaded   = 0;
    g_no_content_cnt = 0;
}
