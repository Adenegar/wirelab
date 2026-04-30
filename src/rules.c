#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "rules.h"
#include "../include/protocols.h"

/* ── static storage ───────────────────────────────────────────────────────── */

static rule_t g_rules[RULE_MAX];
static int    g_rule_cnt = 0;

/* ── helpers ──────────────────────────────────────────────────────────────── */

/* Parse an IP token: "any", "x.x.x.x", or "x.x.x.x/n"
   Stores result in network byte order.                    */
static void parse_ip(const char *tok, uint32_t *ip, uint32_t *mask) {
    *ip   = 0;
    *mask = 0;
    if (!tok || strcmp(tok, "any") == 0) return;

    char buf[64];
    strncpy(buf, tok, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        int prefix = atoi(slash + 1);
        if (prefix < 0)  prefix = 0;
        if (prefix > 32) prefix = 32;
        /* Build mask: prefix bits set, in host order, then convert */
        uint32_t hmask = prefix == 0 ? 0u : (~0u << (32 - prefix));
        *mask = htonl(hmask);
    } else {
        /* Exact /32 */
        *mask = htonl(0xFFFFFFFFu);
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) == 1) {
        *ip = addr.s_addr;  /* already network byte order */
    } else {
        *ip   = 0;
        *mask = 0;
    }
}

/* Parse a port token: "any" → 0, else decimal integer in host byte order */
static uint16_t parse_port(const char *tok) {
    if (!tok || strcmp(tok, "any") == 0) return 0;
    int p = atoi(tok);
    if (p < 0 || p > 65535) return 0;
    return (uint16_t)p;
}

/* Parse a content value which may be:
     "literal string"         — ASCII bytes
     "|hex bytes|"            — raw hex
     "mixed |hex| literal"   — mixed
   Writes decoded bytes to out, sets *len. Returns 0 on success. */
static int parse_content(const char *val, uint8_t *out, int *len) {
    *len = 0;
    if (!val) return -1;

    const char *p = val;
    int n = 0;

    while (*p && n < RULE_MAX_CONTENT - 1) {
        if (*p == '|') {
            /* Hex sequence */
            p++;
            while (*p && *p != '|') {
                /* Skip spaces */
                while (*p == ' ') p++;
                if (*p == '|') break;
                /* Read two hex digits */
                if (!isxdigit((unsigned char)p[0])) { p++; continue; }
                if (!isxdigit((unsigned char)p[1])) { p++; continue; }
                char hex[3] = { p[0], p[1], '\0' };
                out[n++] = (uint8_t)strtol(hex, NULL, 16);
                p += 2;
                if (n >= RULE_MAX_CONTENT - 1) break;
            }
            if (*p == '|') p++;
        } else {
            out[n++] = (uint8_t)*p;
            p++;
        }
    }
    *len = n;
    return 0;
}

/* Parse the options block (everything inside the outermost parentheses).
   Updates rule r in place. */
static void parse_options(const char *opts, rule_t *r) {
    /* Work on a mutable copy */
    char buf[4096];
    strncpy(buf, opts, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *p = buf;
    while (*p) {
        /* Skip leading whitespace/semicolons */
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (!*p) break;

        /* Find keyword end (colon or semicolon) */
        char *kw_start = p;
        while (*p && *p != ':' && *p != ';') p++;
        if (!*p) break;

        /* Null-terminate keyword */
        char sep = *p;
        *p = '\0';
        char kw[64];
        strncpy(kw, kw_start, sizeof(kw) - 1);
        kw[sizeof(kw) - 1] = '\0';
        /* Trim trailing spaces from keyword */
        {
            int kl = (int)strlen(kw);
            while (kl > 0 && kw[kl-1] == ' ') kw[--kl] = '\0';
        }
        p++;  /* skip the separator */

        if (sep == ';') {
            /* Flag option (no value): nocase */
            if (strcmp(kw, "nocase") == 0) {
                r->nocase = 1;
            }
            continue;
        }

        /* sep == ':' — read value (may be quoted or bare, ends at ';') */
        /* Skip leading spaces */
        while (*p == ' ' || *p == '\t') p++;

        char val[RULE_MAX_CONTENT * 2];
        int vi = 0;

        if (*p == '"') {
            /* Quoted value: scan for closing quote (handle no escape) */
            p++;  /* skip opening quote */
            while (*p && !(*p == '"' && *(p+1) != '"')) {
                if (vi < (int)sizeof(val) - 1) val[vi++] = *p;
                p++;
            }
            val[vi] = '\0';
            if (*p == '"') p++;  /* skip closing quote */
            /* Advance past trailing ';' */
            while (*p == ' ' || *p == '\t') p++;
            if (*p == ';') p++;
        } else {
            /* Bare value: read until ';' */
            while (*p && *p != ';') {
                if (vi < (int)sizeof(val) - 1) val[vi++] = *p;
                p++;
            }
            /* Trim trailing space */
            while (vi > 0 && (val[vi-1] == ' ' || val[vi-1] == '\t')) vi--;
            val[vi] = '\0';
            if (*p == ';') p++;
        }

        if (strcmp(kw, "msg") == 0) {
            strncpy(r->msg, val, RULE_MAX_MSG - 1);
            r->msg[RULE_MAX_MSG - 1] = '\0';
        } else if (strcmp(kw, "content") == 0) {
            parse_content(val, r->content, &r->content_len);
        } else if (strcmp(kw, "sid") == 0) {
            r->sid = (uint32_t)atol(val);
        } else if (strcmp(kw, "nocase") == 0) {
            r->nocase = 1;
        }
    }
}

/* Parse a single rule line. Returns 0 on success, -1 on failure. */
static int parse_rule(const char *line) {
    if (g_rule_cnt >= RULE_MAX) return -1;

    /* Work on a mutable copy */
    char buf[4096];
    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    /* Find the opening '(' that separates header from options */
    char *paren = strchr(buf, '(');
    if (!paren) return -1;

    /* Split: header is buf..(paren-1), options is paren+1..closing ')' */
    *paren = '\0';
    char *opts_start = paren + 1;

    /* Find closing ')' in opts (search from the end) */
    char *opts_end = strrchr(opts_start, ')');
    if (opts_end) *opts_end = '\0';

    /* Parse the 7 header tokens: action proto src_ip src_port dir dst_ip dst_port */
    /* Use a copy of the header portion for strtok */
    char hdr[1024];
    strncpy(hdr, buf, sizeof(hdr) - 1);
    hdr[sizeof(hdr) - 1] = '\0';

    char *tok;
    char *saveptr = NULL;

    /* action (e.g. "alert") — we accept any action keyword */
    tok = strtok_r(hdr, " \t", &saveptr);
    if (!tok) return -1;
    /* We only implement "alert" for now; skip other actions */
    if (strcmp(tok, "alert") != 0) return -1;

    /* proto */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;

    rule_t r;
    memset(&r, 0, sizeof(r));

    if (strcmp(tok, "tcp") == 0)       r.proto = IP_PROTO_TCP;
    else if (strcmp(tok, "udp") == 0)  r.proto = IP_PROTO_UDP;
    else if (strcmp(tok, "icmp") == 0) r.proto = IP_PROTO_ICMP;
    else                               r.proto = 0;  /* "ip" or "any" */

    /* src_ip */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;
    parse_ip(tok, &r.src_ip, &r.src_mask);

    /* src_port */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;
    r.src_port = parse_port(tok);

    /* direction: -> or <> (we ignore direction for simplicity) */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;

    /* dst_ip */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;
    parse_ip(tok, &r.dst_ip, &r.dst_mask);

    /* dst_port */
    tok = strtok_r(NULL, " \t", &saveptr);
    if (!tok) return -1;
    r.dst_port = parse_port(tok);

    /* Parse options */
    parse_options(opts_start, &r);

    g_rules[g_rule_cnt++] = r;
    return 0;
}

/* ── public API ───────────────────────────────────────────────────────────── */

int rules_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "[-] Cannot open rules file: %s\n", path);
        return -1;
    }

    g_rule_cnt = 0;
    char line[4096];
    int loaded = 0;

    while (fgets(line, sizeof(line), f)) {
        /* Strip trailing newline */
        size_t l = strlen(line);
        while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = '\0';

        /* Skip blank lines and comments */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;

        if (parse_rule(p) == 0) loaded++;
    }

    fclose(f);
    printf("[*] Loaded %d rule(s) from %s\n", loaded, path);
    return 0;
}

int rules_count(void) {
    return g_rule_cnt;
}

rule_t *rules_get(int idx) {
    if (idx < 0 || idx >= g_rule_cnt) return NULL;
    return &g_rules[idx];
}

void rules_free(void) {
    g_rule_cnt = 0;
}
