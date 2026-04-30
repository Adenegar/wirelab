#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aho_corasick.h"

/* ── internal node structure ──────────────────────────────────────────────── */

typedef struct {
    int next[256];   /* goto transitions; -1 = no transition */
    int fail;        /* failure link */
    int *outputs;    /* rule IDs matched at this state */
    int  output_cnt;
    int  output_cap;
} ac_node_t;

struct ac {
    ac_node_t *nodes;
    int        cnt;
    int        cap;
    int        built;
};

/* ── node allocation ──────────────────────────────────────────────────────── */

/* Returns index of new node, or -1 on allocation failure */
static int ac_alloc_node(ac_t *ac) {
    if (ac->cnt >= ac->cap) {
        int newcap = ac->cap * 2;
        ac_node_t *tmp = realloc(ac->nodes, (size_t)newcap * sizeof(ac_node_t));
        if (!tmp) return -1;
        ac->nodes = tmp;
        ac->cap   = newcap;
    }
    int idx = ac->cnt++;
    ac_node_t *n = &ac->nodes[idx];
    memset(n->next, -1, sizeof(n->next));
    n->fail       = 0;
    n->outputs    = NULL;
    n->output_cnt = 0;
    n->output_cap = 0;
    return idx;
}

/* Append rule_id to node's output list (deduplicate) */
static int ac_node_add_output(ac_t *ac, int node_idx, int rule_id) {
    ac_node_t *n = &ac->nodes[node_idx];
    /* Dedup check */
    for (int i = 0; i < n->output_cnt; i++) {
        if (n->outputs[i] == rule_id) return 0;
    }
    if (n->output_cnt >= n->output_cap) {
        int newcap = n->output_cap == 0 ? 4 : n->output_cap * 2;
        int *tmp   = realloc(n->outputs, (size_t)newcap * sizeof(int));
        if (!tmp) return -1;
        n->outputs    = tmp;
        n->output_cap = newcap;
    }
    n->outputs[n->output_cnt++] = rule_id;
    return 0;
}

/* ── public API ───────────────────────────────────────────────────────────── */

ac_t *ac_create(void) {
    ac_t *ac = malloc(sizeof(ac_t));
    if (!ac) return NULL;
    ac->cap   = 64;
    ac->cnt   = 0;
    ac->built = 0;
    ac->nodes = malloc((size_t)ac->cap * sizeof(ac_node_t));
    if (!ac->nodes) { free(ac); return NULL; }
    /* Allocate root node (index 0) */
    if (ac_alloc_node(ac) != 0) {
        /* alloc_node should return 0 for first allocation */
        free(ac->nodes);
        free(ac);
        return NULL;
    }
    return ac;
}

void ac_destroy(ac_t *ac) {
    if (!ac) return;
    for (int i = 0; i < ac->cnt; i++) {
        free(ac->nodes[i].outputs);
    }
    free(ac->nodes);
    free(ac);
}

int ac_add_pattern(ac_t *ac, const uint8_t *pat, int pat_len, int rule_id) {
    if (!ac || !pat || pat_len <= 0) return -1;
    ac->built = 0;  /* mark as needing rebuild */

    int cur = 0;
    for (int i = 0; i < pat_len; i++) {
        unsigned char c = pat[i];
        if (ac->nodes[cur].next[c] == -1) {
            int new_node = ac_alloc_node(ac);
            if (new_node < 0) return -1;
            /* ac_alloc_node may have reallocated nodes; re-derive cur's pointer
               is unnecessary since we only use the index */
            ac->nodes[cur].next[c] = new_node;
        }
        cur = ac->nodes[cur].next[c];
    }
    return ac_node_add_output(ac, cur, rule_id);
}

void ac_build(ac_t *ac) {
    if (!ac || ac->cnt == 0) return;

    /* BFS queue — at most ac->cnt states */
    int *queue = malloc((size_t)ac->cnt * sizeof(int));
    if (!queue) return;
    int head = 0, tail = 0;

    /* Initialise root's children */
    for (int c = 0; c < 256; c++) {
        int s = ac->nodes[0].next[c];
        if (s == -1) {
            /* No transition from root: loop back to root */
            ac->nodes[0].next[c] = 0;
        } else {
            ac->nodes[s].fail = 0;
            queue[tail++] = s;
        }
    }

    while (head < tail) {
        int r = queue[head++];
        for (int c = 0; c < 256; c++) {
            int s = ac->nodes[r].next[c];
            if (s == -1) {
                /* No transition: follow fail link */
                ac->nodes[r].next[c] = ac->nodes[ac->nodes[r].fail].next[c];
            } else {
                /* Set failure link */
                ac->nodes[s].fail = ac->nodes[ac->nodes[r].fail].next[c];
                /* Propagate outputs from fail state into s */
                int fs = ac->nodes[s].fail;
                for (int j = 0; j < ac->nodes[fs].output_cnt; j++) {
                    ac_node_add_output(ac, s, ac->nodes[fs].outputs[j]);
                }
                queue[tail++] = s;
            }
        }
    }

    free(queue);
    ac->built = 1;
}

void ac_search(const ac_t *ac, const uint8_t *text, size_t text_len,
               ac_match_cb cb, void *user) {
    if (!ac || !ac->built || !text || text_len == 0 || !cb) return;

    int state = 0;
    for (size_t i = 0; i < text_len; i++) {
        unsigned char c = text[i];
        state = ac->nodes[state].next[c];
        /* Fire callbacks for all outputs at this state */
        for (int j = 0; j < ac->nodes[state].output_cnt; j++) {
            cb(ac->nodes[state].outputs[j], i, user);
        }
    }
}
