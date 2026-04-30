#ifndef AHO_CORASICK_H
#define AHO_CORASICK_H

#include <stdint.h>
#include <stddef.h>

typedef void (*ac_match_cb)(int rule_id, size_t end_pos, void *user);
typedef struct ac ac_t;

ac_t *ac_create(void);
void  ac_destroy(ac_t *ac);
int   ac_add_pattern(ac_t *ac, const uint8_t *pat, int pat_len, int rule_id);
void  ac_build(ac_t *ac);
void  ac_search(const ac_t *ac, const uint8_t *text, size_t text_len,
                ac_match_cb cb, void *user);

#endif /* AHO_CORASICK_H */
