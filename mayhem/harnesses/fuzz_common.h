/* Shared helpers for the Collections-C op-sequence harnesses: the input is a
 * stream of bytes, read from the front, that picks operations, indices and
 * values for calls into the public cc_* API. Reading past the end yields 0. */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_MAX_OPS 4096

typedef struct {
    const uint8_t *d;
    size_t n, i;
} FuzzIn;

static inline int fz_more(FuzzIn *in) { return in->i < in->n; }
static inline uint8_t fz_u8(FuzzIn *in) { return in->i < in->n ? in->d[in->i++] : 0; }
static inline uint16_t fz_u16(FuzzIn *in) { uint16_t a = fz_u8(in); return (uint16_t)(a | (fz_u8(in) << 8)); }

/* Element values are small integers stored as pointers (never dereferenced). */
static inline void *fz_val(FuzzIn *in) { return (void *)(intptr_t)fz_u8(in); }

static inline int fz_cmp_int(const void *a, const void *b)
{
    intptr_t x = (intptr_t)a, y = (intptr_t)b;
    return (x > y) - (x < y);
}

/* Comparator for sort functions, which pass pointers to the stored void*. */
static inline int fz_cmp_pp(const void *a, const void *b)
{
    return fz_cmp_int(*(void *const *)a, *(void *const *)b);
}

/* Small expansion factors so resize paths run; 0 keeps the library default. */
static inline float fz_exp(FuzzIn *in)
{
    static const float f[4] = {0.0f, 1.5f, 2.0f, 3.0f};
    return f[fz_u8(in) & 3];
}

/* Keys owned by the harness: carved out of the input, NUL-terminated, kept
 * alive until the container is destroyed, then freed. */
typedef struct {
    char **k;
    size_t n, cap;
} KeyPool;

static inline char *kp_take(KeyPool *kp, FuzzIn *in)
{
    size_t len = fz_u8(in) & 15;
    if (kp->n == kp->cap) {
        size_t nc = kp->cap ? kp->cap * 2 : 64;
        char **nk = realloc(kp->k, nc * sizeof(char *));
        if (!nk)
            return NULL;
        kp->k = nk;
        kp->cap = nc;
    }
    char *s = malloc(len + 1);
    if (!s)
        return NULL;
    for (size_t j = 0; j < len; j++)
        s[j] = (char)fz_u8(in);
    s[len] = 0;
    kp->k[kp->n++] = s;
    return s;
}

/* An existing key (so get/remove hit), or a fresh one. */
static inline char *kp_pick(KeyPool *kp, FuzzIn *in)
{
    uint8_t b = fz_u8(in);
    if (kp->n && (b & 1))
        return kp->k[(b >> 1) % kp->n];
    return kp_take(kp, in);
}

static inline void kp_free(KeyPool *kp)
{
    for (size_t j = 0; j < kp->n; j++)
        free(kp->k[j]);
    free(kp->k);
}
#endif
