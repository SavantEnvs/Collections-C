/* Array of inline fixed-size records (cc_array_sized), element size from the input. */
#include "fuzz_common.h"
#include "cc_array_sized.h"

#define MAXE 16
static size_t g_esz;
static uint8_t g_mask;
static int cmp_rec(const void *a, const void *b) { return memcmp(a, b, g_esz); }
static bool pred(const uint8_t *e) { return (e[0] ^ g_mask) & 1; }

static void rec(FuzzIn *in, uint8_t *e)
{
    for (size_t j = 0; j < g_esz; j++)
        e[j] = fz_u8(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    g_esz = 1 + (fz_u8(&in) % MAXE);
    CC_ArraySizedConf conf;
    cc_array_sized_conf_init(&conf);
    conf.capacity = 1 + (fz_u8(&in) & 15);
    float ef = fz_exp(&in);
    if (ef > 0)
        conf.exp_factor = ef;
    /* Known upstream bug: with exp_factor < 2 a capacity-1 array (fresh, or after
     * trim_capacity / subarray) truncates capacity*exp_factor back to 1, so
     * expand_capacity jumps to CC_MAX_ELEMENTS and requests a ~2^64-byte buffer
     * (cc_array_sized.c:812). Nearly every input would hit it; use factors >= 2
     * so fuzzing gets past it. */
    if (conf.exp_factor < 2.0f)
        conf.exp_factor = 2.0f;
    CC_ArraySized *a, *b, *tmp;
    if (cc_array_sized_new_conf(g_esz, &conf, &a) != CC_OK)
        return 0;
    if (cc_array_sized_new_conf(g_esz, &conf, &b) != CC_OK) {
        cc_array_sized_destroy(a);
        return 0;
    }
    uint8_t e[MAXE], o[MAXE], o2[MAXE];
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        uint8_t *p, *p2;
        CC_ArraySized *x = (op & 0x80) ? b : a;
        switch (op % 22) {
        case 0: case 1: rec(&in, e); cc_array_sized_add(x, e); break;
        case 2: rec(&in, e); cc_array_sized_add_at(x, e, fz_u8(&in)); break;
        case 3: rec(&in, e); cc_array_sized_replace_at(x, e, fz_u8(&in), o); break;
        case 4: { size_t i = fz_u8(&in); cc_array_sized_swap_at(x, i, fz_u8(&in)); break; }
        case 5: rec(&in, e); cc_array_sized_remove(x, e); break;
        case 6: cc_array_sized_remove_at(x, fz_u8(&in), o); break;
        case 7: cc_array_sized_remove_last(x, o); break;
        case 8:
            cc_array_sized_get_at(x, fz_u8(&in), o);
            cc_array_sized_get_last(x, o);
            /* Known upstream bug: peek checks index > size instead of >= size
             * (cc_array_sized.c:405), so index == size returns a pointer past the
             * last element. Read through it only for a stored element; the library
             * never dereferences it itself, so a read here would only file the
             * off-by-one against this harness frame. */
            {
                size_t i = fz_u8(&in);
                if (cc_array_sized_peek(x, i, &p) == CC_OK && i < cc_array_sized_size(x))
                    memcpy(o, p, g_esz);
            }
            break;
        case 9: {
            size_t f = fz_u8(&in), t = fz_u8(&in);
            if (cc_array_sized_subarray(x, f, t, &tmp) == CC_OK) cc_array_sized_destroy(tmp);
            break;
        }
        case 10: if (cc_array_sized_copy(x, &tmp) == CC_OK) cc_array_sized_destroy(tmp); break;
        case 11: cc_array_sized_reverse(x, o); break;
        /* Known upstream bug: trim_capacity on an empty array callocs 0 bytes and then
         * copies one element into it (cc_array_sized.c:688). Only trim non-empty arrays. */
        case 12: if (cc_array_sized_size(x) > 0) cc_array_sized_trim_capacity(x); break;
        case 13: { size_t i; rec(&in, e); cc_array_sized_contains(x, e); cc_array_sized_index_of(x, e, &i); break; }
        case 14: cc_array_sized_sort(x, cmp_rec); break;
        case 15: g_mask = fz_u8(&in); cc_array_sized_filter_mut(x, pred); break;
        case 16: g_mask = fz_u8(&in); if (cc_array_sized_filter(x, pred, &tmp) == CC_OK) cc_array_sized_destroy(tmp); break;
        case 17: {
            CC_ArraySizedIter it;
            uint8_t m = fz_u8(&in);
            rec(&in, e);
            cc_array_sized_iter_init(&it, x);
            while (cc_array_sized_iter_next(&it, &p) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_array_sized_iter_remove(&it, o); break;
                case 2: if (cc_array_sized_size(x) < 1024) cc_array_sized_iter_add(&it, e); break;
                case 3: cc_array_sized_iter_replace(&it, e, o); break;
                }
            }
            break;
        }
        case 18: {
            CC_ArraySizedZipIter it;
            uint8_t m = fz_u8(&in);
            rec(&in, e);
            cc_array_sized_zip_iter_init(&it, a, b);
            while (cc_array_sized_zip_iter_next(&it, &p, &p2) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_array_sized_zip_iter_remove(&it, o, o2); break;
                case 2: if (cc_array_sized_size(a) < 1024) cc_array_sized_zip_iter_add(&it, e, e); break;
                case 3: cc_array_sized_zip_iter_replace(&it, e, e, o, o2); break;
                }
            }
            break;
        }
        case 19: if (fz_u8(&in) == 0) cc_array_sized_remove_all(x); break;
        case 20: cc_array_sized_size(x); cc_array_sized_capacity(x); break;
        case 21: {
            CC_ArraySized *r;
            /* default-configured array (cc_array_sized_new_reserved is declared but not
             * implemented upstream) */
            if (cc_array_sized_new(g_esz, &r) == CC_OK) {
                uint8_t k = fz_u8(&in) & 31;
                rec(&in, e);
                while (k--)
                    cc_array_sized_add(r, e);
                cc_array_sized_reverse(r, o);
                cc_array_sized_destroy(r);
            }
            break;
        }
        }
    }
    cc_array_sized_destroy(a);
    cc_array_sized_destroy(b);
    return 0;
}
