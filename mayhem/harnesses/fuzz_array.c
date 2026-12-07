/* Dynamic array (and the stack built on it): index-driven ops, iterators. */
#include "fuzz_common.h"
#include "cc_array.h"
#include "cc_stack.h"

static uint8_t g_mask;
static bool pred(const void *e) { return (((uintptr_t)e) ^ g_mask) & 1; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_ArrayConf conf;
    cc_array_conf_init(&conf);
    conf.capacity = 1 + (fz_u8(&in) & 15);
    float e = fz_exp(&in);
    if (e > 0)
        conf.exp_factor = e;
    /* Known upstream bug: with exp_factor < 2 a capacity-1 array (fresh, or after
     * trim_capacity / subarray) truncates capacity*exp_factor back to 1, so
     * expand_capacity jumps to CC_MAX_ELEMENTS and requests a ~2^64-byte buffer.
     * Nearly every input would hit it; use factors >= 2 so fuzzing gets past it. */
    if (conf.exp_factor < 2.0f)
        conf.exp_factor = 2.0f;
    CC_Array *a, *b;
    CC_Stack *st;
    if (cc_array_new_conf(&conf, &a) != CC_OK)
        return 0;
    if (cc_array_new_conf(&conf, &b) != CC_OK) {
        cc_array_destroy(a);
        return 0;
    }
    if (cc_stack_new(&st) != CC_OK) {
        cc_array_destroy(a);
        cc_array_destroy(b);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out, *o2;
        CC_Array *x = (op & 0x80) ? b : a;
        CC_Array *tmp;
        switch (op % 24) {
        case 0: case 1: cc_array_add(x, fz_val(&in)); break;
        case 2: { void *v = fz_val(&in); cc_array_add_at(x, v, fz_u8(&in)); break; }
        case 3: { void *v = fz_val(&in); cc_array_replace_at(x, v, fz_u8(&in), &out); break; }
        case 4: { size_t i = fz_u8(&in); cc_array_swap_at(x, i, fz_u8(&in)); break; }
        case 5: cc_array_remove(x, fz_val(&in), &out); break;
        case 6: cc_array_remove_at(x, fz_u8(&in), &out); break;
        case 7: cc_array_remove_last(x, &out); break;
        case 8: cc_array_get_at(x, fz_u8(&in), &out); cc_array_get_last(x, &out); break;
        case 9: {
            size_t f = fz_u8(&in), t = fz_u8(&in);
            if (cc_array_subarray(x, f, t, &tmp) == CC_OK) cc_array_destroy(tmp);
            break;
        }
        case 10: if (cc_array_copy_shallow(x, &tmp) == CC_OK) cc_array_destroy(tmp); break;
        case 11: cc_array_reverse(x); break;
        /* Known upstream bug: trim_capacity on an empty array callocs 0 bytes and then
         * copies one element into it (cc_array.c:719). Only trim non-empty arrays. */
        case 12: if (cc_array_size(x) > 0) cc_array_trim_capacity(x); break;
        case 13: { size_t i; cc_array_contains(x, fz_val(&in)); cc_array_index_of(x, fz_val(&in), &i); break; }
        case 14: cc_array_sort(x, fz_cmp_pp); break;
        case 15: g_mask = fz_u8(&in); cc_array_filter_mut(x, pred); break;
        case 16: g_mask = fz_u8(&in); if (cc_array_filter(x, pred, &tmp) == CC_OK) cc_array_destroy(tmp); break;
        case 17: {
            CC_ArrayIter it;
            uint8_t m = fz_u8(&in);
            cc_array_iter_init(&it, x);
            while (cc_array_iter_next(&it, &out) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_array_iter_remove(&it, &o2); break;
                case 2: if (cc_array_size(x) < 1024) cc_array_iter_add(&it, (void *)(uintptr_t)m); break;
                case 3: cc_array_iter_replace(&it, (void *)(uintptr_t)m, &o2); break;
                }
            }
            break;
        }
        case 18: {
            CC_ArrayZipIter it;
            void *p1, *p2;
            uint8_t m = fz_u8(&in);
            cc_array_zip_iter_init(&it, a, b);
            while (cc_array_zip_iter_next(&it, &p1, &p2) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_array_zip_iter_remove(&it, &out, &o2); break;
                case 2: if (cc_array_size(a) < 1024) cc_array_zip_iter_add(&it, p1, p2); break;
                case 3: cc_array_zip_iter_replace(&it, p2, p1, &out, &o2); break;
                }
            }
            break;
        }
        case 19: if (fz_u8(&in) == 0) cc_array_remove_all(x); break;
        case 20: cc_stack_push(st, fz_val(&in)); break;
        case 21: cc_stack_pop(st, &out); cc_stack_peek(st, &out); break;
        case 22: {
            CC_StackIter it;
            cc_stack_iter_init(&it, st);
            while (cc_stack_iter_next(&it, &out) == CC_OK)
                cc_stack_iter_replace(&it, (void *)((uintptr_t)out + 1), &o2);
            break;
        }
        case 23: g_mask = fz_u8(&in); cc_stack_filter_mut(st, pred); break;
        }
    }
    cc_array_destroy(a);
    cc_array_destroy(b);
    cc_stack_destroy(st);
    return 0;
}
