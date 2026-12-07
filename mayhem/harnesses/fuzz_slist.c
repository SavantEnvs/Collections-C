/* Singly linked list: splice, sublist, sort, iterators. */
#include "fuzz_common.h"
#include "cc_slist.h"

static uint8_t g_mask;
static bool pred(const void *e) { return (((uintptr_t)e) ^ g_mask) & 1; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_SList *a, *b, *tmp;
    if (cc_slist_new(&a) != CC_OK)
        return 0;
    if (cc_slist_new(&b) != CC_OK) {
        cc_slist_destroy(a);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out, *o2;
        CC_SList *x = (op & 0x80) ? b : a;
        CC_SList *y = (x == a) ? b : a;
        switch (op % 28) {
        case 0: case 1: cc_slist_add(x, fz_val(&in)); break;
        case 2: cc_slist_add_first(x, fz_val(&in)); break;
        case 3: cc_slist_add_last(x, fz_val(&in)); break;
        case 4: { void *v = fz_val(&in); cc_slist_add_at(x, v, fz_u8(&in)); break; }
        case 5: if (cc_slist_size(x) < 1024) cc_slist_add_all(x, y); break;
        case 6: if (cc_slist_size(x) < 1024) cc_slist_add_all_at(x, y, fz_u8(&in)); break;
        case 7: cc_slist_splice(x, y); break;
        case 8: cc_slist_splice_at(x, y, fz_u8(&in)); break;
        case 9: cc_slist_remove(x, fz_val(&in), &out); break;
        case 10: cc_slist_remove_first(x, &out); break;
        case 11: cc_slist_remove_last(x, &out); break;
        case 12: cc_slist_remove_at(x, fz_u8(&in), &out); break;
        case 13: cc_slist_get_at(x, fz_u8(&in), &out); cc_slist_get_first(x, &out); cc_slist_get_last(x, &out); break;
        case 14: {
            size_t f = fz_u8(&in), t = fz_u8(&in);
            if (cc_slist_sublist(x, f, t, &tmp) == CC_OK) cc_slist_destroy(tmp);
            break;
        }
        case 15: if (cc_slist_copy_shallow(x, &tmp) == CC_OK) cc_slist_destroy(tmp); break;
        case 16: { void *v = fz_val(&in); cc_slist_replace_at(x, v, fz_u8(&in), &out); break; }
        case 17: { cc_slist_contains(x, fz_val(&in)); size_t i; cc_slist_index_of(x, fz_val(&in), &i); break; }
        case 18: { void **arr; if (cc_slist_to_array(x, &arr) == CC_OK) free(arr); break; }
        case 19: cc_slist_reverse(x); break;
        case 20: cc_slist_sort(x, fz_cmp_pp); break;
        case 21: cc_slist_reverse(y); break;
        case 22: g_mask = fz_u8(&in); cc_slist_filter_mut(x, pred); break;
        case 23: g_mask = fz_u8(&in); if (cc_slist_filter(x, pred, &tmp) == CC_OK) cc_slist_destroy(tmp); break;
        case 24: {
            CC_SListIter it;
            uint8_t m = fz_u8(&in);
            cc_slist_iter_init(&it, x);
            while (cc_slist_iter_next(&it, &out) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_slist_iter_remove(&it, &o2); break;
                case 2: if (cc_slist_size(x) < 1024) cc_slist_iter_add(&it, (void *)(uintptr_t)m); break;
                case 3: cc_slist_iter_replace(&it, (void *)(uintptr_t)m, &o2); break;
                }
            }
            break;
        }
        case 25: { cc_slist_contains_value(x, fz_val(&in), fz_cmp_int); break; }
        case 26: {
            CC_SListZipIter it;
            void *p1, *p2;
            uint8_t m = fz_u8(&in);
            cc_slist_zip_iter_init(&it, a, b);
            while (cc_slist_zip_iter_next(&it, &p1, &p2) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_slist_zip_iter_remove(&it, &out, &o2); break;
                case 2: if (cc_slist_size(a) < 1024) cc_slist_zip_iter_add(&it, p1, p2); break;
                case 3: cc_slist_zip_iter_replace(&it, p2, p1, &out, &o2); break;
                }
            }
            break;
        }
        case 27: if (fz_u8(&in) == 0) cc_slist_remove_all(x); break;
        }
    }
    cc_slist_destroy(a);
    cc_slist_destroy(b);
    return 0;
}
