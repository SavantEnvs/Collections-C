/* Doubly linked list: splice, sublist, sort, forward and descending iterators. */
#include "fuzz_common.h"
#include "cc_list.h"

static uint8_t g_mask;
static bool pred(const void *e) { return (((uintptr_t)e) ^ g_mask) & 1; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_List *a, *b, *tmp;
    if (cc_list_new(&a) != CC_OK)
        return 0;
    if (cc_list_new(&b) != CC_OK) {
        cc_list_destroy(a);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out, *o2;
        CC_List *x = (op & 0x80) ? b : a;
        CC_List *y = (x == a) ? b : a;
        switch (op % 28) {
        case 0: case 1: cc_list_add(x, fz_val(&in)); break;
        case 2: cc_list_add_first(x, fz_val(&in)); break;
        case 3: cc_list_add_last(x, fz_val(&in)); break;
        case 4: { void *v = fz_val(&in); cc_list_add_at(x, v, fz_u8(&in)); break; }
        case 5: if (cc_list_size(x) < 1024) cc_list_add_all(x, y); break;
        case 6: if (cc_list_size(x) < 1024) cc_list_add_all_at(x, y, fz_u8(&in)); break;
        case 7: cc_list_splice(x, y); break;
        case 8: cc_list_splice_at(x, y, fz_u8(&in)); break;
        case 9: cc_list_remove(x, fz_val(&in), &out); break;
        case 10: cc_list_remove_first(x, &out); break;
        case 11: cc_list_remove_last(x, &out); break;
        case 12: cc_list_remove_at(x, fz_u8(&in), &out); break;
        case 13: cc_list_get_at(x, fz_u8(&in), &out); cc_list_get_first(x, &out); cc_list_get_last(x, &out); break;
        case 14: {
            size_t f = fz_u8(&in), t = fz_u8(&in);
            if (cc_list_sublist(x, f, t, &tmp) == CC_OK) cc_list_destroy(tmp);
            break;
        }
        case 15: if (cc_list_copy_shallow(x, &tmp) == CC_OK) cc_list_destroy(tmp); break;
        case 16: { void *v = fz_val(&in); cc_list_replace_at(x, v, fz_u8(&in), &out); break; }
        case 17: { cc_list_contains(x, fz_val(&in)); size_t i; cc_list_index_of(x, fz_val(&in), fz_cmp_int, &i); break; }
        case 18: { void **arr; if (cc_list_to_array(x, &arr) == CC_OK) free(arr); break; }
        case 19: cc_list_reverse(x); break;
        case 20: cc_list_sort(x, fz_cmp_pp); break;
        case 21: cc_list_sort_in_place(x, fz_cmp_int) /* passes the elements themselves, unlike cc_list_sort */; break;
        case 22: g_mask = fz_u8(&in); cc_list_filter_mut(x, pred); break;
        case 23: g_mask = fz_u8(&in); if (cc_list_filter(x, pred, &tmp) == CC_OK) cc_list_destroy(tmp); break;
        case 24: {
            CC_ListIter it;
            uint8_t m = fz_u8(&in);
            cc_list_iter_init(&it, x);
            while (cc_list_iter_next(&it, &out) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_list_iter_remove(&it, &o2); break;
                case 2: if (cc_list_size(x) < 1024) cc_list_iter_add(&it, (void *)(uintptr_t)m); break;
                case 3: cc_list_iter_replace(&it, (void *)(uintptr_t)m, &o2); break;
                }
            }
            break;
        }
        case 25: { CC_ListIter it; uint8_t m = fz_u8(&in); cc_list_diter_init(&it, x); while (cc_list_diter_next(&it, &out) == CC_OK) { m = (uint8_t)(m * 5 + 1); switch (m & 3) { case 1: cc_list_diter_remove(&it, &o2); break; case 2: if (cc_list_size(x) < 1024) cc_list_diter_add(&it, (void *)(uintptr_t)m); break; case 3: cc_list_diter_replace(&it, (void *)(uintptr_t)m, &o2); break; } } break; }
        case 26: {
            CC_ListZipIter it;
            void *p1, *p2;
            uint8_t m = fz_u8(&in);
            cc_list_zip_iter_init(&it, a, b);
            while (cc_list_zip_iter_next(&it, &p1, &p2) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_list_zip_iter_remove(&it, &out, &o2); break;
                case 2: if (cc_list_size(a) < 1024) cc_list_zip_iter_add(&it, p1, p2); break;
                case 3: cc_list_zip_iter_replace(&it, p2, p1, &out, &o2); break;
                }
            }
            break;
        }
        case 27: if (fz_u8(&in) == 0) cc_list_remove_all(x); break;
        }
    }
    cc_list_destroy(a);
    cc_list_destroy(b);
    return 0;
}
