/* Red-black tree table and tree set with integer keys. */
#include "fuzz_common.h"
#include "cc_treetable.h"
#include "cc_treeset.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_TreeTable *t;
    CC_TreeSet *s;
    if (cc_treetable_new(fz_cmp_int, &t) != CC_OK)
        return 0;
    if (cc_treeset_new(fz_cmp_int, &s) != CC_OK) {
        cc_treetable_destroy(t);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out;
        switch (op % 16) {
        case 0: case 1: { void *k = fz_val(&in); cc_treetable_add(t, k, fz_val(&in)); break; }
        case 2: cc_treetable_remove(t, fz_val(&in), &out); break;
        case 3: cc_treetable_remove_first(t, &out); break;
        case 4: cc_treetable_remove_last(t, &out); break;
        case 5: cc_treetable_get(t, fz_val(&in), &out); break;
        case 6: cc_treetable_get_greater_than(t, fz_val(&in), &out); break;
        case 7: cc_treetable_get_lesser_than(t, fz_val(&in), &out); break;
        case 8:
            cc_treetable_get_first_key(t, &out);
            cc_treetable_get_last_value(t, &out);
            cc_treetable_contains_value(t, fz_val(&in));
            break;
        case 9: {
            CC_TreeTableIter it;
            CC_TreeTableEntry e;
            uint8_t m = fz_u8(&in);
            cc_treetable_iter_init(&it, t);
            while (cc_treetable_iter_next(&it, &e) == CC_OK)
                if ((m = (uint8_t)(m * 5 + 1)) & 1)
                    cc_treetable_iter_remove(&it, &out);
            break;
        }
        case 10: case 11: cc_treeset_add(s, fz_val(&in)); break;
        case 12: cc_treeset_remove(s, fz_val(&in), &out); break;
        case 13:
            cc_treeset_get_greater_than(s, fz_val(&in), &out);
            cc_treeset_get_lesser_than(s, fz_val(&in), &out);
            cc_treeset_get_first(s, &out);
            cc_treeset_get_last(s, &out);
            break;
        case 14: {
            CC_TreeSetIter it;
            void *e;
            uint8_t m = fz_u8(&in);
            cc_treeset_iter_init(&it, s);
            while (cc_treeset_iter_next(&it, &e) == CC_OK)
                if ((m = (uint8_t)(m * 5 + 1)) & 1)
                    cc_treeset_iter_remove(&it, &out);
            break;
        }
        case 15:
            if (fz_u8(&in) == 0) { cc_treetable_remove_all(t); cc_treeset_remove_all(s); }
            break;
        }
    }
    cc_treetable_destroy(t);
    cc_treeset_destroy(s);
    return 0;
}
