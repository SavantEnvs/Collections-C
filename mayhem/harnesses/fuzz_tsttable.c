/* Ternary search tree table keyed by strings from the input. */
#include "fuzz_common.h"
#include "cc_tsttable.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    KeyPool kp = {0};
    CC_TSTTable *t;
    if (cc_tsttable_new(&t) != CC_OK)
        return 0;
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out;
        char *k;
        switch (op % 7) {
        case 0: case 1:
            if ((k = kp_pick(&kp, &in))) cc_tsttable_add(t, k, fz_val(&in));
            break;
        case 2:
            if ((k = kp_pick(&kp, &in))) cc_tsttable_get(t, k, &out);
            break;
        case 3:
            if ((k = kp_pick(&kp, &in))) cc_tsttable_remove(t, k, &out);
            break;
        case 4:
            if ((k = kp_pick(&kp, &in))) cc_tsttable_contains_key(t, k);
            break;
        case 5: {
            CC_TSTTableIter it;
            CC_TSTTableEntry *e;
            uint8_t m = fz_u8(&in);
            cc_tsttable_iter_init(&it, t);
            while (cc_tsttable_iter_next(&it, &e) == CC_OK)
                if ((m = (uint8_t)(m * 5 + 1)) & 1)
                    cc_tsttable_iter_remove(&it, &out);
            break;
        }
        case 6:
            if (fz_u8(&in) == 0) cc_tsttable_remove_all(t);
            break;
        }
    }
    cc_tsttable_destroy(t);
    kp_free(&kp);
    return 0;
}
