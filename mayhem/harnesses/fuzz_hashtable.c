/* Hash table and hash set with string keys taken from the input. */
#include "fuzz_common.h"
#include "cc_hashtable.h"
#include "cc_hashset.h"
#include "cc_array.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    KeyPool kp = {0};
    CC_HashTableConf conf;
    cc_hashtable_conf_init(&conf);
    conf.initial_capacity = 1 + (fz_u8(&in) & 31);
    conf.load_factor = 0.25f + (float)(fz_u8(&in) & 3) * 0.25f;
    conf.hash_seed = fz_u8(&in);
    CC_HashTable *t;
    if (cc_hashtable_new_conf(&conf, &t) != CC_OK)
        return 0;
    CC_HashSetConf sconf;
    cc_hashset_conf_init(&sconf);
    sconf.initial_capacity = conf.initial_capacity;
    sconf.load_factor = conf.load_factor;
    CC_HashSet *s;
    if (cc_hashset_new_conf(&sconf, &s) != CC_OK) {
        cc_hashtable_destroy(t);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out;
        char *k;
        switch (op % 12) {
        case 0: case 1:
            if ((k = kp_pick(&kp, &in))) cc_hashtable_add(t, k, fz_val(&in));
            break;
        case 2:
            if ((k = kp_pick(&kp, &in))) cc_hashtable_get(t, k, &out);
            break;
        case 3:
            if ((k = kp_pick(&kp, &in))) cc_hashtable_remove(t, k, &out);
            break;
        case 4:
            if ((k = kp_pick(&kp, &in))) cc_hashtable_contains_key(t, k);
            break;
        case 5: {
            CC_HashTableIter it;
            TableEntry *e;
            uint8_t m = fz_u8(&in);
            cc_hashtable_iter_init(&it, t);
            while (cc_hashtable_iter_next(&it, &e) == CC_OK)
                if (((uintptr_t)e->value ^ m) & 1)
                    cc_hashtable_iter_remove(&it, &out);
            break;
        }
        case 6: {
            CC_Array *a;
            if (cc_hashtable_get_keys(t, &a) == CC_OK) cc_array_destroy(a);
            if (cc_hashtable_get_values(t, &a) == CC_OK) cc_array_destroy(a);
            break;
        }
        case 7:
            if (fz_u8(&in) == 0) cc_hashtable_remove_all(t);
            break;
        case 8:
            if ((k = kp_pick(&kp, &in))) cc_hashset_add(s, k);
            break;
        case 9:
            if ((k = kp_pick(&kp, &in))) cc_hashset_remove(s, k, &out);
            break;
        case 10:
            if ((k = kp_pick(&kp, &in))) cc_hashset_contains(s, k);
            break;
        case 11: {
            CC_HashSetIter it;
            void *e;
            uint8_t m = fz_u8(&in);
            cc_hashset_iter_init(&it, s);
            while (cc_hashset_iter_next(&it, &e) == CC_OK)
                if ((m = (uint8_t)(m * 5 + 1)) & 1)
                    cc_hashset_iter_remove(&it, &out);
            break;
        }
        }
    }
    cc_hashtable_destroy(t);
    cc_hashset_destroy(s);
    kp_free(&kp);
    return 0;
}
