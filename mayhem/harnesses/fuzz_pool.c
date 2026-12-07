/* Static and dynamic memory pools: malloc / calloc / free / reset with sizes from
 * the input. Calloc'd blocks are zeroed by the library itself, so ASan sees any
 * block the pool hands out past its backing memory from a library frame. */
#include "fuzz_common.h"
#include "cc_static_pool.h"
#include "cc_dynamic_pool.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    size_t ssz = 1 + fz_u16(&in) % 4096;
    uint8_t *buf = malloc(ssz);
    uint8_t *palloc = malloc(cc_static_pool_struct_size());
    CC_StaticPool *sp;
    if (!buf || !palloc || cc_static_pool_new(ssz, 0, buf, palloc, &sp) != CC_OK) {
        free(buf);
        free(palloc);
        return 0;
    }
    CC_DynamicPoolConf conf;
    cc_dynamic_pool_conf_init(&conf);
    uint8_t c = fz_u8(&in);
    conf.is_fixed = c & 1;
    /* Known upstream bug: cc_dynamic_pool_new_conf never copies alignment_boundary,
     * so the first non-packed allocation divides by zero (cc_dynamic_pool.c:205).
     * Every input would hit it; keep the pool packed so fuzzing reaches the rest. */
    conf.is_packed = 1;
    conf.alignment_boundary = (size_t)1 << ((c >> 2) & 3);
    conf.exp_factor = 1.0f + (float)((c >> 4) & 3) * 0.5f;
    size_t dsz = 1 + fz_u16(&in) % 4096;
    CC_DynamicPool *dp;
    if (cc_dynamic_pool_new_conf(dsz, &conf, &dp) != CC_OK) {
        free(buf);
        free(palloc);
        return 0;
    }
    void *slast = NULL, *dlast = NULL; /* last block from each pool, for free() */
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *p;
        size_t n, m;
        /* Known upstream bug (both pools): *_pool_malloc bounds-checks the previous
         * block's start (high_ptr) instead of free_ptr, so the second block can run
         * past the page. The harness never writes the blocks it gets (that would only
         * report this bug again on a harness frame); calloc, whose own memset inside
         * the library overflows, keeps it findable with one op slot per pool. */
        switch (op % 16) {
        case 0: case 1: case 2: case 3: case 4:
            n = fz_u16(&in) % 1024;
            if ((p = cc_static_pool_malloc(n, sp))) slast = p;
            break;
        case 5: n = fz_u8(&in) % 64; m = fz_u8(&in) % 64;
            if ((p = cc_static_pool_calloc(n, m, sp))) slast = p; break;
        case 6: cc_static_pool_free(slast, sp); cc_static_pool_used_bytes(sp); cc_static_pool_free_bytes(sp); break;
        case 7: if (fz_u8(&in) == 0) { cc_static_pool_reset(sp); slast = NULL; } break;
        case 8: case 9: case 10: case 11: case 12:
            n = fz_u16(&in) % 2048;
            if ((p = cc_dynamic_pool_malloc(n, dp))) dlast = p;
            break;
        case 13: n = fz_u8(&in) % 64; m = fz_u8(&in) % 64;
            if ((p = cc_dynamic_pool_calloc(n, m, dp))) dlast = p; break;
        case 14: cc_dynamic_pool_free(dlast, dp); cc_dynamic_pool_used_bytes(dp); cc_dynamic_pool_free_bytes(dp); break;
        case 15: if (fz_u8(&in) == 0) { cc_dynamic_pool_reset(dp); dlast = NULL; } break;
        }
    }
    cc_dynamic_pool_destroy(dp);
    free(buf);
    free(palloc);
    return 0;
}
