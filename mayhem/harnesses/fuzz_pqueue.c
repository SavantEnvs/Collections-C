/* Priority queue: push / pop / top on cc_pqueue, configured from the input. */
#include "fuzz_common.h"
#include "cc_pqueue.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_PQueueConf conf;
    cc_pqueue_conf_init(&conf, fz_cmp_int);
    conf.capacity = 1 + (fz_u8(&in) & 15);
    float e = fz_exp(&in);
    if (e > 0)
        conf.exp_factor = e;
    /* Known upstream bug: with exp_factor < 2 a capacity-1 queue truncates
     * capacity*exp_factor back to 1, so expand_capacity jumps to CC_MAX_ELEMENTS
     * and requests a ~2^64-byte buffer (cc_pqueue.c:196). Nearly every input would
     * hit it; use factors >= 2 so fuzzing gets past it. */
    if (conf.exp_factor < 2.0f)
        conf.exp_factor = 2.0f;
    CC_PQueue *pq;
    if (cc_pqueue_new_conf(&conf, &pq) != CC_OK)
        return 0;
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out;
        switch (op % 3) {
        case 0: cc_pqueue_push(pq, fz_val(&in)); break;
        case 1: cc_pqueue_pop(pq, &out); break;
        case 2: cc_pqueue_top(pq, &out); break;
        }
    }
    cc_pqueue_destroy(pq);
    return 0;
}
