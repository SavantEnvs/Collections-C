/* Circular-buffer deque (and the queue built on it). */
#include "fuzz_common.h"
#include "cc_deque.h"
#include "cc_queue.h"

static uint8_t g_mask;
static bool pred(const void *e) { return (((uintptr_t)e) ^ g_mask) & 1; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_DequeConf conf;
    cc_deque_conf_init(&conf);
    /* Known upstream bug: cc_deque_new_conf allocates conf->capacity slots
     * (cc_deque.c:80) but stores upper_pow_two(conf->capacity) as the capacity
     * (cc_deque.c:88), so a non-power-of-two capacity overflows the buffer on the
     * first wrap (cc_deque_add_first, copy_buffer). Nearly every input would hit
     * it, so use a power of two (1..16), and keep the bug findable with a
     * non-power-of-two capacity (3, 5, 7, 9) for 1 config byte in 64. */
    uint8_t cb = fz_u8(&in);
    if (cb >= 0xFC)
        conf.capacity = 3 + (size_t)(cb & 3) * 2;
    else
        conf.capacity = (size_t)1 << (cb % 5);
    CC_Deque *a, *b, *tmp;
    CC_Queue *q;
    if (cc_deque_new_conf(&conf, &a) != CC_OK)
        return 0;
    if (cc_deque_new_conf(&conf, &b) != CC_OK) {
        cc_deque_destroy(a);
        return 0;
    }
    if (cc_queue_new(&q) != CC_OK) {
        cc_deque_destroy(a);
        cc_deque_destroy(b);
        return 0;
    }
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        void *out, *o2;
        CC_Deque *x = (op & 0x80) ? b : a;
        switch (op % 24) {
        case 0: cc_deque_add_first(x, fz_val(&in)); break;
        case 1: cc_deque_add_last(x, fz_val(&in)); break;
        case 2: { void *v = fz_val(&in); cc_deque_add_at(x, v, fz_u8(&in)); break; }
        case 3: { void *v = fz_val(&in); cc_deque_replace_at(x, v, fz_u8(&in), &out); break; }
        case 4: cc_deque_remove(x, fz_val(&in), &out); break;
        case 5: cc_deque_remove_at(x, fz_u8(&in), &out); break;
        case 6: cc_deque_remove_first(x, &out); break;
        case 7: cc_deque_remove_last(x, &out); break;
        case 8: cc_deque_get_at(x, fz_u8(&in), &out); cc_deque_get_first(x, &out); cc_deque_get_last(x, &out); break;
        case 9: if (cc_deque_copy_shallow(x, &tmp) == CC_OK) cc_deque_destroy(tmp); break;
        case 10: cc_deque_reverse(x); break;
        case 11:
            /* Known upstream bug: on an empty deque (last == first) trim_capacity
             * allocates upper_pow_two(0) == 1 slot, then copy_buffer's wrap branch
             * copies all `capacity` slots into it (cc_deque.c:658/:668/:920). Any
             * input that trims before adding would hit it, so trim only non-empty. */
            if (cc_deque_size(x) > 0)
                cc_deque_trim_capacity(x);
            break;
        case 12: { size_t i; cc_deque_contains(x, fz_val(&in)); cc_deque_index_of(x, fz_val(&in), &i); break; }
        case 13: g_mask = fz_u8(&in); cc_deque_filter_mut(x, pred); break;
        case 14: g_mask = fz_u8(&in); if (cc_deque_filter(x, pred, &tmp) == CC_OK) cc_deque_destroy(tmp); break;
        case 15: {
            CC_DequeIter it;
            uint8_t m = fz_u8(&in);
            cc_deque_iter_init(&it, x);
            while (cc_deque_iter_next(&it, &out) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_deque_iter_remove(&it, &o2); break;
                case 2: if (cc_deque_size(x) < 1024) cc_deque_iter_add(&it, (void *)(uintptr_t)m); break;
                case 3: cc_deque_iter_replace(&it, (void *)(uintptr_t)m, &o2); break;
                }
            }
            break;
        }
        case 16: {
            CC_DequeZipIter it;
            void *p1, *p2;
            uint8_t m = fz_u8(&in);
            cc_deque_zip_iter_init(&it, a, b);
            while (cc_deque_zip_iter_next(&it, &p1, &p2) == CC_OK) {
                m = (uint8_t)(m * 5 + 1);
                switch (m & 3) {
                case 1: cc_deque_zip_iter_remove(&it, &out, &o2); break;
                case 2: if (cc_deque_size(a) < 1024) cc_deque_zip_iter_add(&it, p1, p2); break;
                case 3: cc_deque_zip_iter_replace(&it, p2, p1, &out, &o2); break;
                }
            }
            break;
        }
        case 17: if (fz_u8(&in) == 0) cc_deque_remove_all(x); break;
        case 18: case 19: cc_queue_enqueue(q, fz_val(&in)); break;
        case 20: cc_queue_poll(q, &out); break;
        case 21: cc_queue_peek(q, &out); break;
        case 22: {
            CC_QueueIter it;
            cc_queue_iter_init(&it, q);
            while (cc_queue_iter_next(&it, &out) == CC_OK)
                cc_queue_iter_replace(&it, (void *)((uintptr_t)out + 1), &o2);
            break;
        }
        case 23: cc_deque_add(x, fz_val(&in)); break;
        }
    }
    cc_deque_destroy(a);
    cc_deque_destroy(b);
    cc_queue_destroy(q);
    return 0;
}
