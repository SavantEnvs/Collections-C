/* Ring buffer: enqueue / dequeue / peek with head-tail wraparound. */
#include "fuzz_common.h"
#include "cc_ring_buffer.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzIn in = {data, size, 0};
    CC_Rbuf *r;
    if (cc_rbuf_new(&r) != CC_OK)
        return 0;
    for (int ops = 0; fz_more(&in) && ops < FUZZ_MAX_OPS; ops++) {
        uint8_t op = fz_u8(&in);
        uint64_t out;
        switch (op % 4) {
        case 0: case 1: {
            uint64_t v = fz_u16(&in);
            cc_rbuf_enqueue(r, v | ((uint64_t)fz_u16(&in) << 32));
            break;
        }
        case 2: cc_rbuf_dequeue(r, &out); break;
        case 3: {
            /* cc_rbuf_peek reads the raw slot buf[index]; slots below size are always
             * inside the buffer (size never exceeds capacity). */
            size_t n = cc_rbuf_size(r);
            uint8_t i = fz_u8(&in);
            if (!cc_rbuf_is_empty(r) && n)
                cc_rbuf_peek(r, (int)(i % n));
            break;
        }
        }
    }
    cc_rbuf_destroy(r);
    return 0;
}
