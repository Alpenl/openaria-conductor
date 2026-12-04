#include "miro_ego_flac.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#if defined(__ARM_NEON) || defined(__ARM_NEON__)
#include <arm_neon.h>
#endif

/* Maximum stereo 16-bit FLAC frame size when verbatim fallback bounds each
 * subframe to <= (1 + 2 * blocksize) bytes:
 *   header <= 14 B (sync+fixed 4 + utf8 sample_number <= 7 + blocksize 2 + crc8 1)
 *   2 subframes + alignment <= 3 + 4 * blocksize
 *   footer crc16 = 2 B
 *   total <= 19 + 4 * blocksize -> reserve 32 + 4 * blocksize once per frame. */
#define FLAC_FRAME_OVERHEAD_BYTES 32u
#define FLAC_ZIGZAG_STACK_CAP 4096u

static uint8_t flac_crc8_table[256];
static uint16_t flac_crc16_table[256];
static pthread_once_t flac_crc_tables_once = PTHREAD_ONCE_INIT;

static void flac_crc_tables_init(void)
{
    for (unsigned int i = 0u; i < 256u; i += 1u) {
        uint8_t c8 = (uint8_t)i;
        for (int bit = 0; bit < 8; bit += 1) {
            c8 = (c8 & 0x80u) ? (uint8_t)((c8 << 1) ^ 0x07u) : (uint8_t)(c8 << 1);
        }
        flac_crc8_table[i] = c8;

        uint16_t c16 = (uint16_t)(i << 8);
        for (int bit = 0; bit < 8; bit += 1) {
            c16 = (c16 & 0x8000u) ? (uint16_t)((c16 << 1) ^ 0x8005u) : (uint16_t)(c16 << 1);
        }
        flac_crc16_table[i] = c16;
    }
}

uint8_t miro_ego_flac_crc8(const uint8_t *data, size_t len)
{
    pthread_once(&flac_crc_tables_once, flac_crc_tables_init);
    uint8_t crc = 0u;
    for (size_t i = 0; i < len; i += 1u) {
        crc = flac_crc8_table[crc ^ data[i]];
    }
    return crc;
}

uint16_t miro_ego_flac_crc16(const uint8_t *data, size_t len)
{
    pthread_once(&flac_crc_tables_once, flac_crc_tables_init);
    uint16_t crc = 0u;
    for (size_t i = 0; i < len; i += 1u) {
        crc = (uint16_t)((crc << 8) ^ flac_crc16_table[(crc >> 8) ^ data[i]]);
    }
    return crc;
}

typedef struct {
    uint8_t *dst;
    uint8_t *end;
    uint64_t acc;
    int bits;
    int err;
} flac_bitw_t;

static inline void bw_put(flac_bitw_t *bw, uint32_t val, int nbits)
{
    if (bw->err != 0 || nbits <= 0) {
        return;
    }
    const uint64_t mask = (nbits >= 32) ? 0xFFFFFFFFULL : ((1ULL << nbits) - 1ULL);
    bw->acc = (bw->acc << nbits) | ((uint64_t)val & mask);
    bw->bits += nbits;
    while (bw->bits >= 8) {
        bw->bits -= 8;
        if (bw->dst >= bw->end) {
            bw->err = -1;
            return;
        }
        *bw->dst++ = (uint8_t)(bw->acc >> bw->bits);
    }
}

static inline void bw_align(flac_bitw_t *bw)
{
    if (bw->err != 0) {
        return;
    }
    if (bw->bits > 0) {
        const int pad = 8 - bw->bits;
        bw->acc <<= pad;
        if (bw->dst >= bw->end) {
            bw->err = -1;
            return;
        }
        *bw->dst++ = (uint8_t)bw->acc;
        bw->bits = 0;
        bw->acc = 0u;
    }
}

static uint8_t *write_utf8_u64(uint8_t *dst, uint64_t v)
{
    if (v <= 0x7FULL) {
        *dst++ = (uint8_t)v;
        return dst;
    }
    int bytes = 2;
    for (; bytes <= 7; bytes += 1) {
        const int total_bits = (7 - bytes) + 6 * (bytes - 1);
        if (v < (1ULL << total_bits)) {
            break;
        }
    }
    const int top_bits = 7 - bytes;
    const uint8_t top_mask = (uint8_t)(0xFFu << (8 - bytes));
    const int shift = 6 * (bytes - 1);
    *dst++ = (uint8_t)(top_mask | ((v >> shift) & ((1u << top_bits) - 1u)));
    for (int k = bytes - 2; k >= 0; k -= 1) {
        *dst++ = (uint8_t)(0x80u | ((v >> (6 * k)) & 0x3Fu));
    }
    return dst;
}

static inline uint32_t residual_to_zigzag(int32_t r)
{
    return (r >= 0) ? ((uint32_t)r << 1) : (((uint32_t)(-r) << 1) - 1u);
}

static inline int choose_rice_k(uint64_t sum_abs, uint32_t count)
{
    /* Match smallest k in [0..14] with (1 << k) >= (sum_abs / count) * 1.4427
     * using exact integer arithmetic and CLZ (94549 / 65536 = 1.442703). */
    const uint64_t target = (sum_abs * 94549ULL) >> 16;
    const uint64_t denom = (uint64_t)count;
    if (target <= denom) {
        return 0;
    }
    const uint64_t ratio = (target - 1ULL) / denom;
    int k;
#if defined(__GNUC__) || defined(__clang__)
    k = 64 - __builtin_clzll(ratio);
#else
    k = 0;
    uint64_t v = ratio;
    while (v > 0ULL) {
        k += 1;
        v >>= 1;
    }
#endif
    return k > 14 ? 14 : k;
}

static inline void emit_rice_sample(flac_bitw_t *bw, uint32_t u, int k, uint32_t rem_mask)
{
    uint32_t q = u >> k;
    const uint32_t rem = u & rem_mask;
    const uint32_t total_bits = q + 1u + (uint32_t)k;
    if (total_bits <= 31u) {
        bw_put(bw, (1u << k) | rem, (int)total_bits);
        return;
    }
    while (q > 16u) {
        bw_put(bw, 0u, 16);
        q -= 16u;
    }
    if (q > 0u) {
        bw_put(bw, 0u, (int)q);
    }
    bw_put(bw, (1u << k) | rem, 1 + k);
}

static void encode_subframe(flac_bitw_t *bw, const int16_t *ch, uint32_t n)
{
    if (n < 8u) {
        bw_put(bw, 0x02u, 8);
        for (uint32_t i = 0; i < n; i += 1u) {
            bw_put(bw, (uint16_t)ch[i], 16);
        }
        return;
    }

    uint32_t zigzag_stack[FLAC_ZIGZAG_STACK_CAP];
    uint32_t *zigzag = zigzag_stack;
    uint32_t *zigzag_heap = NULL;
    if (n > FLAC_ZIGZAG_STACK_CAP) {
        zigzag_heap = (uint32_t *)malloc((size_t)n * sizeof(uint32_t));
        zigzag = zigzag_heap;
    }

    uint64_t sum_abs = 0ULL;
    uint64_t sum_u = 0ULL;
    uint32_t max_u = 0u;
    if (zigzag != NULL) {
        for (uint32_t i = 1u; i < n; i += 1u) {
            const int32_t r = (int32_t)ch[i] - (int32_t)ch[i - 1u];
            const uint32_t u = residual_to_zigzag(r);
            zigzag[i] = u;
            sum_u += (uint64_t)u;
            sum_abs += (uint64_t)((u + 1u) >> 1);
            if (u > max_u) {
                max_u = u;
            }
        }
    } else {
        for (uint32_t i = 1u; i < n; i += 1u) {
            const int32_t r = (int32_t)ch[i] - (int32_t)ch[i - 1u];
            const uint32_t u = residual_to_zigzag(r);
            sum_u += (uint64_t)u;
            sum_abs += (uint64_t)((u + 1u) >> 1);
            if (u > max_u) {
                max_u = u;
            }
        }
    }

    const int k = choose_rice_k(sum_abs, n - 1u);
    int use_verbatim = ((max_u >> k) > 1024u);
    if (!use_verbatim) {
        const uint64_t base_bits = 34ULL + (uint64_t)(n - 1u) * (1ULL + (uint64_t)k);
        const uint64_t verbatim_bits = (uint64_t)n * 16ULL;
        /* Since sum(u[i] >> k) <= (sum_u >> k), the common compressible case passes
         * in O(1) without a second pass over residuals. */
        if (base_bits + (sum_u >> k) >= verbatim_bits) {
            uint64_t exact_bits = base_bits;
            if (zigzag != NULL) {
                for (uint32_t i = 1u; i < n; i += 1u) {
                    exact_bits += (uint64_t)(zigzag[i] >> k);
                }
            } else {
                for (uint32_t i = 1u; i < n; i += 1u) {
                    const int32_t r = (int32_t)ch[i] - (int32_t)ch[i - 1u];
                    exact_bits += (uint64_t)(residual_to_zigzag(r) >> k);
                }
            }
            if (exact_bits >= verbatim_bits) {
                use_verbatim = 1;
            }
        }
    }

    if (use_verbatim) {
        free(zigzag_heap);
        bw_put(bw, 0x02u, 8);
        for (uint32_t i = 0; i < n; i += 1u) {
            bw_put(bw, (uint16_t)ch[i], 16);
        }
        return;
    }

    bw_put(bw, 0x12u, 8); /* 0 | type=001001 (FIXED order 1) | wasted=0 */
    bw_put(bw, (uint16_t)ch[0], 16);
    bw_put(bw, 0u, 2); /* method 00: 4-bit Rice */
    bw_put(bw, 0u, 4); /* partition order 0 */
    bw_put(bw, (uint32_t)k, 4);
    const uint32_t rem_mask = (k > 0) ? ((1u << k) - 1u) : 0u;
    if (zigzag != NULL) {
        for (uint32_t i = 1u; i < n; i += 1u) {
            emit_rice_sample(bw, zigzag[i], k, rem_mask);
        }
    } else {
        for (uint32_t i = 1u; i < n; i += 1u) {
            const int32_t r = (int32_t)ch[i] - (int32_t)ch[i - 1u];
            emit_rice_sample(bw, residual_to_zigzag(r), k, rem_mask);
        }
    }
    free(zigzag_heap);
}

int miro_ego_flac_encode_frame(uint8_t **out_buf, size_t *out_cap, size_t *out_len,
                               const int16_t *interleaved_stereo, uint32_t blocksize,
                               uint64_t sample_number, int16_t *scratch_l,
                               int16_t *scratch_r)
{
    if (out_buf == NULL || out_cap == NULL || out_len == NULL ||
        interleaved_stereo == NULL || scratch_l == NULL || scratch_r == NULL ||
        blocksize == 0u || blocksize > 65535u || sample_number >= (1ULL << 36)) {
        return -1;
    }

    const size_t max_bytes = FLAC_FRAME_OVERHEAD_BYTES + 4u * (size_t)blocksize;
    uint8_t *buf = *out_buf;
    size_t cap = *out_cap;
    if (cap < max_bytes) {
        size_t ncap = cap ? cap * 2u : 4096u;
        while (ncap < max_bytes) {
            if (ncap > (SIZE_MAX / 2u)) {
                ncap = max_bytes;
                break;
            }
            ncap *= 2u;
        }
        uint8_t *next = (uint8_t *)realloc(buf, ncap);
        if (next == NULL) {
            return -1;
        }
        buf = next;
        cap = ncap;
        *out_buf = buf;
        *out_cap = cap;
    }

    uint8_t *cur = buf;
    *cur++ = 0xFFu;
    *cur++ = 0xF9u;
    *cur++ = 0x7Au;
    *cur++ = 0x18u;
    cur = write_utf8_u64(cur, sample_number);
    const uint16_t bs_minus_1 = (uint16_t)(blocksize - 1u);
    *cur++ = (uint8_t)(bs_minus_1 >> 8);
    *cur++ = (uint8_t)bs_minus_1;
    const uint8_t hdr_crc8 = miro_ego_flac_crc8(buf, (size_t)(cur - buf));
    *cur++ = hdr_crc8;

    uint32_t i = 0u;
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
    for (; i + 8u <= blocksize; i += 8u) {
        int16x8x2_t pair = vld2q_s16(interleaved_stereo + (size_t)i * 2u);
        vst1q_s16(scratch_l + i, pair.val[0]);
        vst1q_s16(scratch_r + i, pair.val[1]);
    }
#endif
    for (; i < blocksize; i += 1u) {
        scratch_l[i] = interleaved_stereo[(size_t)i * 2u];
        scratch_r[i] = interleaved_stereo[(size_t)i * 2u + 1u];
    }

    /* Reserve 2 trailing bytes for the frame CRC-16 footer. */
    flac_bitw_t bw = {
        .dst = cur,
        .end = buf + cap - 2u,
        .acc = 0u,
        .bits = 0,
        .err = 0,
    };
    encode_subframe(&bw, scratch_l, blocksize);
    encode_subframe(&bw, scratch_r, blocksize);
    bw_align(&bw);
    if (bw.err != 0) {
        return -1;
    }

    const size_t body_len = (size_t)(bw.dst - buf);
    const uint16_t crc16 = miro_ego_flac_crc16(buf, body_len);
    buf[body_len] = (uint8_t)(crc16 >> 8);
    buf[body_len + 1u] = (uint8_t)crc16;
    *out_len = body_len + 2u;
    return 0;
}
