#define _GNU_SOURCE
#include "miro_ego_cli_common.h"
#include "miro_ego_flac.h"
#include "miro_ego_fmp4.h"
#include "miro_ego_packet_queue.h"
#include "miro_ego_sha256.h"
#include "miro_ego_split.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ----------------------------------------------------------- NV12 split --- */

static void verify_nv12_split_case(int sbs_width, int height, int src_stride, int dst_stride)
{
    const int eye_width = sbs_width / 2;
    const size_t src_y_bytes = (size_t)src_stride * (size_t)height;
    const size_t src_uv_bytes = (size_t)src_stride * (size_t)(height / 2);
    const size_t dst_y_bytes = (size_t)dst_stride * (size_t)height;
    const size_t dst_uv_bytes = (size_t)dst_stride * (size_t)(height / 2);

    uint8_t *src_buf = calloc(1, src_y_bytes + src_uv_bytes);
    uint8_t *left_buf = calloc(1, dst_y_bytes + dst_uv_bytes);
    uint8_t *right_buf = calloc(1, dst_y_bytes + dst_uv_bytes);
    assert(src_buf != NULL && left_buf != NULL && right_buf != NULL);

    uint8_t *src_y = src_buf;
    uint8_t *src_uv = src_buf + src_y_bytes;

    for (int y = 0; y < height; y += 1) {
        for (int x = 0; x < sbs_width; x += 1) {
            const int eye = x >= eye_width ? 1 : 0;
            const int ex = eye ? (x - eye_width) : x;
            src_y[(size_t)y * (size_t)src_stride + (size_t)x] =
                (uint8_t)((eye * 113 + ex * 3 + y * 7) & 0xff);
        }
    }
    for (int y = 0; y < height / 2; y += 1) {
        for (int x = 0; x < sbs_width; x += 2) {
            const int eye = x >= eye_width ? 1 : 0;
            const int ex = eye ? (x - eye_width) : x;
            const size_t idx = (size_t)y * (size_t)src_stride + (size_t)x;
            src_uv[idx] = (uint8_t)((eye * 71 + ex + y * 11) & 0xff);
            src_uv[idx + 1] = (uint8_t)((eye * 97 + ex * 5 + y * 13) & 0xff);
        }
    }

    miro_ego_nv12_frame_t src = {
        .y = src_y,
        .uv = src_uv,
        .width = sbs_width,
        .height = height,
        .stride = src_stride,
        .size = (uint32_t)(src_y_bytes + src_uv_bytes),
    };
    miro_ego_nv12_frame_t left = {
        .y = left_buf,
        .uv = left_buf + dst_y_bytes,
        .width = eye_width,
        .height = height,
        .stride = dst_stride,
        .size = (uint32_t)(dst_y_bytes + dst_uv_bytes),
    };
    miro_ego_nv12_frame_t right = {
        .y = right_buf,
        .uv = right_buf + dst_y_bytes,
        .width = eye_width,
        .height = height,
        .stride = dst_stride,
        .size = (uint32_t)(dst_y_bytes + dst_uv_bytes),
    };

    const miro_ego_split_ops_t *ops = miro_ego_split_ops_cpu();
    assert(ops != NULL && ops->split_eye != NULL && ops->split_stereo != NULL);

    assert(ops->split_eye(NULL, &src, &left, eye_width, height, 0) == 0);
    assert(ops->split_eye(NULL, &src, &right, eye_width, height, eye_width) == 0);
    assert(left.size == (uint32_t)(dst_y_bytes + dst_uv_bytes));
    assert(right.size == (uint32_t)(dst_y_bytes + dst_uv_bytes));

    for (int y = 0; y < height; y += 1) {
        for (int x = 0; x < eye_width; x += 1) {
            const size_t d = (size_t)y * (size_t)dst_stride + (size_t)x;
            assert(left.y[d] == (uint8_t)((0 * 113 + x * 3 + y * 7) & 0xff));
            assert(right.y[d] == (uint8_t)((1 * 113 + x * 3 + y * 7) & 0xff));
        }
    }
    for (int y = 0; y < height / 2; y += 1) {
        for (int x = 0; x < eye_width; x += 2) {
            const size_t d = (size_t)y * (size_t)dst_stride + (size_t)x;
            assert(left.uv[d] == (uint8_t)((0 * 71 + x + y * 11) & 0xff));
            assert(left.uv[d + 1] == (uint8_t)((0 * 97 + x * 5 + y * 13) & 0xff));
            assert(right.uv[d] == (uint8_t)((1 * 71 + x + y * 11) & 0xff));
            assert(right.uv[d + 1] == (uint8_t)((1 * 97 + x * 5 + y * 13) & 0xff));
        }
    }

    /* Fused single-pass dual-eye split produces byte-identical Y and UV planes. */
    memset(left_buf, 0xaa, dst_y_bytes + dst_uv_bytes);
    memset(right_buf, 0x55, dst_y_bytes + dst_uv_bytes);
    left.size = (uint32_t)(dst_y_bytes + dst_uv_bytes);
    right.size = (uint32_t)(dst_y_bytes + dst_uv_bytes);
    assert(miro_ego_split_stereo_nv12(&src, &left, &right) == 0);
    assert(left.size == (uint32_t)(dst_y_bytes + dst_uv_bytes));
    assert(right.size == (uint32_t)(dst_y_bytes + dst_uv_bytes));

    for (int y = 0; y < height; y += 1) {
        for (int x = 0; x < eye_width; x += 1) {
            const size_t d = (size_t)y * (size_t)dst_stride + (size_t)x;
            assert(left.y[d] == (uint8_t)((0 * 113 + x * 3 + y * 7) & 0xff));
            assert(right.y[d] == (uint8_t)((1 * 113 + x * 3 + y * 7) & 0xff));
        }
    }
    for (int y = 0; y < height / 2; y += 1) {
        for (int x = 0; x < eye_width; x += 2) {
            const size_t d = (size_t)y * (size_t)dst_stride + (size_t)x;
            assert(left.uv[d] == (uint8_t)((0 * 71 + x + y * 11) & 0xff));
            assert(left.uv[d + 1] == (uint8_t)((0 * 97 + x * 5 + y * 13) & 0xff));
            assert(right.uv[d] == (uint8_t)((1 * 71 + x + y * 11) & 0xff));
            assert(right.uv[d + 1] == (uint8_t)((1 * 97 + x * 5 + y * 13) & 0xff));
        }
    }

    free(src_buf);
    free(left_buf);
    free(right_buf);
}

static void test_nv12_split_and_preview(void)
{
    /* Full 4K side-by-side 3840x1080 tightly packed */
    verify_nv12_split_case(3840, 1080, 3840, 1920);
    /* Padded strides (typical DMA alignment) */
    verify_nv12_split_case(3840, 1080, 4096, 2048);
    /* Non-64-byte-aligned width (exercises SIMD/scalar tail) */
    verify_nv12_split_case(264, 68, 288, 144);

    /* Validation failures zero dst.size and fail closed */
    uint8_t dummy[128] = {0};
    miro_ego_nv12_frame_t src = {.y = dummy, .uv = dummy + 64, .width = 16, .height = 4, .stride = 16, .size = 96};
    miro_ego_nv12_frame_t dst = {.y = dummy, .uv = dummy + 32, .width = 8, .height = 4, .stride = 8, .size = 48};

    assert(miro_ego_split_eye_nv12(NULL, &dst, 8, 4, 0) == -1 && dst.size == 0);
    dst.size = 48;
    assert(miro_ego_split_eye_nv12(&src, &dst, 7, 4, 0) == -1 && dst.size == 0); /* odd width */
    dst.size = 48;
    assert(miro_ego_split_eye_nv12(&src, &dst, 8, 3, 0) == -1 && dst.size == 0); /* odd height */
    dst.size = 48;
    assert(miro_ego_split_eye_nv12(&src, &dst, 8, 4, 1) == -1 && dst.size == 0); /* odd x_offset */
    dst.size = 48;
    assert(miro_ego_split_eye_nv12(&src, &dst, 8, 4, 10) == -1 && dst.size == 0); /* x_offset + eye_w > stride */
    dst.size = 47;
    assert(miro_ego_split_eye_nv12(&src, &dst, 8, 4, 0) == -1 && dst.size == 0); /* dst too small */

    /* split_stereo + 2x2 NV12 preview downscale verification */
    uint8_t sbs_buf[16 * 8 * 3 / 2];
    uint8_t l_buf[8 * 8 * 3 / 2];
    uint8_t r_buf[8 * 8 * 3 / 2];
    uint8_t p_buf[4 * 4 * 3 / 2];
    memset(sbs_buf, 0, sizeof(sbs_buf));
    /* Fill left eye Y with 100 and UV with (U=40, V=200) */
    for (int y = 0; y < 8; y += 1) {
        memset(sbs_buf + y * 16, 100, 8);
        memset(sbs_buf + y * 16 + 8, 180, 8);
    }
    uint8_t *sbs_uv = sbs_buf + 16 * 8;
    for (int y = 0; y < 4; y += 1) {
        for (int x = 0; x < 8; x += 2) {
            sbs_uv[y * 16 + x] = 40;
            sbs_uv[y * 16 + x + 1] = 200;
        }
    }

    miro_ego_nv12_frame_t s_f = {.y = sbs_buf, .uv = sbs_uv, .width = 16, .height = 8, .stride = 16, .size = sizeof(sbs_buf)};
    miro_ego_nv12_frame_t l_f = {.y = l_buf, .uv = l_buf + 64, .width = 8, .height = 8, .stride = 8, .size = sizeof(l_buf)};
    miro_ego_nv12_frame_t r_f = {.y = r_buf, .uv = r_buf + 64, .width = 8, .height = 8, .stride = 8, .size = sizeof(r_buf)};
    miro_ego_nv12_frame_t p_f = {.y = p_buf, .uv = p_buf + 16, .width = 4, .height = 4, .stride = 4, .size = sizeof(p_buf)};

    assert(miro_ego_split_ops_cpu()->split_stereo(NULL, &s_f, &l_f, &r_f, &p_f) == 0);
    assert(p_f.size == sizeof(p_buf));
    for (int i = 0; i < 16; i += 1) {
        assert(p_f.y[i] == 100);
    }
    for (int i = 0; i < 8; i += 2) {
        assert(p_f.uv[i] == 40);
        assert(p_f.uv[i + 1] == 200);
    }

    /* Contiguous vstride > height padding must be preserved in dst.size */
    uint8_t padded_l[8 * 16 * 3 / 2];
    memset(padded_l, 0, sizeof(padded_l));
    miro_ego_nv12_frame_t l_padded = {
        .y = padded_l,
        .uv = padded_l + 8 * 12, /* vstride=12 > height=8 */
        .width = 8,
        .height = 8,
        .stride = 8,
        .size = sizeof(padded_l),
    };
    assert(miro_ego_split_eye_nv12(&s_f, &l_padded, 8, 8, 0) == 0);
    assert(l_padded.size == (uint32_t)(8 * 12 + 8 * 4));
    assert(l_padded.uv[0] == 40 && l_padded.uv[1] == 200);

    /* Disjoint Y and UV buffers fall back to packed dst_stride * (height + height/2) */
    uint8_t *disjoint_uv = malloc(8 * 4);
    uint8_t *disjoint_y = malloc(8 * 8);
    assert(disjoint_uv != NULL && disjoint_y != NULL);
    miro_ego_nv12_frame_t l_disjoint = {
        .y = disjoint_y,
        .uv = disjoint_uv,
        .width = 8,
        .height = 8,
        .stride = 8,
        .size = 8 * 12,
    };
    assert(miro_ego_split_eye_nv12(&s_f, &l_disjoint, 8, 8, 0) == 0);
    assert(l_disjoint.size == 8 * 12);
    free(disjoint_y);
    free(disjoint_uv);

    /* CAP-01: Padded src NV12 (vstride=12 > height=8) succeeds when size covers uv_offset+uv_bytes,
     * and fails closed (zeroing dst.size) when src.size only covers unpadded 1.5*stride*height
     * or when src.uv overlaps inside the Y plane. */
    uint8_t padded_src[16 * 16];
    memset(padded_src, 0, sizeof(padded_src));
    for (int y = 0; y < 8; y += 1) {
        memset(padded_src + y * 16, 111, 8);
        memset(padded_src + y * 16 + 8, 222, 8);
    }
    uint8_t *padded_src_uv = padded_src + 16 * 12; /* 4 padded Y rows */
    for (int y = 0; y < 4; y += 1) {
        for (int x = 0; x < 16; x += 2) {
            padded_src_uv[y * 16 + x] = 55;
            padded_src_uv[y * 16 + x + 1] = 199;
        }
    }
    miro_ego_nv12_frame_t s_padded_ok = {
        .y = padded_src,
        .uv = padded_src_uv,
        .width = 16,
        .height = 8,
        .stride = 16,
        .size = 16 * 12 + 16 * 4,
    };
    l_f.size = sizeof(l_buf);
    r_f.size = sizeof(r_buf);
    assert(miro_ego_split_stereo_nv12(&s_padded_ok, &l_f, &r_f) == 0);
    assert(l_f.y[0] == 111 && r_f.y[0] == 222 && l_f.uv[0] == 55 && l_f.uv[1] == 199);
    p_f.size = sizeof(p_buf);
    assert(miro_ego_downscale_nv12_half(&l_padded, &p_f) == 0);

    /* Undersized padded src: uv_offset == 192 <= size(192), but uv_offset + uv_bytes(64) == 256 > 192 */
    miro_ego_nv12_frame_t s_padded_oob = s_padded_ok;
    s_padded_oob.size = 16 * 12; /* unpadded 1.5*16*8 == 192, misses padded UV rows! */
    l_f.size = sizeof(l_buf);
    assert(miro_ego_split_eye_nv12(&s_padded_oob, &l_f, 8, 8, 0) == -1 && l_f.size == 0);
    l_f.size = sizeof(l_buf);
    r_f.size = sizeof(r_buf);
    assert(miro_ego_split_stereo_nv12(&s_padded_oob, &l_f, &r_f) == -1 &&
           l_f.size == 0 && r_f.size == 0);
    miro_ego_nv12_frame_t l_padded_oob = l_padded;
    l_padded_oob.size = 8 * 12; /* uv_offset == 96 <= 96, but 96 + 32 > 96 */
    p_f.size = sizeof(p_buf);
    assert(miro_ego_downscale_nv12_half(&l_padded_oob, &p_f) == -1 && p_f.size == 0);

    /* Overlapping src.uv inside Y plane (uv_offset < src_y_bytes) rejected */
    miro_ego_nv12_frame_t s_overlap = s_padded_ok;
    s_overlap.uv = padded_src + 16 * 4;
    l_f.size = sizeof(l_buf);
    assert(miro_ego_split_eye_nv12(&s_overlap, &l_f, 8, 8, 0) == -1 && l_f.size == 0);
    l_f.size = sizeof(l_buf);
    r_f.size = sizeof(r_buf);
    assert(miro_ego_split_stereo_nv12(&s_overlap, &l_f, &r_f) == -1 &&
           l_f.size == 0 && r_f.size == 0);
    /* R2-CAP-07: aligned (64B), src-unaligned (dst 16B-aligned), and dst-unaligned
     * streaming split + non-uniform 2x2 NV12 preview downscale bit-exact verification. */
    {
        const int sbs_w = 320;
        const int eye_w = 160;
        const int h = 120;
        const size_t src_stride = 320u;
        const size_t dst_stride = 160u;
        const size_t src_y_sz = src_stride * (size_t)h;
        const size_t src_uv_sz = src_stride * (size_t)(h / 2);
        const size_t dst_y_sz = dst_stride * (size_t)h;
        const size_t dst_uv_sz = dst_stride * (size_t)(h / 2);
        const size_t prev_w = (size_t)(eye_w / 2);
        const size_t prev_h = (size_t)(h / 2);
        const size_t prev_y_sz = prev_w * prev_h;
        const size_t prev_uv_sz = prev_w * (prev_h / 2u);

        uint8_t *raw_src = calloc(1, src_y_sz + src_uv_sz + 64u);
        uint8_t *raw_l = calloc(1, dst_y_sz + dst_uv_sz + 64u);
        uint8_t *raw_r = calloc(1, dst_y_sz + dst_uv_sz + 64u);
        uint8_t *raw_p = calloc(1, prev_y_sz + prev_uv_sz + 64u);
        assert(raw_src && raw_l && raw_r && raw_p);

        /* Test 3 alignment combinations: (0,0) -> ldnp/stnp, (2,0) -> ld1/stnp, (0,2) -> fallback */
        const size_t src_aligns[3] = {0u, 2u, 0u};
        const size_t dst_aligns[3] = {0u, 0u, 2u};
        for (int mode = 0; mode < 3; mode += 1) {
            uint8_t *s_base = (uint8_t *)(((uintptr_t)raw_src + 63u) & ~(uintptr_t)63u) + src_aligns[mode];
            uint8_t *l_base = (uint8_t *)(((uintptr_t)raw_l + 63u) & ~(uintptr_t)63u) + dst_aligns[mode];
            uint8_t *r_base = (uint8_t *)(((uintptr_t)raw_r + 63u) & ~(uintptr_t)63u) + dst_aligns[mode];
            uint8_t *p_base = (uint8_t *)(((uintptr_t)raw_p + 63u) & ~(uintptr_t)63u);

            for (int y = 0; y < h; y += 1) {
                for (int x = 0; x < sbs_w; x += 1) {
                    s_base[(size_t)y * src_stride + (size_t)x] =
                        (uint8_t)((x * 37 + y * 53 + mode * 19 + 7) & 0xff);
                }
            }
            uint8_t *s_uv = s_base + src_y_sz;
            for (int y = 0; y < h / 2; y += 1) {
                for (int x = 0; x < sbs_w; x += 2) {
                    s_uv[(size_t)y * src_stride + (size_t)x] =
                        (uint8_t)((x * 13 + y * 29 + mode * 11 + 3) & 0xff);
                    s_uv[(size_t)y * src_stride + (size_t)x + 1u] =
                        (uint8_t)((x * 41 + y * 17 + mode * 23 + 9) & 0xff);
                }
            }

            memset(l_base, 0xee, dst_y_sz + dst_uv_sz);
            memset(r_base, 0xdd, dst_y_sz + dst_uv_sz);
            memset(p_base, 0xcc, prev_y_sz + prev_uv_sz);

            miro_ego_nv12_frame_t sf = {
                .y = s_base, .uv = s_uv, .width = sbs_w, .height = h,
                .stride = (int)src_stride, .size = (uint32_t)(src_y_sz + src_uv_sz),
            };
            miro_ego_nv12_frame_t lf = {
                .y = l_base, .uv = l_base + dst_y_sz, .width = eye_w, .height = h,
                .stride = (int)dst_stride, .size = (uint32_t)(dst_y_sz + dst_uv_sz),
            };
            miro_ego_nv12_frame_t rf = {
                .y = r_base, .uv = r_base + dst_y_sz, .width = eye_w, .height = h,
                .stride = (int)dst_stride, .size = (uint32_t)(dst_y_sz + dst_uv_sz),
            };
            miro_ego_nv12_frame_t pf = {
                .y = p_base, .uv = p_base + prev_y_sz, .width = (int)prev_w, .height = (int)prev_h,
                .stride = (int)prev_w, .size = (uint32_t)(prev_y_sz + prev_uv_sz),
            };
            assert(miro_ego_split_ops_cpu()->split_stereo(NULL, &sf, &lf, &rf, &pf) == 0);
            assert(lf.size == (uint32_t)(dst_y_sz + dst_uv_sz));
            assert(rf.size == (uint32_t)(dst_y_sz + dst_uv_sz));
            assert(pf.size == (uint32_t)(prev_y_sz + prev_uv_sz));

            /* Verify exact L/R split */
            for (int y = 0; y < h; y += 1) {
                assert(memcmp(lf.y + (size_t)y * dst_stride,
                              sf.y + (size_t)y * src_stride, (size_t)eye_w) == 0);
                assert(memcmp(rf.y + (size_t)y * dst_stride,
                              sf.y + (size_t)y * src_stride + (size_t)eye_w, (size_t)eye_w) == 0);
            }
            for (int y = 0; y < h / 2; y += 1) {
                assert(memcmp(lf.uv + (size_t)y * dst_stride,
                              sf.uv + (size_t)y * src_stride, (size_t)eye_w) == 0);
                assert(memcmp(rf.uv + (size_t)y * dst_stride,
                              sf.uv + (size_t)y * src_stride + (size_t)eye_w, (size_t)eye_w) == 0);
            }

            /* Verify bit-exact 2x2 box filter match against scalar formula on Y and UV */
            for (size_t y = 0; y < prev_h; y += 1u) {
                const uint8_t *r0 = sf.y + (y * 2u) * src_stride;
                const uint8_t *r1 = r0 + src_stride;
                for (size_t x = 0; x < prev_w; x += 1u) {
                    unsigned expected = ((unsigned)r0[x * 2u] + (unsigned)r0[x * 2u + 1u] +
                                         (unsigned)r1[x * 2u] + (unsigned)r1[x * 2u + 1u] + 2u) >> 2;
                    assert(pf.y[y * prev_w + x] == (uint8_t)expected);
                }
            }
            for (size_t y = 0; y < prev_h / 2u; y += 1u) {
                const uint8_t *r0 = sf.uv + (y * 2u) * src_stride;
                const uint8_t *r1 = r0 + src_stride;
                for (size_t p = 0; p < prev_w / 2u; p += 1u) {
                    size_t sx = p * 4u;
                    unsigned eu = ((unsigned)r0[sx] + (unsigned)r0[sx + 2u] +
                                   (unsigned)r1[sx] + (unsigned)r1[sx + 2u] + 2u) >> 2;
                    unsigned ev = ((unsigned)r0[sx + 1u] + (unsigned)r0[sx + 3u] +
                                   (unsigned)r1[sx + 1u] + (unsigned)r1[sx + 3u] + 2u) >> 2;
                    assert(pf.uv[y * prev_w + p * 2u] == (uint8_t)eu);
                    assert(pf.uv[y * prev_w + p * 2u + 1u] == (uint8_t)ev);
                }
            }
        }
        free(raw_src);
        free(raw_l);
        free(raw_r);
        free(raw_p);
    }
}

/* ------------------------------------------------------- FLAC & fMP4 --- */

static size_t read_file_bytes(const char *path, uint8_t *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    assert(fp != NULL);
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    return n;
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t byte_pos;
    int bit_pos;
} test_flac_bitr_t;

static uint32_t test_br_read(test_flac_bitr_t *br, int nbits)
{
    uint32_t out = 0u;
    for (int i = 0; i < nbits; i += 1) {
        assert(br->byte_pos < br->len);
        uint8_t bit = (uint8_t)((br->data[br->byte_pos] >> (7 - br->bit_pos)) & 1u);
        out = (out << 1) | bit;
        br->bit_pos += 1;
        if (br->bit_pos == 8) {
            br->bit_pos = 0;
            br->byte_pos += 1u;
        }
    }
    return out;
}

static void test_flac_decode_subframe(test_flac_bitr_t *br, int16_t *out, uint32_t n)
{
    uint32_t hdr = test_br_read(br, 8);
    if (hdr == 0x02u) {
        for (uint32_t i = 0; i < n; i += 1u) {
            out[i] = (int16_t)test_br_read(br, 16);
        }
        return;
    }
    assert(hdr == 0x12u); /* FIXED order-1, no wasted bits */
    out[0] = (int16_t)test_br_read(br, 16);
    assert(test_br_read(br, 2) == 0u); /* 4-bit Rice */
    assert(test_br_read(br, 4) == 0u); /* partition order 0 */
    int k = (int)test_br_read(br, 4);
    assert(k >= 0 && k <= 14);
    for (uint32_t i = 1u; i < n; i += 1u) {
        uint32_t q = 0u;
        while (test_br_read(br, 1) == 0u) {
            q += 1u;
            assert(q <= 2048u);
        }
        uint32_t rem = k > 0 ? test_br_read(br, k) : 0u;
        uint32_t u = (q << k) | rem;
        int32_t r = (u & 1u) ? -((int32_t)((u + 1u) >> 1)) : (int32_t)(u >> 1);
        int32_t sample = (int32_t)out[i - 1u] + r;
        assert(sample >= -32768 && sample <= 32767);
        out[i] = (int16_t)sample;
    }
}

static void verify_flac_roundtrip(uint8_t **buf, size_t *cap, const int16_t *pcm,
                                  uint32_t n, uint64_t sample_number,
                                  int16_t *scratch_l, int16_t *scratch_r,
                                  int16_t *dec_l, int16_t *dec_r)
{
    size_t len = 0u;
    assert(miro_ego_flac_encode_frame(buf, cap, &len, pcm, n, sample_number,
                                      scratch_l, scratch_r) == 0);
    assert(len >= 10u);
    const uint8_t *b = *buf;
    assert(b[0] == 0xffu && b[1] == 0xf9u && b[2] == 0x7au && b[3] == 0x18u);
    /* Decode UTF-8 sample number */
    size_t pos = 4u;
    uint8_t lead = b[pos++];
    uint64_t decoded_sn = 0ULL;
    if ((lead & 0x80u) == 0u) {
        decoded_sn = lead;
    } else {
        int extra = 0;
        uint8_t mask = 0x40u;
        while ((lead & mask) != 0u) {
            extra += 1;
            mask >>= 1;
        }
        decoded_sn = lead & (mask - 1u);
        for (int j = 0; j < extra; j += 1) {
            assert((b[pos] & 0xc0u) == 0x80u);
            decoded_sn = (decoded_sn << 6) | (b[pos++] & 0x3fu);
        }
    }
    assert(decoded_sn == sample_number);
    uint32_t decoded_bs = (uint32_t)(((uint32_t)b[pos] << 8) | b[pos + 1u]) + 1u;
    pos += 2u;
    assert(decoded_bs == n);
    assert(miro_ego_flac_crc8(b, pos) == b[pos]);
    pos += 1u;
    assert(miro_ego_flac_crc16(b, len - 2u) ==
           (uint16_t)(((uint16_t)b[len - 2u] << 8) | b[len - 1u]));

    test_flac_bitr_t br = { .data = b, .len = len - 2u, .byte_pos = pos, .bit_pos = 0 };
    test_flac_decode_subframe(&br, dec_l, n);
    test_flac_decode_subframe(&br, dec_r, n);
    if (br.bit_pos != 0) {
        assert(test_br_read(&br, 8 - br.bit_pos) == 0u);
    }
    assert(br.byte_pos == len - 2u);
    for (uint32_t i = 0; i < n; i += 1u) {
        assert(dec_l[i] == pcm[i * 2u]);
        assert(dec_r[i] == pcm[i * 2u + 1u]);
    }
}

static void test_flac_frame_encoding(void)
{
    const uint32_t max_n = 5000u; /* > FLAC_ZIGZAG_STACK_CAP (4096) */
    uint8_t *buf = NULL;
    size_t cap = 0u;
    size_t len = 0u;
    int16_t *scratch_l = calloc(max_n, sizeof(int16_t));
    int16_t *scratch_r = calloc(max_n, sizeof(int16_t));
    int16_t *dec_l = calloc(max_n, sizeof(int16_t));
    int16_t *dec_r = calloc(max_n, sizeof(int16_t));
    int16_t *pcm = calloc((size_t)max_n * 2u, sizeof(int16_t));
    assert(scratch_l && scratch_r && dec_l && dec_r && pcm);

    /* 1. Smooth audio signal exercises FIXED order-1 + integer CLZ Rice coding */
    for (uint32_t i = 0; i < 1603u; i += 1u) {
        pcm[i * 2u] = (int16_t)((i * 19u) & 0x1fff);
        pcm[i * 2u + 1u] = (int16_t)(-3000 + (int32_t)((i * 23u) & 0x0fff));
    }
    verify_flac_roundtrip(&buf, &cap, pcm, 1603u, 96000ULL, scratch_l, scratch_r, dec_l, dec_r);

    /* 2. Constant silence (k=0) and tiny blocksizes (< 8 verbatim) */
    memset(pcm, 0, 1600u * 2u * sizeof(int16_t));
    verify_flac_roundtrip(&buf, &cap, pcm, 1600u, 0ULL, scratch_l, scratch_r, dec_l, dec_r);
    pcm[0] = -12345;
    pcm[1] = 23456;
    pcm[2] = 32767;
    pcm[3] = -32768;
    verify_flac_roundtrip(&buf, &cap, pcm, 1u, 1ULL, scratch_l, scratch_r, dec_l, dec_r);
    verify_flac_roundtrip(&buf, &cap, pcm, 7u, 128ULL, scratch_l, scratch_r, dec_l, dec_r);

    /* 3. Extreme alternating full-scale (+32767 / -32768) exercises max 17-bit zigzag + verbatim */
    for (uint32_t i = 0; i < 64u; i += 1u) {
        pcm[i * 2u] = (i & 1u) ? 32767 : -32768;
        pcm[i * 2u + 1u] = (i & 1u) ? -32768 : 32767;
    }
    verify_flac_roundtrip(&buf, &cap, pcm, 64u, 1000000ULL, scratch_l, scratch_r, dec_l, dec_r);

    /* 4. Large blocksize (> 4096 stack buffer) + high-entropy PRNG noise (borderline/verbatim) */
    uint32_t rng = 0x12345678u;
    for (uint32_t i = 0; i < max_n; i += 1u) {
        rng = rng * 1664525u + 1013904223u;
        pcm[i * 2u] = (int16_t)(rng >> 16);
        rng = rng * 1664525u + 1013904223u;
        pcm[i * 2u + 1u] = (int16_t)(rng >> 16);
    }
    verify_flac_roundtrip(&buf, &cap, pcm, max_n, (1ULL << 35) - 7ULL,
                          scratch_l, scratch_r, dec_l, dec_r);

    /* 5. Steady-state buffer capacity reuse: re-encoding 1600 samples does not grow cap */
    const size_t steady_cap = cap;
    for (uint32_t i = 0; i < 1600u; i += 1u) {
        pcm[i * 2u] = (int16_t)((int32_t)i * 7 - 5000);
        pcm[i * 2u + 1u] = (int16_t)(5000 - (int32_t)i * 5);
    }
    verify_flac_roundtrip(&buf, &cap, pcm, 1600u, 2048ULL, scratch_l, scratch_r, dec_l, dec_r);
    assert(cap == steady_cap);

    /* Invalid blocksize rejected */
    assert(miro_ego_flac_encode_frame(&buf, &cap, &len, pcm, 0u, 0ULL,
                                      scratch_l, scratch_r) == -1);
    assert(miro_ego_flac_encode_frame(&buf, &cap, &len, pcm, 65536u, 0ULL,
                                      scratch_l, scratch_r) == -1);

    free(buf);
    free(scratch_l);
    free(scratch_r);
    free(dec_l);
    free(dec_r);
    free(pcm);
}

static void test_fmp4_writer_h264_and_hevc(void)
{
    static const uint8_t h264_idr[] = {
        0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xac, 0xd9, 0x40,
        0, 0, 0, 1, 0x68, 0xce, 0x38, 0x80,
        0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21,
    };
    static const uint8_t h265_idr[] = {
        0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60,
        0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78,
        0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73,
        0, 0, 0, 1, 0x26, 0x01, 0xaf, 0x09,
    };

    for (int hevc = 0; hevc <= 1; hevc += 1) {
        int has_audio = (hevc == 0) ? 1 : 0;
        char path[] = "/tmp/miro_ego_fmp4_test_XXXXXX";
        int fd = mkstemp(path);
        assert(fd >= 0);

        miro_ego_video_ps_t ps[2] = {{0}, {0}};
        miro_ego_bbuf_t avcc[2] = {{0}, {0}};
        int is_idr[2] = {0, 0};
        const uint8_t *raw = hevc ? h265_idr : h264_idr;
        size_t raw_len = hevc ? sizeof(h265_idr) : sizeof(h264_idr);
        assert(miro_ego_annexb_to_avcc(hevc, raw, raw_len, &ps[0], &avcc[0], &is_idr[0]) == 0);
        assert(miro_ego_annexb_to_avcc(hevc, raw, raw_len, &ps[1], &avcc[1], &is_idr[1]) == 0);
        assert(is_idr[0] == 1 && is_idr[1] == 1);
        assert(ps[0].sps_len > 0u && ps[0].pps_len > 0u);
        if (hevc) {
            assert(ps[0].vps_len > 0u);
        }

        miro_ego_fmp4_t mx;
        assert(miro_ego_fmp4_init(&mx, fd, hevc, has_audio, 64, 32, 48000u) == 0);
        assert(miro_ego_fmp4_write_header(&mx, ps) == 0);

        const uint32_t durs[2] = {1601u, 1599u};
        const uint8_t fake_flac[8] = {0xff, 0xf9, 0x7a, 0x18, 0x00, 0x00, 0x00, 0x00};
        const char *meta = "{\"seq\":0}";
        for (int f = 0; f < 2; f += 1) {
            assert(miro_ego_fmp4_push_sample(&mx, 0, durs[f], avcc[0].data,
                                             (uint32_t)avcc[0].len, 0x02000000u) == 0);
            assert(miro_ego_fmp4_push_sample(&mx, 1, durs[f], avcc[1].data,
                                             (uint32_t)avcc[1].len, 0x02000000u) == 0);
            if (has_audio) {
                assert(miro_ego_fmp4_push_sample(&mx, 2, durs[f], fake_flac,
                                                 sizeof(fake_flac), 0x02000000u) == 0);
                assert(miro_ego_fmp4_push_sample(&mx, 3, durs[f], (const uint8_t *)meta,
                                                 (uint32_t)strlen(meta), 0x02000000u) == 0);
            } else {
                assert(miro_ego_fmp4_push_sample(&mx, 2, durs[f], (const uint8_t *)meta,
                                                 (uint32_t)strlen(meta), 0x02000000u) == 0);
            }
        }

        miro_ego_bbuf_t frag = {0};
        uint64_t frag_off = 0u, frag_dur = 0u;
        assert(miro_ego_fmp4_build_fragment(&mx, &frag, &frag_off, &frag_dur) == 0);
        assert(frag.len > 0u && frag_dur == 3200u);
        assert(write(fd, frag.data, frag.len) == (ssize_t)frag.len);

        miro_ego_bbuf_t mfra = {0};
        assert(miro_ego_fmp4_build_mfra(&mx, &mfra) == 0);
        /* R2-CAP-03: ISO 14496-12 §8.8.10 requires traf_number to be 1-based within moof:
         * Track 1 (left eye) -> traf_number = 1, Track 2 (right eye) -> traf_number = 2. */
        {
            assert(mfra.len >= 16u && memcmp(mfra.data + 4u, "mfra", 4) == 0);
            size_t off = 8u;
            int saw_tfra[2] = {0, 0};
            while (off + 8u <= mfra.len) {
                uint32_t bsz = get_be32(mfra.data + off);
                assert(bsz >= 8u && off + bsz <= mfra.len);
                if (memcmp(mfra.data + off + 4u, "tfra", 4) == 0) {
                    assert(bsz >= 24u);
                    uint32_t ver_flags = get_be32(mfra.data + off + 8u);
                    uint32_t tid = get_be32(mfra.data + off + 12u);
                    uint32_t len_sizes = get_be32(mfra.data + off + 16u);
                    uint32_t n_entries = get_be32(mfra.data + off + 20u);
                    assert(ver_flags == 0x01000000u && len_sizes == 0u && n_entries == 1u);
                    assert(tid == 1u || tid == 2u);
                    size_t entry_off = off + 24u;
                    assert(entry_off + 19u <= off + bsz);
                    uint8_t traf_num = mfra.data[entry_off + 16u];
                    uint8_t trun_num = mfra.data[entry_off + 17u];
                    uint8_t sample_num = mfra.data[entry_off + 18u];
                    assert(traf_num == (uint8_t)tid);
                    assert(trun_num == 1u && sample_num == 1u);
                    saw_tfra[tid - 1u] += 1;
                }
                off += bsz;
            }
            assert(saw_tfra[0] == 1 && saw_tfra[1] == 1);
        }
        assert(write(fd, mfra.data, mfra.len) == (ssize_t)mfra.len);
        assert(miro_ego_fmp4_patch_moov_durations(&mx, fd, 3200u) == 0);
        close(fd);

        uint8_t file_buf[4096];
        size_t total = read_file_bytes(path, file_buf, sizeof(file_buf));
        assert(total > 200u);
        assert(memcmp(file_buf + 4u, "ftyp", 4) == 0);
        assert(memmem(file_buf, total, hevc ? "hvcC" : "avcC", 4) != NULL);
        assert(memmem(file_buf, total, "nclx", 4) != NULL);
        assert(memmem(file_buf, total, "mett", 4) != NULL);
        assert((memmem(file_buf, total, "dfLa", 4) != NULL) == (has_audio != 0));
        assert(memmem(file_buf, total, "moof", 4) != NULL);
        assert(memmem(file_buf, total, "mfra", 4) != NULL);
        assert(get_be32(file_buf + mx.mvhd_dur_file_off) == 3200u);
        assert(get_be32(file_buf + mx.mehd_dur_file_off) == 3200u);
        assert(get_be32(file_buf + total - 4u) == (uint32_t)mfra.len);

        miro_ego_bbuf_free(&frag);
        miro_ego_bbuf_free(&mfra);
        miro_ego_bbuf_free(&avcc[0]);
        miro_ego_bbuf_free(&avcc[1]);
        miro_ego_video_ps_free(&ps[0]);
        miro_ego_video_ps_free(&ps[1]);
        miro_ego_fmp4_destroy(&mx);
        unlink(path);
    }

    /* CAP-04 & CAP-05 & CAP-12 regressions:
     * 1) Oversized (>UINT16_MAX) SPS/PPS/VPS rejected in avcC/hvcC and Annex-B parser.
     * 2) Fragment exceeding signed INT32_MAX trun.data_offset rejected without mutating moof_seq.
     * 3) has_audio=1 requires timescale==48000 (while has_audio=0 permits other timescales).
     * 4) Direct append + build_fragment_header matches build_fragment byte-for-byte. */
    {
        char path[] = "/tmp/miro_ego_fmp4_cap04_XXXXXX";
        int fd = mkstemp(path);
        assert(fd >= 0);

        miro_ego_fmp4_t mx;
        /* CAP-05: non-48kHz audio rejected; video-only non-48kHz accepted */
        assert(miro_ego_fmp4_init(&mx, fd, 0, 1, 64, 32, 90000u) == -1);
        assert(miro_ego_fmp4_init(&mx, fd, 0, 1, 64, 32, 44100u) == -1);
        assert(miro_ego_fmp4_init(&mx, fd, 0, 0, 64, 32, 90000u) == 0);
        miro_ego_fmp4_destroy(&mx);

        /* CAP-04: oversized SPS (> 65535 bytes) rejected in avc1 and hvc1 headers */
        uint8_t *big_ps = calloc(1u, 65536u);
        assert(big_ps != NULL);
        big_ps[0] = 0x67u;
        big_ps[1] = 0x42u;
        big_ps[2] = 0xc0u;
        big_ps[3] = 0x1eu;
        miro_ego_video_ps_t bad_ps[2] = {
            {.sps = big_ps, .sps_len = 65536u, .pps = big_ps, .pps_len = 4u, .vps = NULL, .vps_len = 0u},
            {.sps = big_ps, .sps_len = 4u, .pps = big_ps, .pps_len = 4u, .vps = NULL, .vps_len = 0u},
        };
        miro_ego_bbuf_t hdr = {0};
        assert(miro_ego_fmp4_init(&mx, fd, 0, 0, 64, 32, 48000u) == 0);
        assert(miro_ego_fmp4_build_header(&mx, bad_ps, &hdr, 0) == -1);
        miro_ego_fmp4_destroy(&mx);

        assert(miro_ego_fmp4_init(&mx, fd, 1, 0, 64, 32, 48000u) == 0);
        assert(miro_ego_fmp4_build_header(&mx, bad_ps, &hdr, 0) == -1);
        miro_ego_fmp4_destroy(&mx);

        /* Oversized Annex-B SPS rejected by miro_ego_annexb_to_avcc */
        uint8_t *big_annexb = calloc(1u, 4u + 65536u);
        assert(big_annexb != NULL);
        big_annexb[3] = 1u;
        big_annexb[4] = 0x67u;
        miro_ego_video_ps_t parsed_ps = {0};
        miro_ego_bbuf_t parsed_avcc = {0};
        int idr = 0;
        assert(miro_ego_annexb_to_avcc(0, big_annexb, 4u + 65536u, &parsed_ps, &parsed_avcc, &idr) == -1);
        miro_ego_video_ps_free(&parsed_ps);
        miro_ego_bbuf_free(&parsed_avcc);
        free(big_annexb);
        free(big_ps);

        /* CAP-04: fragment total exceeding INT32_MAX rejected cleanly without mutating moof_seq */
        assert(miro_ego_fmp4_init(&mx, fd, 0, 0, 64, 32, 48000u) == 0);
        assert(miro_ego_fmp4_record_sample(&mx, 0, 1600u, 16u, 0x02000000u) == 0);
        mx.tracks[0].payload.len = (size_t)INT32_MAX;
        miro_ego_bbuf_t huge_frag = {0};
        assert(miro_ego_fmp4_build_fragment(&mx, &huge_frag, NULL, NULL) == -1);
        assert(mx.moof_seq == 0u);
        mx.tracks[0].payload.len = 0u;
        miro_ego_bbuf_free(&huge_frag);
        miro_ego_fmp4_destroy(&mx);

        /* CAP-12: direct append + build_fragment_header matches build_fragment byte-for-byte */
        miro_ego_fmp4_t mx_a, mx_b;
        assert(miro_ego_fmp4_init(&mx_a, fd, 0, 0, 64, 32, 48000u) == 0);
        assert(miro_ego_fmp4_init(&mx_b, fd, 0, 0, 64, 32, 48000u) == 0);
        miro_ego_video_ps_t psa[2] = {{0}, {0}};
        miro_ego_video_ps_t psb[2] = {{0}, {0}};
        miro_ego_bbuf_t tmp_avcc = {0};
        int idr_a = 0, idr_b = 0;
        size_t wlen0 = 0u, wlen1 = 0u;
        assert(miro_ego_annexb_to_avcc(0, h264_idr, sizeof(h264_idr), &psa[0], &tmp_avcc, &idr_a) == 0);
        assert(miro_ego_fmp4_push_sample(&mx_a, 0, 1600u, tmp_avcc.data, (uint32_t)tmp_avcc.len, 0x02000000u) == 0);
        assert(miro_ego_fmp4_push_sample(&mx_a, 1, 1600u, tmp_avcc.data, (uint32_t)tmp_avcc.len, 0x02000000u) == 0);
        assert(miro_ego_fmp4_push_sample(&mx_a, 2, 1600u, (const uint8_t *)"{}", 2u, 0x02000000u) == 0);

        assert(miro_ego_annexb_append_avcc(0, h264_idr, sizeof(h264_idr), &psb[0], &mx_b.tracks[0].payload, &idr_b, &wlen0) == 0);
        assert(miro_ego_annexb_append_avcc(0, h264_idr, sizeof(h264_idr), &psb[1], &mx_b.tracks[1].payload, &idr_b, &wlen1) == 0);
        assert(idr_a == 1 && idr_b == 1 && wlen0 == tmp_avcc.len && wlen1 == tmp_avcc.len);
        assert(miro_ego_fmp4_record_sample(&mx_b, 0, 1600u, (uint32_t)wlen0, 0x02000000u) == 0);
        assert(miro_ego_fmp4_record_sample(&mx_b, 1, 1600u, (uint32_t)wlen1, 0x02000000u) == 0);
        assert(miro_ego_fmp4_push_sample(&mx_b, 2, 1600u, (const uint8_t *)"{}", 2u, 0x02000000u) == 0);

        miro_ego_bbuf_t frag_a = {0};
        miro_ego_bbuf_t frag_b_hdr = {0};
        size_t total_b = 0u;
        assert(miro_ego_fmp4_build_fragment(&mx_a, &frag_a, NULL, NULL) == 0);
        assert(miro_ego_fmp4_build_fragment_header(&mx_b, &frag_b_hdr, NULL, NULL, &total_b) == 0);
        assert(total_b == frag_a.len);
        assert(memcmp(frag_a.data, frag_b_hdr.data, frag_b_hdr.len) == 0);
        size_t off = frag_b_hdr.len;
        for (int t = 0; t < mx_b.num_tracks; t += 1) {
            assert(memcmp(frag_a.data + off, mx_b.tracks[t].payload.data, mx_b.tracks[t].payload.len) == 0);
            off += mx_b.tracks[t].payload.len;
        }
        assert(off == frag_a.len);

        miro_ego_bbuf_free(&tmp_avcc);
        miro_ego_bbuf_free(&frag_a);
        miro_ego_bbuf_free(&frag_b_hdr);
        miro_ego_video_ps_free(&psa[0]);
        miro_ego_video_ps_free(&psb[0]);
        miro_ego_video_ps_free(&psb[1]);
        miro_ego_fmp4_destroy(&mx_a);
        miro_ego_fmp4_destroy(&mx_b);
        close(fd);
        unlink(path);
    }
}

/* ----------------------------------------------------------- IDR & JSON --- */

static void test_idr_detection(void)
{
    const unsigned char h264_idr[] = {0, 0, 0, 1, 0x67, 9, 0, 0, 1, 0x65, 3};
    const unsigned char h264_nonidr[] = {0, 0, 1, 0x41, 5, 0, 0};
    assert(miro_ego_h264_has_idr(h264_idr, sizeof(h264_idr)) == 1);
    assert(miro_ego_h264_has_idr(h264_nonidr, sizeof(h264_nonidr)) == 0);
    assert(miro_ego_h264_has_idr(NULL, 10) == 0);

    const unsigned char h265_idr_radl[] = {0, 0, 0, 1, 0x26, 1, 3}; /* type 19 */
    const unsigned char h265_idr_lp[] = {0, 0, 1, 0x28, 1, 3};      /* type 20 */
    const unsigned char h265_cra[] = {0, 0, 1, 0x2a, 1, 3};         /* type 21 (not IDR) */
    const unsigned char h265_bad_tid[] = {0, 0, 1, 0x26, 0, 3};     /* temporal_id == 0 invalid */
    assert(miro_ego_h265_has_idr(h265_idr_radl, sizeof(h265_idr_radl)) == 1);
    assert(miro_ego_h265_has_idr(h265_idr_lp, sizeof(h265_idr_lp)) == 1);
    assert(miro_ego_h265_has_idr(h265_cra, sizeof(h265_cra)) == 0);
    assert(miro_ego_h265_has_idr(h265_bad_tid, sizeof(h265_bad_tid)) == 0);
    assert(miro_ego_h265_has_idr(h265_idr_radl, 5) == 0); /* truncated */
    assert(miro_ego_h265_has_idr(NULL, 10) == 0);
}

static void test_json_escaping_and_cli(void)
{
    char *out = NULL;
    size_t out_len = 0;
    FILE *mem = open_memstream(&out, &out_len);
    assert(mem != NULL);
    miro_ego_write_json_string(mem, "a\"b\\c\bd\fe\nf\rg\th\x01\x1f");
    fclose(mem);
    assert(strcmp(out, "\"a\\\"b\\\\c\\bd\\fe\\nf\\rg\\th\\u0001\\u001f\"") == 0);
    free(out);

    out = NULL;
    out_len = 0;
    mem = open_memstream(&out, &out_len);
    assert(mem != NULL);
    miro_ego_write_json_string(mem, NULL);
    fclose(mem);
    assert(strcmp(out, "\"\"") == 0);
    free(out);

    int val = -1;
    assert(miro_ego_parse_int_checked("42", 0, 100, &val) == 0 && val == 42);
    assert(miro_ego_parse_int_checked("-1", 0, 100, &val) == -1);
    assert(miro_ego_parse_int_checked("101", 0, 100, &val) == -1);
    assert(miro_ego_parse_int_checked("12x", 0, 100, &val) == -1);
    assert(miro_ego_parse_int_checked("", 0, 100, &val) == -1);

    int hevc = -1;
    assert(miro_ego_parse_codec("h264", &hevc) == 0 && hevc == 0);
    assert(miro_ego_parse_codec("hevc", &hevc) == 0 && hevc == 1);
    assert(miro_ego_parse_codec("vp9", &hevc) == -1);

    int rc = -1;
    assert(miro_ego_parse_rc_mode("cbr", &rc) == 0 && rc == 0);
    assert(miro_ego_parse_rc_mode("vbr", &rc) == 0 && rc == 1);
    assert(miro_ego_parse_rc_mode("fixqp", &rc) == 0 && rc == 2);
    assert(miro_ego_parse_rc_mode("avbr", &rc) == 0 && rc == 3);
    assert(miro_ego_parse_rc_mode("invalid", &rc) == -1);

    /* CAP-03: output_file basename validation */
    assert(miro_ego_is_valid_output_filename("session.mp4") == 1);
    assert(miro_ego_is_valid_output_filename(NULL) == 0);
    assert(miro_ego_is_valid_output_filename("") == 0);
    assert(miro_ego_is_valid_output_filename(".") == 0);
    assert(miro_ego_is_valid_output_filename("..") == 0);
    assert(miro_ego_is_valid_output_filename("/etc/passwd") == 0);
    assert(miro_ego_is_valid_output_filename("../escape.mp4") == 0);
    assert(miro_ego_is_valid_output_filename("sub/session.mp4") == 0);
    assert(miro_ego_is_valid_output_filename("sub\\session.mp4") == 0);
    assert(miro_ego_is_valid_output_filename("bad\nname.mp4") == 0);
}

static void test_packet_queue(void)
{
    miro_ego_packet_queue_t q;
    assert(miro_ego_packet_queue_init(&q, 32u, 2u) == 0);

    uint8_t buf[16];
    memset(buf, 0x11, sizeof(buf));
    assert(miro_ego_packet_queue_push(&q, buf, 16u, 1) == 0);
    memset(buf, 0x22, sizeof(buf));
    assert(miro_ego_packet_queue_push(&q, buf, 16u, 0) == 0);
    /* Both bytes (32) and frames (2) full */
    assert(miro_ego_packet_queue_push(&q, buf, 1u, 0) == -1);
    assert(q.peak_bytes == 32u && q.peak_frames == 2u && q.rejected == 1u);

    miro_ego_packet_t *p0 = miro_ego_packet_queue_pop(&q);
    assert(p0 != NULL && p0->size == 16u && p0->key_frame == 1 && p0->data[0] == 0x11);
    /* Still counted in-flight until done()! */
    assert(miro_ego_packet_queue_push(&q, buf, 1u, 0) == -1);
    miro_ego_packet_queue_done(&q, p0);

    assert(miro_ego_packet_queue_push(&q, buf, 16u, 0) == 0);
    miro_ego_packet_queue_close(&q);
    assert(miro_ego_packet_queue_push(&q, buf, 1u, 0) == -1);

    miro_ego_packet_t *p1 = miro_ego_packet_queue_pop(&q);
    assert(p1 != NULL && p1->data[0] == 0x22);
    miro_ego_packet_queue_done(&q, p1);
    miro_ego_packet_t *p2 = miro_ego_packet_queue_pop(&q);
    assert(p2 != NULL);
    miro_ego_packet_queue_done(&q, p2);
    assert(miro_ego_packet_queue_pop(&q) == NULL);
    assert(q.bytes == 0u && q.frames == 0u);
    miro_ego_packet_queue_destroy(&q);

    /* R2-CAP-06: packet queue freelist recycling eliminates steady-state malloc/free,
     * grows capacity monotonically, and caps recycled count cleanly. */
    miro_ego_packet_queue_t pool_q;
    assert(miro_ego_packet_queue_init(&pool_q, 4u * 1024u * 1024u, 32u) == 0);

    uint8_t small_pkt[64];
    memset(small_pkt, 0x33, sizeof(small_pkt));
    assert(miro_ego_packet_queue_push(&pool_q, small_pkt, sizeof(small_pkt), 1) == 0);
    miro_ego_packet_t *first = miro_ego_packet_queue_pop(&pool_q);
    assert(first != NULL && first->cap >= sizeof(small_pkt));
    miro_ego_packet_queue_done(&pool_q, first);
    assert(pool_q.free_count == 1u);

    /* Grow buffer to 128 KiB and verify subsequent 32 KiB pushes reuse the exact same buffer! */
    uint8_t *big = calloc(1, 128u * 1024u);
    assert(big != NULL);
    memset(big, 0x77, 128u * 1024u);
    assert(miro_ego_packet_queue_push(&pool_q, big, 128u * 1024u, 1) == 0);
    miro_ego_packet_t *grown = miro_ego_packet_queue_pop(&pool_q);
    assert(grown == first && grown->cap >= 128u * 1024u);
    unsigned char *steady_data_ptr = grown->data;
    size_t steady_cap = grown->cap;
    miro_ego_packet_queue_done(&pool_q, grown);

    for (int i = 0; i < 64; i += 1) {
        miro_ego_packet_t *pkt = miro_ego_packet_queue_acquire(&pool_q, 32u * 1024u);
        assert(pkt == first && pkt->data == steady_data_ptr && pkt->cap == steady_cap);
        memcpy(pkt->data, big, 32u * 1024u);
        pkt->size = 32u * 1024u;
        pkt->raw_bytes = 33u * 1024u;
        pkt->key_frame = (i == 0);
        pkt->is_avcc = 1;
        assert(miro_ego_packet_queue_push_packet(&pool_q, pkt) == 0);
        miro_ego_packet_t *out = miro_ego_packet_queue_pop(&pool_q);
        assert(out == first && out->is_avcc == 1 && out->raw_bytes == 33u * 1024u);
        miro_ego_packet_queue_done(&pool_q, out);
    }
    assert(pool_q.free_count == 1u);

    /* Burst > MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED caps freelist cleanly with zero ASan leaks */
    miro_ego_packet_t *burst[24];
    for (int i = 0; i < 24; i += 1) {
        assert(miro_ego_packet_queue_push(&pool_q, small_pkt, sizeof(small_pkt), 0) == 0);
    }
    for (int i = 0; i < 24; i += 1) {
        burst[i] = miro_ego_packet_queue_pop(&pool_q);
        assert(burst[i] != NULL);
    }
    for (int i = 0; i < 24; i += 1) {
        miro_ego_packet_queue_done(&pool_q, burst[i]);
    }
    assert(pool_q.free_count == MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED);
    free(big);
    miro_ego_packet_queue_destroy(&pool_q);
}

static void test_streaming_fmp4_sha256_matches_disk(void)
{
    const unsigned char h264_annexb[] = {
        0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e,
        0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80,
        0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21
    };
    const char *path = "/tmp/test_streaming_fmp4_sha.mp4";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);

    miro_ego_video_ps_t ps[2];
    memset(ps, 0, sizeof(ps));
    miro_ego_bbuf_t avcc[2];
    memset(avcc, 0, sizeof(avcc));
    int idr0 = 0, idr1 = 0;
    assert(miro_ego_annexb_to_avcc(0, h264_annexb, sizeof(h264_annexb), &ps[0], &avcc[0], &idr0) == 0);
    assert(miro_ego_annexb_to_avcc(0, h264_annexb, sizeof(h264_annexb), &ps[1], &avcc[1], &idr1) == 0);

    miro_ego_fmp4_t mx;
    assert(miro_ego_fmp4_init(&mx, fd, 0, 1, 64, 32, 48000u) == 0);
    miro_ego_bbuf_t hdr = {0};
    assert(miro_ego_fmp4_build_header(&mx, ps, &hdr, 0) == 0);
    assert(hdr.len > 64u && mx.mehd_dur_file_off == 0u);
    assert(write(fd, hdr.data, hdr.len) == (ssize_t)hdr.len);

    miro_ego_sha256_ctx_t ctx;
    miro_ego_sha256_init(&ctx);
    miro_ego_sha256_update(&ctx, hdr.data, hdr.len);

    const uint8_t fake_flac[8] = {0xff, 0xf9, 0x7a, 0x18, 0x00, 0x00, 0x00, 0x00};
    const char *meta = "{\"seq\":0}";
    assert(miro_ego_fmp4_push_sample(&mx, 0, 1600u, avcc[0].data, (uint32_t)avcc[0].len, 0x02000000u) == 0);
    assert(miro_ego_fmp4_push_sample(&mx, 1, 1600u, avcc[1].data, (uint32_t)avcc[1].len, 0x02000000u) == 0);
    assert(miro_ego_fmp4_push_sample(&mx, 2, 1600u, fake_flac, sizeof(fake_flac), 0x02000000u) == 0);
    assert(miro_ego_fmp4_push_sample(&mx, 3, 1600u, (const uint8_t *)meta, (uint32_t)strlen(meta), 0x02000000u) == 0);

    miro_ego_bbuf_t frag = {0};
    uint64_t frag_off = 0u, frag_dur = 0u;
    assert(miro_ego_fmp4_build_fragment(&mx, &frag, &frag_off, &frag_dur) == 0);
    assert(write(fd, frag.data, frag.len) == (ssize_t)frag.len);
    miro_ego_sha256_update(&ctx, frag.data, frag.len);

    miro_ego_bbuf_t mfra = {0};
    assert(miro_ego_fmp4_build_mfra(&mx, &mfra) == 0);
    assert(write(fd, mfra.data, mfra.len) == (ssize_t)mfra.len);
    miro_ego_sha256_update(&ctx, mfra.data, mfra.len);

    uint8_t digest[MIRO_EGO_SHA256_DIGEST_LEN];
    char stream_hex[MIRO_EGO_SHA256_HEX_LEN];
    char disk_hex[MIRO_EGO_SHA256_HEX_LEN];
    unsigned long long disk_bytes = 0ULL;
    miro_ego_sha256_final(&ctx, digest);
    miro_ego_sha256_to_hex(digest, stream_hex);
    assert(miro_ego_sha256_fd(fd, disk_hex, &disk_bytes) == 0);
    assert(disk_bytes == hdr.len + frag.len + mfra.len);
    assert(strcmp(stream_hex, disk_hex) == 0);
    close(fd);
    unlink(path);

    miro_ego_bbuf_free(&hdr);
    miro_ego_bbuf_free(&frag);
    miro_ego_bbuf_free(&mfra);
    miro_ego_bbuf_free(&avcc[0]);
    miro_ego_bbuf_free(&avcc[1]);
    miro_ego_video_ps_free(&ps[0]);
    miro_ego_video_ps_free(&ps[1]);
    miro_ego_fmp4_destroy(&mx);
}

static void test_cap01_fmp4_rejects_incomplete_ps_and_clones_cleanly(void)
{
    uint8_t h264_sps[7] = {0x67, 0x64, 0x00, 0x28, 0xac, 0xd9, 0x40};
    uint8_t h264_pps[4] = {0x68, 0xce, 0x38, 0x80};
    uint8_t hevc_vps[8] = {0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60};
    uint8_t hevc_sps[18] = {0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
                            0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78};
    uint8_t hevc_pps[4] = {0x44, 0x01, 0xc1, 0x73};

    char path[] = "/tmp/miro_ego_cap01_ps_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);

    miro_ego_video_ps_t valid_h264 = {
        .sps = h264_sps, .sps_len = sizeof(h264_sps),
        .pps = h264_pps, .pps_len = sizeof(h264_pps),
    };
    miro_ego_video_ps_t valid_hevc = {
        .vps = hevc_vps, .vps_len = sizeof(hevc_vps),
        .sps = hevc_sps, .sps_len = sizeof(hevc_sps),
        .pps = hevc_pps, .pps_len = sizeof(hevc_pps),
    };
    assert(miro_ego_video_ps_is_complete(0, &valid_h264) == 1);
    assert(miro_ego_video_ps_is_complete(1, &valid_hevc) == 1);

    /* Clone produces independent deep copy */
    miro_ego_video_ps_t cloned = {0};
    assert(miro_ego_video_ps_clone(&valid_hevc, &cloned) == 0);
    assert(cloned.vps != valid_hevc.vps && cloned.vps_len == sizeof(hevc_vps));
    assert(cloned.sps != valid_hevc.sps && cloned.sps_len == sizeof(hevc_sps));
    assert(cloned.pps != valid_hevc.pps && cloned.pps_len == sizeof(hevc_pps));
    assert(memcmp(cloned.vps, hevc_vps, sizeof(hevc_vps)) == 0);
    assert(memcmp(cloned.sps, hevc_sps, sizeof(hevc_sps)) == 0);
    assert(memcmp(cloned.pps, hevc_pps, sizeof(hevc_pps)) == 0);
    miro_ego_video_ps_free(&cloned);

    /* H.264: fail closed on missing SPS, short SPS (<4B), or missing PPS (no dummy Baseline 3.0) */
    miro_ego_fmp4_t mx;
    miro_ego_bbuf_t hdr = {0};
    assert(miro_ego_fmp4_init(&mx, fd, 0, 0, 64, 32, 48000u) == 0);
    miro_ego_video_ps_t h264_no_sps[2] = {
        {.sps = NULL, .sps_len = 0u, .pps = h264_pps, .pps_len = sizeof(h264_pps)},
        valid_h264,
    };
    assert(miro_ego_fmp4_build_header(&mx, h264_no_sps, &hdr, 0) == -1);
    miro_ego_video_ps_t h264_short_sps[2] = {
        {.sps = h264_sps, .sps_len = 3u, .pps = h264_pps, .pps_len = sizeof(h264_pps)},
        valid_h264,
    };
    assert(miro_ego_fmp4_build_header(&mx, h264_short_sps, &hdr, 0) == -1);
    miro_ego_video_ps_t h264_no_pps[2] = {
        valid_h264,
        {.sps = h264_sps, .sps_len = sizeof(h264_sps), .pps = NULL, .pps_len = 0u},
    };
    assert(miro_ego_fmp4_build_header(&mx, h264_no_pps, &hdr, 0) == -1);
    miro_ego_fmp4_destroy(&mx);

    /* HEVC: fail closed on empty PS, missing VPS, missing SPS, or missing PPS (no n_arrays=0) */
    assert(miro_ego_fmp4_init(&mx, fd, 1, 0, 64, 32, 48000u) == 0);
    miro_ego_video_ps_t hevc_empty[2] = {{0}, {0}};
    assert(miro_ego_fmp4_build_header(&mx, hevc_empty, &hdr, 0) == -1);
    miro_ego_video_ps_t hevc_no_vps[2] = {
        {.vps = NULL, .vps_len = 0u, .sps = hevc_sps, .sps_len = sizeof(hevc_sps),
         .pps = hevc_pps, .pps_len = sizeof(hevc_pps)},
        valid_hevc,
    };
    assert(miro_ego_fmp4_build_header(&mx, hevc_no_vps, &hdr, 0) == -1);
    miro_ego_video_ps_t hevc_no_sps[2] = {
        valid_hevc,
        {.vps = hevc_vps, .vps_len = sizeof(hevc_vps), .sps = NULL, .sps_len = 0u,
         .pps = hevc_pps, .pps_len = sizeof(hevc_pps)},
    };
    assert(miro_ego_fmp4_build_header(&mx, hevc_no_sps, &hdr, 0) == -1);
    miro_ego_video_ps_t hevc_no_pps[2] = {
        {.vps = hevc_vps, .vps_len = sizeof(hevc_vps), .sps = hevc_sps, .sps_len = sizeof(hevc_sps),
         .pps = hevc_pps, .pps_len = 1u},
        valid_hevc,
    };
    assert(miro_ego_fmp4_build_header(&mx, hevc_no_pps, &hdr, 0) == -1);
    miro_ego_fmp4_destroy(&mx);

    miro_ego_bbuf_free(&hdr);
    close(fd);
    unlink(path);
}

static void test_fmp4_single_sbs_3track_and_2track(void)
{
    static const uint8_t h265_idr[] = {
        0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60,
        0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78,
        0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73,
        0, 0, 0, 1, 0x26, 0x01, 0xaf, 0x09,
    };
    int layout_flag = -1;
    assert(miro_ego_parse_video_layout("side-by-side", &layout_flag) == 0 && layout_flag == 1);
    assert(miro_ego_parse_video_layout("split-eyes", &layout_flag) == 0 && layout_flag == 0);
    assert(miro_ego_parse_video_layout("unknown", &layout_flag) == -1);
    assert(miro_ego_parse_video_layout(NULL, &layout_flag) == -1);

    for (int has_audio = 0; has_audio <= 1; has_audio += 1) {
        char path[] = "/tmp/miro_ego_fmp4_sbs_XXXXXX";
        int fd = mkstemp(path);
        assert(fd >= 0);

        miro_ego_fmp4_t bad_mx;
        assert(miro_ego_fmp4_init_ex(&bad_mx, fd, 1, 0, has_audio, 3840, 1080, 48000u) == -1);
        assert(miro_ego_fmp4_init_ex(&bad_mx, fd, 1, 3, has_audio, 3840, 1080, 48000u) == -1);

        miro_ego_video_ps_t ps[2] = {{0}, {0}};
        miro_ego_bbuf_t avcc = {0};
        int is_idr = 0;
        assert(miro_ego_annexb_to_avcc(1, h265_idr, sizeof(h265_idr), &ps[0], &avcc, &is_idr) == 0);
        assert(is_idr == 1);

        miro_ego_fmp4_t mx;
        assert(miro_ego_fmp4_init_ex(&mx, fd, 1, 1, has_audio, 3840, 1080, 48000u) == 0);
        assert(mx.video_tracks == 1);
        assert(mx.num_tracks == (has_audio ? 3 : 2));
        /* ps[1] intentionally empty — single-video build_header only requires ps[0]! */
        assert(miro_ego_fmp4_write_header(&mx, ps) == 0);

        const uint8_t fake_flac[8] = {0xff, 0xf9, 0x7a, 0x18, 0x00, 0x00, 0x00, 0x00};
        const char *meta = "{\"seq\":0,\"imu\":[]}";
        assert(miro_ego_fmp4_push_sample(&mx, 0, 1600u, avcc.data,
                                         (uint32_t)avcc.len, 0x02000000u) == 0);
        if (has_audio) {
            assert(miro_ego_fmp4_push_sample(&mx, 1, 1600u, fake_flac,
                                             sizeof(fake_flac), 0x02000000u) == 0);
            assert(miro_ego_fmp4_push_sample(&mx, 2, 1600u, (const uint8_t *)meta,
                                             (uint32_t)strlen(meta), 0x02000000u) == 0);
        } else {
            assert(miro_ego_fmp4_push_sample(&mx, 1, 1600u, (const uint8_t *)meta,
                                             (uint32_t)strlen(meta), 0x02000000u) == 0);
        }

        miro_ego_bbuf_t frag = {0};
        uint64_t frag_off = 0u, frag_dur = 0u;
        assert(miro_ego_fmp4_build_fragment(&mx, &frag, &frag_off, &frag_dur) == 0);
        assert(frag.len > 0u && frag_dur == 1600u);
        assert(write(fd, frag.data, frag.len) == (ssize_t)frag.len);

        miro_ego_bbuf_t mfra = {0};
        assert(miro_ego_fmp4_build_mfra(&mx, &mfra) == 0);
        size_t off = 8u;
        int tfra_count = 0;
        while (off + 8u <= mfra.len) {
            uint32_t bsz = get_be32(mfra.data + off);
            assert(bsz >= 8u && off + bsz <= mfra.len);
            if (memcmp(mfra.data + off + 4u, "tfra", 4) == 0) {
                uint32_t tid = get_be32(mfra.data + off + 12u);
                assert(tid == 1u);
                assert(mfra.data[off + 24u + 16u] == 1u);
                tfra_count += 1;
            }
            off += bsz;
        }
        assert(tfra_count == 1);
        assert(write(fd, mfra.data, mfra.len) == (ssize_t)mfra.len);
        close(fd);

        uint8_t file_buf[4096];
        size_t total = read_file_bytes(path, file_buf, sizeof(file_buf));
        assert(memmem(file_buf, total, "hvcC", 4) != NULL);
        assert(memmem(file_buf, total, "mett", 4) != NULL);
        assert((memmem(file_buf, total, "dfLa", 4) != NULL) == (has_audio != 0));

        miro_ego_bbuf_free(&frag);
        miro_ego_bbuf_free(&mfra);
        miro_ego_bbuf_free(&avcc);
        miro_ego_video_ps_free(&ps[0]);
        miro_ego_fmp4_destroy(&mx);
        unlink(path);
    }
}

int main(void)
{
    test_nv12_split_and_preview();
    test_flac_frame_encoding();
    test_fmp4_writer_h264_and_hevc();
    test_fmp4_single_sbs_3track_and_2track();
    test_cap01_fmp4_rejects_incomplete_ps_and_clones_cleanly();
    test_streaming_fmp4_sha256_matches_disk();
    test_idr_detection();
    test_json_escaping_and_cli();
    test_packet_queue();
    printf("test_pipeline_helpers: PASS (NV12 split + preview + FLAC + fMP4 H.264/HEVC + CAP-01 PS fail-closed + stream SHA256 + IDR + JSON + queue)\n");
    return 0;
}
