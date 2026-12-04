#include "miro_ego_split.h"

#include <string.h>

#if defined(__ARM_NEON) || defined(__ARM_NEON__)
#include <arm_neon.h>
#endif

static inline void prefetch_read(const void *addr)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin_prefetch(addr, 0, 0);
#else
    (void)addr;
#endif
}

static inline void copy_row_fast(uint8_t *dst, const uint8_t *src, size_t width)
{
#if defined(__aarch64__)
    size_t offset = 0;
    if (((((uintptr_t)src) | ((uintptr_t)dst)) & 15u) == 0u && width >= 64u) {
        /* Fused AArch64 non-temporal streaming loop (ldnp/stnp + prfm pldl1strm)
         * avoids polluting Cortex-A55 L1D/L3 caches during 186 MiB/s NV12 stereo
         * splits and uses a single loop-level memory barrier. */
        const uint8_t *s = src;
        uint8_t *d = dst;
        size_t blocks = width / 64u;
        offset = blocks * 64u;
        __asm__ volatile(
            "1:\n\t"
            "prfm pldl1strm, [%[s], #256]\n\t"
            "ldnp q0, q1, [%[s]]\n\t"
            "ldnp q2, q3, [%[s], #32]\n\t"
            "add %[s], %[s], #64\n\t"
            "stnp q0, q1, [%[d]]\n\t"
            "stnp q2, q3, [%[d], #32]\n\t"
            "add %[d], %[d], #64\n\t"
            "subs %[n], %[n], #1\n\t"
            "b.ne 1b\n\t"
            : [s] "+r"(s), [d] "+r"(d), [n] "+r"(blocks)
            :
            : "v0", "v1", "v2", "v3", "cc", "memory");
    } else if ((((uintptr_t)dst) & 15u) == 0u && width >= 64u) {
        const uint8_t *s = src;
        uint8_t *d = dst;
        size_t blocks = width / 64u;
        offset = blocks * 64u;
        __asm__ volatile(
            "1:\n\t"
            "prfm pldl1strm, [%[s], #256]\n\t"
            "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%[s]], #64\n\t"
            "stnp q0, q1, [%[d]]\n\t"
            "stnp q2, q3, [%[d], #32]\n\t"
            "add %[d], %[d], #64\n\t"
            "subs %[n], %[n], #1\n\t"
            "b.ne 1b\n\t"
            : [s] "+r"(s), [d] "+r"(d), [n] "+r"(blocks)
            :
            : "v0", "v1", "v2", "v3", "cc", "memory");
    } else {
        while (width - offset >= 64u) {
            if (offset + 256u < width) {
                prefetch_read(src + offset + 256u);
            }
            uint8x16_t v0 = vld1q_u8(src + offset);
            uint8x16_t v1 = vld1q_u8(src + offset + 16u);
            uint8x16_t v2 = vld1q_u8(src + offset + 32u);
            uint8x16_t v3 = vld1q_u8(src + offset + 48u);
            vst1q_u8(dst + offset, v0);
            vst1q_u8(dst + offset + 16u, v1);
            vst1q_u8(dst + offset + 32u, v2);
            vst1q_u8(dst + offset + 48u, v3);
            offset += 64u;
        }
    }
    while (width - offset >= 16u) {
        uint8x16_t v = vld1q_u8(src + offset);
        vst1q_u8(dst + offset, v);
        offset += 16u;
    }
    if (offset < width) {
        memcpy(dst + offset, src + offset, width - offset);
    }
#elif defined(__ARM_NEON) || defined(__ARM_NEON__)
    size_t offset = 0;
    while (width - offset >= 64u) {
        if (offset + 256u < width) {
            prefetch_read(src + offset + 256u);
        }
        uint8x16_t v0 = vld1q_u8(src + offset);
        uint8x16_t v1 = vld1q_u8(src + offset + 16u);
        uint8x16_t v2 = vld1q_u8(src + offset + 32u);
        uint8x16_t v3 = vld1q_u8(src + offset + 48u);
        vst1q_u8(dst + offset, v0);
        vst1q_u8(dst + offset + 16u, v1);
        vst1q_u8(dst + offset + 32u, v2);
        vst1q_u8(dst + offset + 48u, v3);
        offset += 64u;
    }
    while (width - offset >= 16u) {
        uint8x16_t v = vld1q_u8(src + offset);
        vst1q_u8(dst + offset, v);
        offset += 16u;
    }
    if (offset < width) {
        memcpy(dst + offset, src + offset, width - offset);
    }
#else
    memcpy(dst, src, width);
#endif
}

static inline void streaming_store_fence(void)
{
#if defined(__aarch64__)
    __asm__ volatile("dmb ish" : : : "memory");
#endif
}

static int validate_nv12_src_bounds(const miro_ego_nv12_frame_t *src,
                                    int src_stride,
                                    int height)
{
    const uint64_t total_rows = (uint64_t)height + (uint64_t)height / 2ULL;
    if ((uint64_t)src_stride > UINT64_MAX / total_rows) {
        return -1;
    }
    const uint64_t src_y_bytes = (uint64_t)src_stride * (uint64_t)height;
    const uint64_t src_uv_bytes = (uint64_t)src_stride * ((uint64_t)height / 2ULL);
    uint64_t required_bytes = (uint64_t)src_stride * total_rows;

    const uintptr_t y_addr = (uintptr_t)src->y;
    const uintptr_t uv_addr = (uintptr_t)src->uv;
    if (uv_addr >= y_addr && (uint64_t)(uv_addr - y_addr) <= (uint64_t)src->size) {
        const uint64_t uv_offset = (uint64_t)(uv_addr - y_addr);
        if (uv_offset < src_y_bytes || uv_offset > UINT64_MAX - src_uv_bytes) {
            return -1;
        }
        required_bytes = uv_offset + src_uv_bytes;
    }
    if (required_bytes > (uint64_t)src->size) {
        return -1;
    }
    return 0;
}

static int compute_nv12_dst_bytes(const miro_ego_nv12_frame_t *dst,
                                  int dst_stride,
                                  int height,
                                  uint32_t target_capacity,
                                  uint64_t *out_bytes)
{
    const uint64_t total_rows = (uint64_t)height + (uint64_t)height / 2ULL;
    if ((uint64_t)dst_stride > UINT64_MAX / total_rows) {
        return -1;
    }
    const uint64_t dst_y_bytes = (uint64_t)dst_stride * (uint64_t)height;
    const uint64_t dst_uv_bytes = (uint64_t)dst_stride * ((uint64_t)height / 2ULL);
    uint64_t dst_bytes = (uint64_t)dst_stride * total_rows;

    const uintptr_t y_addr = (uintptr_t)dst->y;
    const uintptr_t uv_addr = (uintptr_t)dst->uv;
    if (uv_addr >= y_addr && (uint64_t)(uv_addr - y_addr) <= (uint64_t)target_capacity) {
        const uint64_t uv_offset = (uint64_t)(uv_addr - y_addr);
        if (uv_offset < dst_y_bytes || uv_offset > UINT64_MAX - dst_uv_bytes) {
            return -1;
        }
        dst_bytes = uv_offset + dst_uv_bytes;
    }
    if (dst_bytes > (uint64_t)target_capacity || dst_bytes > UINT32_MAX) {
        return -1;
    }
    *out_bytes = dst_bytes;
    return 0;
}

int miro_ego_split_eye_nv12(const miro_ego_nv12_frame_t *src,
                            miro_ego_nv12_frame_t *dst,
                            int eye_width,
                            int height,
                            int x_offset)
{
    if (dst == NULL) {
        return -1;
    }
    const uint32_t target_capacity = dst->size;
    dst->size = 0;

    if (src == NULL ||
        eye_width <= 0 || height <= 0 ||
        (height % 2) != 0 || (eye_width % 2) != 0 ||
        x_offset < 0 || (x_offset % 2) != 0 ||
        src->y == NULL || src->uv == NULL ||
        dst->y == NULL || dst->uv == NULL) {
        return -1;
    }

    const int src_stride = src->stride > 0 ? src->stride : src->width;
    const int dst_stride = dst->stride > 0 ? dst->stride : eye_width;
    if (src_stride <= 0 || dst_stride <= 0 ||
        x_offset > src_stride - eye_width || dst_stride < eye_width) {
        return -1;
    }

    uint64_t dst_bytes = 0;
    if (validate_nv12_src_bounds(src, src_stride, height) != 0 ||
        compute_nv12_dst_bytes(dst, dst_stride, height, target_capacity, &dst_bytes) != 0) {
        return -1;
    }

    const uint8_t *src_y = src->y + (size_t)x_offset;
    const uint8_t *src_uv = src->uv + (size_t)x_offset;
    uint8_t *dst_y = dst->y;
    uint8_t *dst_uv = dst->uv;
    const size_t copy_len = (size_t)eye_width;
    const size_t s_stride = (size_t)src_stride;
    const size_t d_stride = (size_t)dst_stride;

    for (int row = 0; row < height; row += 1) {
        const uint8_t *src_row = src_y + (size_t)row * s_stride;
        if (row + 1 < height) {
            prefetch_read(src_row + s_stride);
        }
        copy_row_fast(dst_y + (size_t)row * d_stride, src_row, copy_len);
    }

    const int chroma_rows = height / 2;
    for (int row = 0; row < chroma_rows; row += 1) {
        const uint8_t *src_row = src_uv + (size_t)row * s_stride;
        if (row + 1 < chroma_rows) {
            prefetch_read(src_row + s_stride);
        }
        copy_row_fast(dst_uv + (size_t)row * d_stride, src_row, copy_len);
    }

    streaming_store_fence();

    dst->width = eye_width;
    dst->height = height;
    dst->size = (uint32_t)dst_bytes;
    return 0;
}

int miro_ego_split_stereo_nv12(const miro_ego_nv12_frame_t *src,
                               miro_ego_nv12_frame_t *left_dst,
                               miro_ego_nv12_frame_t *right_dst)
{
    uint32_t left_capacity = 0u;
    uint32_t right_capacity = 0u;
    if (left_dst != NULL) {
        left_capacity = left_dst->size;
        left_dst->size = 0u;
    }
    if (right_dst != NULL) {
        right_capacity = right_dst->size;
        right_dst->size = 0u;
    }
    if (src == NULL || left_dst == NULL || right_dst == NULL ||
        src->width <= 0 || (src->width % 4) != 0 ||
        src->height <= 0 || (src->height % 2) != 0 ||
        src->y == NULL || src->uv == NULL ||
        left_dst->y == NULL || left_dst->uv == NULL ||
        right_dst->y == NULL || right_dst->uv == NULL) {
        return -1;
    }

    const int eye_width = src->width / 2;
    const int height = src->height;
    const int src_stride = src->stride > 0 ? src->stride : src->width;
    const int left_stride = left_dst->stride > 0 ? left_dst->stride : eye_width;
    const int right_stride = right_dst->stride > 0 ? right_dst->stride : eye_width;
    if (src_stride < src->width || left_stride < eye_width || right_stride < eye_width) {
        return -1;
    }

    uint64_t left_bytes = 0ULL;
    uint64_t right_bytes = 0ULL;
    if (validate_nv12_src_bounds(src, src_stride, height) != 0 ||
        compute_nv12_dst_bytes(left_dst, left_stride, height, left_capacity, &left_bytes) != 0 ||
        compute_nv12_dst_bytes(right_dst, right_stride, height, right_capacity, &right_bytes) != 0) {
        return -1;
    }

    const size_t copy_len = (size_t)eye_width;
    const size_t s_stride = (size_t)src_stride;
    const size_t l_stride = (size_t)left_stride;
    const size_t r_stride = (size_t)right_stride;
    const uint8_t *src_y = src->y;
    const uint8_t *src_uv = src->uv;
    uint8_t *l_y = left_dst->y;
    uint8_t *r_y = right_dst->y;
    uint8_t *l_uv = left_dst->uv;
    uint8_t *r_uv = right_dst->uv;

    /* Single linear pass over Y plane: reads each full 3840B SBS row once sequentially. */
    for (int row = 0; row < height; row += 1) {
        const uint8_t *s_row = src_y + (size_t)row * s_stride;
        if (row + 1 < height) {
            prefetch_read(s_row + s_stride);
        }
        copy_row_fast(l_y + (size_t)row * l_stride, s_row, copy_len);
        copy_row_fast(r_y + (size_t)row * r_stride, s_row + copy_len, copy_len);
    }

    /* Single linear pass over UV plane. */
    const int chroma_rows = height / 2;
    for (int row = 0; row < chroma_rows; row += 1) {
        const uint8_t *s_row = src_uv + (size_t)row * s_stride;
        if (row + 1 < chroma_rows) {
            prefetch_read(s_row + s_stride);
        }
        copy_row_fast(l_uv + (size_t)row * l_stride, s_row, copy_len);
        copy_row_fast(r_uv + (size_t)row * r_stride, s_row + copy_len, copy_len);
    }

    streaming_store_fence();

    left_dst->width = eye_width;
    left_dst->height = height;
    left_dst->size = (uint32_t)left_bytes;
    right_dst->width = eye_width;
    right_dst->height = height;
    right_dst->size = (uint32_t)right_bytes;
    return 0;
}

int miro_ego_downscale_nv12_half(const miro_ego_nv12_frame_t *src,
                                 miro_ego_nv12_frame_t *dst)
{
    if (dst == NULL) {
        return -1;
    }
    const uint32_t target_capacity = dst->size;
    dst->size = 0;

    if (src == NULL ||
        src->width <= 0 || src->height <= 0 ||
        (src->width % 4) != 0 || (src->height % 4) != 0 ||
        src->y == NULL || src->uv == NULL ||
        dst->y == NULL || dst->uv == NULL) {
        return -1;
    }

    const int dst_w = src->width / 2;
    const int dst_h = src->height / 2;
    const int src_stride = src->stride > 0 ? src->stride : src->width;
    const int dst_stride = dst->stride > 0 ? dst->stride : dst_w;
    if (src_stride < src->width || dst_stride < dst_w) {
        return -1;
    }

    uint64_t dst_bytes = 0;
    if (validate_nv12_src_bounds(src, src_stride, src->height) != 0 ||
        compute_nv12_dst_bytes(dst, dst_stride, dst_h, target_capacity, &dst_bytes) != 0) {
        return -1;
    }

    /* 2x2 luma box filter (NEON vpaddlq_u8 + vrshrn_n_u16 matches scalar (sum + 2) >> 2 bit-for-bit) */
    for (int y = 0; y < dst_h; y += 1) {
        const uint8_t *r0 = src->y + (size_t)(y * 2) * (size_t)src_stride;
        const uint8_t *r1 = r0 + (size_t)src_stride;
        uint8_t *out = dst->y + (size_t)y * (size_t)dst_stride;
        int x = 0;
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
        for (; x + 8 <= dst_w; x += 8) {
            uint16x8_t p0 = vpaddlq_u8(vld1q_u8(r0 + (size_t)x * 2u));
            uint16x8_t p1 = vpaddlq_u8(vld1q_u8(r1 + (size_t)x * 2u));
            uint8x8_t avg = vrshrn_n_u16(vaddq_u16(p0, p1), 2);
            vst1_u8(out + x, avg);
        }
#endif
        for (; x < dst_w; x += 1) {
            const unsigned sum = (unsigned)r0[x * 2] + (unsigned)r0[x * 2 + 1] +
                                 (unsigned)r1[x * 2] + (unsigned)r1[x * 2 + 1] + 2u;
            out[x] = (uint8_t)(sum >> 2);
        }
    }

    /* 2x2 interleaved UV box filter (preserving U/V pair lanes) */
    const int dst_uv_h = dst_h / 2;
    const int dst_uv_pairs = dst_w / 2;
    for (int y = 0; y < dst_uv_h; y += 1) {
        const uint8_t *r0 = src->uv + (size_t)(y * 2) * (size_t)src_stride;
        const uint8_t *r1 = r0 + (size_t)src_stride;
        uint8_t *out = dst->uv + (size_t)y * (size_t)dst_stride;
        int p = 0;
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
        for (; p + 8 <= dst_uv_pairs; p += 8) {
            const size_t sx = (size_t)p * 4u;
            uint8x16x2_t uv0 = vld2q_u8(r0 + sx);
            uint8x16x2_t uv1 = vld2q_u8(r1 + sx);
            uint16x8_t u_sum = vaddq_u16(vpaddlq_u8(uv0.val[0]), vpaddlq_u8(uv1.val[0]));
            uint16x8_t v_sum = vaddq_u16(vpaddlq_u8(uv0.val[1]), vpaddlq_u8(uv1.val[1]));
            uint8x8x2_t out_uv;
            out_uv.val[0] = vrshrn_n_u16(u_sum, 2);
            out_uv.val[1] = vrshrn_n_u16(v_sum, 2);
            vst2_u8(out + (size_t)p * 2u, out_uv);
        }
#endif
        for (; p < dst_uv_pairs; p += 1) {
            const size_t sx = (size_t)p * 4u;
            const unsigned u_sum = (unsigned)r0[sx] + (unsigned)r0[sx + 2u] +
                                   (unsigned)r1[sx] + (unsigned)r1[sx + 2u] + 2u;
            const unsigned v_sum = (unsigned)r0[sx + 1u] + (unsigned)r0[sx + 3u] +
                                   (unsigned)r1[sx + 1u] + (unsigned)r1[sx + 3u] + 2u;
            out[p * 2] = (uint8_t)(u_sum >> 2);
            out[p * 2 + 1] = (uint8_t)(v_sum >> 2);
        }
    }

    dst->width = dst_w;
    dst->height = dst_h;
    dst->size = (uint32_t)dst_bytes;
    return 0;
}

static int cpu_split_eye(void *ctx,
                         const miro_ego_nv12_frame_t *src,
                         miro_ego_nv12_frame_t *dst,
                         int eye_width,
                         int height,
                         int x_offset)
{
    (void)ctx;
    return miro_ego_split_eye_nv12(src, dst, eye_width, height, x_offset);
}

static int cpu_split_stereo(void *ctx,
                            const miro_ego_nv12_frame_t *src,
                            miro_ego_nv12_frame_t *left_dst,
                            miro_ego_nv12_frame_t *right_dst,
                            miro_ego_nv12_frame_t *preview_dst)
{
    (void)ctx;
    if (miro_ego_split_stereo_nv12(src, left_dst, right_dst) != 0) {
        return -1;
    }
    if (preview_dst != NULL) {
        /* Downscale directly from the left half of `src` rather than reading back
         * from `left_dst` (which was just written with non-temporal `stnp` stores). */
        miro_ego_nv12_frame_t left_src_view = {
            .y = src->y,
            .uv = src->uv,
            .width = src->width / 2,
            .height = src->height,
            .stride = src->stride > 0 ? src->stride : src->width,
            .size = src->size,
        };
        if (miro_ego_downscale_nv12_half(&left_src_view, preview_dst) != 0) {
            return -1;
        }
    }
    return 0;
}

static const miro_ego_split_ops_t CPU_SPLIT_OPS = {
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
    .name = "cpu-neon",
#else
    .name = "cpu-scalar",
#endif
    .init = NULL,
    .split_eye = cpu_split_eye,
    .split_stereo = cpu_split_stereo,
    .destroy = NULL,
};

const miro_ego_split_ops_t *miro_ego_split_ops_cpu(void)
{
    return &CPU_SPLIT_OPS;
}
