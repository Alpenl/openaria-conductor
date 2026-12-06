/*
 * Pure-C ISO-BMFF 3/4-track fragmented MP4 (fMP4) writer + Annex-B helpers.
 */

#define _POSIX_C_SOURCE 200809L

#include "miro_ego_fmp4.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int bbuf_reserve_exact(miro_ego_bbuf_t *b, size_t need)
{
    if (need <= b->cap) {
        return 0;
    }
    uint8_t *p = realloc(b->data, need);
    if (p == NULL) {
        return -1;
    }
    b->data = p;
    b->cap = need;
    return 0;
}

static int bbuf_reserve(miro_ego_bbuf_t *b, size_t extra)
{
    if (extra > SIZE_MAX - b->len) {
        return -1;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) {
        return 0;
    }
    size_t ncap = b->cap ? b->cap * 2u : 4096u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    uint8_t *p = realloc(b->data, ncap);
    if (p == NULL) {
        return -1;
    }
    b->data = p;
    b->cap = ncap;
    return 0;
}

static int bbuf_u8(miro_ego_bbuf_t *b, uint8_t v)
{
    if (bbuf_reserve(b, 1u) != 0) {
        return -1;
    }
    b->data[b->len++] = v;
    return 0;
}

static int bbuf_u16(miro_ego_bbuf_t *b, uint16_t v)
{
    if (bbuf_reserve(b, 2u) != 0) {
        return -1;
    }
    b->data[b->len++] = (uint8_t)(v >> 8);
    b->data[b->len++] = (uint8_t)v;
    return 0;
}

static int bbuf_u24(miro_ego_bbuf_t *b, uint32_t v)
{
    if (bbuf_reserve(b, 3u) != 0) {
        return -1;
    }
    b->data[b->len++] = (uint8_t)(v >> 16);
    b->data[b->len++] = (uint8_t)(v >> 8);
    b->data[b->len++] = (uint8_t)v;
    return 0;
}

static int bbuf_u32(miro_ego_bbuf_t *b, uint32_t v)
{
    if (bbuf_reserve(b, 4u) != 0) {
        return -1;
    }
    b->data[b->len++] = (uint8_t)(v >> 24);
    b->data[b->len++] = (uint8_t)(v >> 16);
    b->data[b->len++] = (uint8_t)(v >> 8);
    b->data[b->len++] = (uint8_t)v;
    return 0;
}

static int bbuf_u64(miro_ego_bbuf_t *b, uint64_t v)
{
    if (bbuf_u32(b, (uint32_t)(v >> 32)) != 0 ||
        bbuf_u32(b, (uint32_t)(v & 0xffffffffu)) != 0) {
        return -1;
    }
    return 0;
}

static int bbuf_bytes(miro_ego_bbuf_t *b, const void *data, size_t len)
{
    if (len == 0u) {
        return 0;
    }
    if (bbuf_reserve(b, len) != 0) {
        return -1;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

static int bbuf_zeros(miro_ego_bbuf_t *b, size_t n)
{
    if (n == 0u) {
        return 0;
    }
    if (bbuf_reserve(b, n) != 0) {
        return -1;
    }
    memset(b->data + b->len, 0, n);
    b->len += n;
    return 0;
}

static int bbuf_fourcc(miro_ego_bbuf_t *b, const char tag[4])
{
    return bbuf_bytes(b, tag, 4u);
}

static size_t box_begin(miro_ego_bbuf_t *b, const char tag[4], int *err)
{
    size_t pos = b->len;
    if (bbuf_u32(b, 0u) != 0 || bbuf_fourcc(b, tag) != 0) {
        *err = 1;
    }
    return pos;
}

static void box_end(miro_ego_bbuf_t *b, size_t pos, int *err)
{
    if (*err != 0 || b->len < pos || (b->len - pos) > UINT32_MAX) {
        *err = 1;
        return;
    }
    uint32_t sz = (uint32_t)(b->len - pos);
    b->data[pos] = (uint8_t)(sz >> 24);
    b->data[pos + 1] = (uint8_t)(sz >> 16);
    b->data[pos + 2] = (uint8_t)(sz >> 8);
    b->data[pos + 3] = (uint8_t)sz;
}

static void write_matrix_unity(miro_ego_bbuf_t *b, int *err)
{
    if (bbuf_u32(b, 0x00010000u) != 0 || bbuf_u32(b, 0u) != 0 || bbuf_u32(b, 0u) != 0 ||
        bbuf_u32(b, 0u) != 0 || bbuf_u32(b, 0x00010000u) != 0 || bbuf_u32(b, 0u) != 0 ||
        bbuf_u32(b, 0u) != 0 || bbuf_u32(b, 0u) != 0 || bbuf_u32(b, 0x40000000u) != 0) {
        *err = 1;
    }
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int pwrite_all_fd(int fd, const uint8_t *buf, size_t len, off_t offset)
{
    size_t done = 0u;
    while (done < len) {
        ssize_t n = pwrite(fd, buf + done, len - done, offset + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

int miro_ego_video_ps_is_complete(int hevc, const miro_ego_video_ps_t *ps)
{
    if (ps == NULL) {
        return 0;
    }
    if (hevc) {
        return ps->vps != NULL && ps->vps_len >= 2u && ps->vps_len <= UINT16_MAX &&
               ps->sps != NULL && ps->sps_len >= 2u && ps->sps_len <= UINT16_MAX &&
               ps->pps != NULL && ps->pps_len >= 2u && ps->pps_len <= UINT16_MAX;
    }
    return ps->sps != NULL && ps->sps_len >= 4u && ps->sps_len <= UINT16_MAX &&
           ps->pps != NULL && ps->pps_len >= 1u && ps->pps_len <= UINT16_MAX;
}

int miro_ego_video_ps_clone(const miro_ego_video_ps_t *src, miro_ego_video_ps_t *dst)
{
    if (src == NULL || dst == NULL) {
        return -1;
    }
    memset(dst, 0, sizeof(*dst));
    if (src->sps != NULL && src->sps_len > 0u) {
        dst->sps = malloc(src->sps_len);
        if (dst->sps == NULL) {
            miro_ego_video_ps_free(dst);
            return -1;
        }
        memcpy(dst->sps, src->sps, src->sps_len);
        dst->sps_len = src->sps_len;
    }
    if (src->pps != NULL && src->pps_len > 0u) {
        dst->pps = malloc(src->pps_len);
        if (dst->pps == NULL) {
            miro_ego_video_ps_free(dst);
            return -1;
        }
        memcpy(dst->pps, src->pps, src->pps_len);
        dst->pps_len = src->pps_len;
    }
    if (src->vps != NULL && src->vps_len > 0u) {
        dst->vps = malloc(src->vps_len);
        if (dst->vps == NULL) {
            miro_ego_video_ps_free(dst);
            return -1;
        }
        memcpy(dst->vps, src->vps, src->vps_len);
        dst->vps_len = src->vps_len;
    }
    return 0;
}

void miro_ego_video_ps_free(miro_ego_video_ps_t *ps)
{
    if (ps == NULL) {
        return;
    }
    free(ps->sps);
    free(ps->pps);
    free(ps->vps);
    memset(ps, 0, sizeof(*ps));
}

int miro_ego_bbuf_append(miro_ego_bbuf_t *buf, const void *data, size_t len)
{
    if (buf == NULL || (len > 0u && data == NULL)) {
        return -1;
    }
    return bbuf_bytes(buf, data, len);
}

void miro_ego_bbuf_free(miro_ego_bbuf_t *buf)
{
    if (buf == NULL) {
        return;
    }
    free(buf->data);
    memset(buf, 0, sizeof(*buf));
}

static int find_annexb_start_code(const uint8_t *buf, size_t len, size_t from,
                                  size_t *out_pos, size_t *out_sc_len)
{
    /* Every Annex-B start code (`00 00 01` or `00 00 00 01`) ends with 0x01 at >= from + 2.
     * Using memchr leverages glibc AArch64 NEON SIMD scanning instead of byte-by-byte loops. */
    size_t search = from + 2u;
    while (search < len) {
        const uint8_t *hit = (const uint8_t *)memchr(buf + search, 0x01, len - search);
        if (hit == NULL) {
            return 0;
        }
        size_t idx = (size_t)(hit - buf);
        if (buf[idx - 1u] == 0u && buf[idx - 2u] == 0u) {
            if (idx >= from + 3u && buf[idx - 3u] == 0u) {
                *out_pos = idx - 3u;
                *out_sc_len = 4u;
            } else {
                *out_pos = idx - 2u;
                *out_sc_len = 3u;
            }
            return 1;
        }
        search = idx + 1u;
    }
    return 0;
}

int miro_ego_h264_has_idr(const unsigned char *data, size_t length)
{
    if (data == NULL || length < 4u) {
        return 0;
    }
    size_t i = 0u;
    size_t pos = 0u;
    size_t sc = 0u;
    while (find_annexb_start_code(data, length, i, &pos, &sc)) {
        size_t hdr = pos + sc;
        if (hdr < length && (data[hdr] & 0x1fu) == 5u) {
            return 1;
        }
        i = hdr + 1u;
    }
    return 0;
}

int miro_ego_h265_has_idr(const unsigned char *data, size_t length)
{
    if (data == NULL || length < 5u) {
        return 0;
    }
    size_t i = 0u;
    size_t pos = 0u;
    size_t sc = 0u;
    while (find_annexb_start_code(data, length, i, &pos, &sc)) {
        size_t hdr = pos + sc;
        if (hdr + 1u < length) {
            uint8_t nal_type = (uint8_t)((data[hdr] >> 1) & 0x3fu);
            uint8_t temporal_id = (uint8_t)(data[hdr + 1u] & 0x07u);
            if ((nal_type == 19u || nal_type == 20u) && temporal_id != 0u) {
                return 1;
            }
        }
        i = hdr + 1u;
    }
    return 0;
}

static int save_ps(uint8_t **dst, size_t *dst_len, const uint8_t *src, size_t len)
{
    if (len > UINT16_MAX) {
        return -1;
    }
    if (*dst != NULL || len == 0u) {
        return 0;
    }
    uint8_t *copy = malloc(len);
    if (copy == NULL) {
        return -1;
    }
    memcpy(copy, src, len);
    *dst = copy;
    *dst_len = len;
    return 0;
}

int miro_ego_annexb_append_avcc(int hevc, const uint8_t *in, size_t in_len,
                                miro_ego_video_ps_t *ps, miro_ego_bbuf_t *avcc_out,
                                int *out_is_idr, size_t *out_written_len)
{
    if (in == NULL || avcc_out == NULL) {
        return -1;
    }
    const size_t start_len = avcc_out->len;
    if (out_is_idr != NULL) {
        *out_is_idr = 0;
    }
    if (out_written_len != NULL) {
        *out_written_len = 0u;
    }

    size_t pos = 0u;
    size_t sc = 0u;
    if (!find_annexb_start_code(in, in_len, 0u, &pos, &sc)) {
        return 0;
    }
    /* Pre-reserve once for the typical AVCC size (<= in_len + small start-code delta)
     * to avoid repeated reallocs across multi-NAL packets. */
    if (in_len <= SIZE_MAX - 16u && bbuf_reserve(avcc_out, in_len + 16u) != 0) {
        return -1;
    }
    for (;;) {
        size_t hdr = pos + sc;
        if (hdr >= in_len) {
            break;
        }
        size_t next_pos = in_len;
        size_t next_sc = 0u;
        int has_next = (hdr + 1u < in_len) &&
                       find_annexb_start_code(in, in_len, hdr + 1u, &next_pos, &next_sc);
        size_t next = has_next ? next_pos : in_len;
        size_t nal_len = next - hdr;
        if (nal_len > 0u) {
            if (!hevc) {
                uint8_t nt = (uint8_t)(in[hdr] & 0x1fu);
                if (nt == 7u && ps != NULL) {
                    if (save_ps(&ps->sps, &ps->sps_len, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                } else if (nt == 8u && ps != NULL) {
                    if (save_ps(&ps->pps, &ps->pps_len, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                } else if (nt != 7u && nt != 8u) {
                    if (nt == 5u && out_is_idr != NULL) {
                        *out_is_idr = 1;
                    }
                    if (nal_len > UINT32_MAX ||
                        bbuf_u32(avcc_out, (uint32_t)nal_len) != 0 ||
                        bbuf_bytes(avcc_out, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                }
            } else {
                uint8_t nt = (uint8_t)((in[hdr] >> 1) & 0x3fu);
                if (nt == 32u && ps != NULL) {
                    if (save_ps(&ps->vps, &ps->vps_len, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                } else if (nt == 33u && ps != NULL) {
                    if (save_ps(&ps->sps, &ps->sps_len, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                } else if (nt == 34u && ps != NULL) {
                    if (save_ps(&ps->pps, &ps->pps_len, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                } else if (nt != 32u && nt != 33u && nt != 34u) {
                    if ((nt == 19u || nt == 20u) && nal_len >= 2u &&
                        (in[hdr + 1u] & 0x07u) != 0u && out_is_idr != NULL) {
                        *out_is_idr = 1;
                    }
                    if (nal_len > UINT32_MAX ||
                        bbuf_u32(avcc_out, (uint32_t)nal_len) != 0 ||
                        bbuf_bytes(avcc_out, in + hdr, nal_len) != 0) {
                        avcc_out->len = start_len;
                        return -1;
                    }
                }
            }
        }
        if (!has_next) {
            break;
        }
        pos = next_pos;
        sc = next_sc;
    }
    if (out_written_len != NULL) {
        *out_written_len = avcc_out->len - start_len;
    }
    return 0;
}

int miro_ego_annexb_to_avcc(int hevc, const uint8_t *in, size_t in_len,
                            miro_ego_video_ps_t *ps, miro_ego_bbuf_t *avcc_out,
                            int *out_is_idr)
{
    if (avcc_out == NULL) {
        return -1;
    }
    avcc_out->len = 0u;
    return miro_ego_annexb_append_avcc(hevc, in, in_len, ps, avcc_out, out_is_idr, NULL);
}

static size_t rbsp_strip_emulation(const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t out_cap)
{
    size_t o = 0u;
    for (size_t i = 0u; i < in_len && o < out_cap; i += 1u) {
        if (i + 2u < in_len && in[i] == 0u && in[i + 1u] == 0u && in[i + 2u] == 3u) {
            out[o++] = 0u;
            if (o < out_cap) {
                out[o++] = 0u;
            }
            i += 2u;
        } else {
            out[o++] = in[i];
        }
    }
    return o;
}

static void write_colr_nclx(miro_ego_bbuf_t *b, int *err)
{
    size_t colr = box_begin(b, "colr", err);
    if (bbuf_fourcc(b, "nclx") != 0 ||
        bbuf_u16(b, 2u) != 0 || /* colour_primaries: unspecified */
        bbuf_u16(b, 2u) != 0 || /* transfer_characteristics: unspecified */
        bbuf_u16(b, 2u) != 0 || /* matrix_coefficients: unspecified */
        bbuf_u8(b, 0x80u) != 0) { /* full_range_flag = 1 */
        *err = 1;
    }
    box_end(b, colr, err);
}

static void write_avc1_sample_entry(miro_ego_bbuf_t *b, int vw, int vh,
                                    const miro_ego_video_ps_t *ps, int *err)
{
    if (!miro_ego_video_ps_is_complete(0, ps)) {
        *err = 1;
        return;
    }
    const uint8_t *sps = ps->sps;
    size_t sps_len = ps->sps_len;
    const uint8_t *pps = ps->pps;
    size_t pps_len = ps->pps_len;

    size_t avc1 = box_begin(b, "avc1", err);
    if (bbuf_zeros(b, 6u) != 0 || bbuf_u16(b, 1u) != 0 || bbuf_zeros(b, 16u) != 0 ||
        bbuf_u16(b, (uint16_t)vw) != 0 || bbuf_u16(b, (uint16_t)vh) != 0 ||
        bbuf_u32(b, 0x00480000u) != 0 || bbuf_u32(b, 0x00480000u) != 0 ||
        bbuf_u32(b, 0u) != 0 || bbuf_u16(b, 1u) != 0 || bbuf_zeros(b, 32u) != 0 ||
        bbuf_u16(b, 0x0018u) != 0 || bbuf_u16(b, 0xffffu) != 0) {
        *err = 1;
    }

    size_t avcc = box_begin(b, "avcC", err);
    if (bbuf_u8(b, 1u) != 0 || bbuf_u8(b, sps[1]) != 0 ||
        bbuf_u8(b, sps[2]) != 0 || bbuf_u8(b, sps[3]) != 0 ||
        bbuf_u8(b, 0xffu) != 0 || bbuf_u8(b, 0xe1u) != 0 ||
        bbuf_u16(b, (uint16_t)sps_len) != 0 || bbuf_bytes(b, sps, sps_len) != 0 ||
        bbuf_u8(b, 1u) != 0 ||
        bbuf_u16(b, (uint16_t)pps_len) != 0 || bbuf_bytes(b, pps, pps_len) != 0) {
        *err = 1;
    }
    box_end(b, avcc, err);

    write_colr_nclx(b, err);
    box_end(b, avc1, err);
}

static void write_hvc1_sample_entry(miro_ego_bbuf_t *b, int vw, int vh,
                                    const miro_ego_video_ps_t *ps, int *err)
{
    if (!miro_ego_video_ps_is_complete(1, ps)) {
        *err = 1;
        return;
    }
    uint8_t ptl_profile = 0x01u; /* Main */
    uint8_t ptl_compat[4] = {0x60u, 0x00u, 0x00u, 0x00u};
    uint8_t ptl_constr[6] = {0xb0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
    uint8_t ptl_level = 120u; /* Level 4.0 */
    uint8_t num_temporal_layers = 1u;
    uint8_t temporal_nested = 1u;

    if (ps->sps != NULL && ps->sps_len >= 15u) {
        uint8_t rbsp[128] = {0};
        size_t rlen = rbsp_strip_emulation(ps->sps, ps->sps_len, rbsp, sizeof(rbsp));
        if (rlen >= 15u) {
            uint8_t max_sub_minus1 = (uint8_t)((rbsp[2] >> 1) & 0x07u);
            num_temporal_layers = (uint8_t)(max_sub_minus1 + 1u);
            temporal_nested = (uint8_t)(rbsp[2] & 0x01u);
            ptl_profile = rbsp[3];
            memcpy(ptl_compat, rbsp + 4u, 4u);
            memcpy(ptl_constr, rbsp + 8u, 6u);
            ptl_level = rbsp[14];
        }
    }

    size_t hvc1 = box_begin(b, "hvc1", err);
    if (bbuf_zeros(b, 6u) != 0 || bbuf_u16(b, 1u) != 0 || bbuf_zeros(b, 16u) != 0 ||
        bbuf_u16(b, (uint16_t)vw) != 0 || bbuf_u16(b, (uint16_t)vh) != 0 ||
        bbuf_u32(b, 0x00480000u) != 0 || bbuf_u32(b, 0x00480000u) != 0 ||
        bbuf_u32(b, 0u) != 0 || bbuf_u16(b, 1u) != 0 || bbuf_zeros(b, 32u) != 0 ||
        bbuf_u16(b, 0x0018u) != 0 || bbuf_u16(b, 0xffffu) != 0) {
        *err = 1;
    }

    size_t hvcc = box_begin(b, "hvcC", err);
    uint8_t misc_byte = (uint8_t)(((num_temporal_layers & 0x07u) << 3) |
                                  ((temporal_nested & 0x01u) << 2) | 3u);
    uint8_t n_arrays = 0u;
    if (ps->vps != NULL && ps->vps_len > 0u) n_arrays += 1u;
    if (ps->sps != NULL && ps->sps_len > 0u) n_arrays += 1u;
    if (ps->pps != NULL && ps->pps_len > 0u) n_arrays += 1u;

    if (bbuf_u8(b, 1u) != 0 ||
        bbuf_u8(b, ptl_profile) != 0 ||
        bbuf_bytes(b, ptl_compat, 4u) != 0 ||
        bbuf_bytes(b, ptl_constr, 6u) != 0 ||
        bbuf_u8(b, ptl_level) != 0 ||
        bbuf_u16(b, 0xf000u) != 0 || /* min_spatial_segmentation_idc */
        bbuf_u8(b, 0xfcu) != 0 ||    /* parallelismType */
        bbuf_u8(b, 0xfdu) != 0 ||    /* chromaFormat = 1 (4:2:0) */
        bbuf_u8(b, 0xf8u) != 0 ||    /* bitDepthLumaMinus8 = 0 */
        bbuf_u8(b, 0xf8u) != 0 ||    /* bitDepthChromaMinus8 = 0 */
        bbuf_u16(b, 0u) != 0 ||      /* avgFrameRate */
        bbuf_u8(b, misc_byte) != 0 ||
        bbuf_u8(b, n_arrays) != 0) {
        *err = 1;
    }

    struct {
        uint8_t nal_type;
        const uint8_t *data;
        size_t len;
    } arrays[3] = {
        {32u, ps->vps, ps->vps_len},
        {33u, ps->sps, ps->sps_len},
        {34u, ps->pps, ps->pps_len},
    };
    for (int a = 0; a < 3; a += 1) {
        if (arrays[a].data == NULL || arrays[a].len == 0u) {
            continue;
        }
        if (arrays[a].len > UINT16_MAX) {
            *err = 1;
            return;
        }
        if (bbuf_u8(b, (uint8_t)(0x80u | arrays[a].nal_type)) != 0 ||
            bbuf_u16(b, 1u) != 0 ||
            bbuf_u16(b, (uint16_t)arrays[a].len) != 0 ||
            bbuf_bytes(b, arrays[a].data, arrays[a].len) != 0) {
            *err = 1;
        }
    }
    box_end(b, hvcc, err);

    write_colr_nclx(b, err);
    box_end(b, hvc1, err);
}

int miro_ego_fmp4_init_ex(miro_ego_fmp4_t *mx, int fd, int hevc, int video_tracks,
                          int has_audio, int video_width, int height, uint32_t timescale)
{
    if (mx == NULL || fd < 0 ||
        (video_tracks != 1 && video_tracks != 2) ||
        video_width <= 0 || video_width > UINT16_MAX ||
        height <= 0 || height > UINT16_MAX ||
        timescale == 0u ||
        (has_audio && timescale != 48000u)) {
        return -1;
    }
    memset(mx, 0, sizeof(*mx));
    mx->fd = fd;
    mx->hevc = hevc ? 1 : 0;
    mx->video_tracks = video_tracks;
    mx->has_audio = has_audio ? 1 : 0;
    mx->width = video_width;
    mx->height = height;
    mx->timescale = timescale;
    mx->num_tracks = mx->video_tracks + (mx->has_audio ? 1 : 0) + 1;
    for (int t = 0; t < mx->num_tracks; t += 1) {
        mx->tracks[t].track_id = (uint32_t)(t + 1);
    }
    return 0;
}

int miro_ego_fmp4_init(miro_ego_fmp4_t *mx, int fd, int hevc, int has_audio,
                       int eye_width, int height, uint32_t timescale)
{
    return miro_ego_fmp4_init_ex(mx, fd, hevc, 2, has_audio, eye_width, height, timescale);
}

int miro_ego_fmp4_build_header(miro_ego_fmp4_t *mx, const miro_ego_video_ps_t ps[2],
                               miro_ego_bbuf_t *out_hdr, int include_mehd)
{
    if (mx == NULL || mx->fd < 0 || ps == NULL || out_hdr == NULL ||
        (mx->video_tracks != 1 && mx->video_tracks != 2) ||
        (mx->has_audio && mx->timescale != 48000u)) {
        return -1;
    }
    for (int v = 0; v < mx->video_tracks; v += 1) {
        if (!miro_ego_video_ps_is_complete(mx->hevc, &ps[v])) {
            return -1;
        }
    }
    miro_ego_bbuf_t b = {0};
    int err = 0;

    size_t ftyp = box_begin(&b, "ftyp", &err);
    if (bbuf_fourcc(&b, "isom") != 0 || bbuf_u32(&b, 512u) != 0 ||
        bbuf_fourcc(&b, "isom") != 0 || bbuf_fourcc(&b, "iso5") != 0 ||
        bbuf_fourcc(&b, "mp41") != 0) {
        err = 1;
    }
    box_end(&b, ftyp, &err);

    size_t moov = box_begin(&b, "moov", &err);
    size_t mvhd = box_begin(&b, "mvhd", &err);
    if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 ||
        bbuf_u32(&b, mx->timescale) != 0) {
        err = 1;
    }
    mx->mvhd_dur_file_off = (uint64_t)b.len;
    if (bbuf_u32(&b, 0u) != 0 ||
        bbuf_u32(&b, 0x00010000u) != 0 || bbuf_u16(&b, 0x0100u) != 0 ||
        bbuf_zeros(&b, 10u) != 0) {
        err = 1;
    }
    write_matrix_unity(&b, &err);
    if (bbuf_zeros(&b, 24u) != 0 || bbuf_u32(&b, (uint32_t)(mx->num_tracks + 1)) != 0) {
        err = 1;
    }
    box_end(&b, mvhd, &err);

    size_t mvex = box_begin(&b, "mvex", &err);
    if (include_mehd) {
        size_t mehd = box_begin(&b, "mehd", &err);
        if (bbuf_u32(&b, 0u) != 0) {
            err = 1;
        }
        mx->mehd_dur_file_off = (uint64_t)b.len;
        if (bbuf_u32(&b, 0u) != 0) {
            err = 1;
        }
        box_end(&b, mehd, &err);
    } else {
        mx->mehd_dur_file_off = 0u;
    }

    for (int t = 0; t < mx->num_tracks; t += 1) {
        size_t trex = box_begin(&b, "trex", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, mx->tracks[t].track_id) != 0 ||
            bbuf_u32(&b, 1u) != 0 || bbuf_u32(&b, 0u) != 0 ||
            bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0) {
            err = 1;
        }
        box_end(&b, trex, &err);
    }
    box_end(&b, mvex, &err);

    for (int t = 0; t < mx->num_tracks; t += 1) {
        int is_v = (t < mx->video_tracks);
        int is_a = (mx->has_audio && t == mx->video_tracks);
        int is_m = !is_v && !is_a;

        size_t trak = box_begin(&b, "trak", &err);
        size_t tkhd = box_begin(&b, "tkhd", &err);
        if (bbuf_u32(&b, is_m ? 1u : 3u) != 0 ||
            bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 ||
            bbuf_u32(&b, mx->tracks[t].track_id) != 0 || bbuf_u32(&b, 0u) != 0) {
            err = 1;
        }
        mx->tracks[t].tkhd_dur_file_off = (uint64_t)b.len;
        if (bbuf_u32(&b, 0u) != 0 || bbuf_zeros(&b, 8u) != 0 ||
            bbuf_u16(&b, 0u) != 0 || bbuf_u16(&b, is_a ? 1u : 0u) != 0 ||
            bbuf_u16(&b, is_a ? 0x0100u : 0u) != 0 || bbuf_u16(&b, 0u) != 0) {
            err = 1;
        }
        write_matrix_unity(&b, &err);
        if (bbuf_u32(&b, is_v ? ((uint32_t)mx->width << 16) : 0u) != 0 ||
            bbuf_u32(&b, is_v ? ((uint32_t)mx->height << 16) : 0u) != 0) {
            err = 1;
        }
        box_end(&b, tkhd, &err);

        size_t mdia = box_begin(&b, "mdia", &err);
        size_t mdhd = box_begin(&b, "mdhd", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 ||
            bbuf_u32(&b, mx->timescale) != 0 || bbuf_u32(&b, 0u) != 0 ||
            bbuf_u16(&b, 0x55c4u) != 0 || bbuf_u16(&b, 0u) != 0) {
            err = 1;
        }
        box_end(&b, mdhd, &err);

        size_t hdlr = box_begin(&b, "hdlr", &err);
        const char *hn = is_v ? "VideoHandler" : (is_a ? "SoundHandler" : "MetaHandler");
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 ||
            bbuf_fourcc(&b, is_v ? "vide" : (is_a ? "soun" : "meta")) != 0 ||
            bbuf_zeros(&b, 12u) != 0 ||
            bbuf_bytes(&b, hn, strlen(hn) + 1u) != 0) {
            err = 1;
        }
        box_end(&b, hdlr, &err);

        size_t minf = box_begin(&b, "minf", &err);
        if (is_v) {
            size_t x = box_begin(&b, "vmhd", &err);
            if (bbuf_u32(&b, 1u) != 0 || bbuf_zeros(&b, 8u) != 0) err = 1;
            box_end(&b, x, &err);
        } else if (is_a) {
            size_t x = box_begin(&b, "smhd", &err);
            if (bbuf_u32(&b, 0u) != 0 || bbuf_zeros(&b, 4u) != 0) err = 1;
            box_end(&b, x, &err);
        } else {
            size_t x = box_begin(&b, "nmhd", &err);
            if (bbuf_u32(&b, 0u) != 0) err = 1;
            box_end(&b, x, &err);
        }

        size_t dinf = box_begin(&b, "dinf", &err);
        size_t dref = box_begin(&b, "dref", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 1u) != 0) err = 1;
        size_t urlb = box_begin(&b, "url ", &err);
        if (bbuf_u32(&b, 1u) != 0) err = 1;
        box_end(&b, urlb, &err);
        box_end(&b, dref, &err);
        box_end(&b, dinf, &err);

        size_t stbl = box_begin(&b, "stbl", &err);
        size_t stsd = box_begin(&b, "stsd", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 1u) != 0) err = 1;
        if (is_v) {
            if (mx->hevc) {
                write_hvc1_sample_entry(&b, mx->width, mx->height, &ps[t], &err);
            } else {
                write_avc1_sample_entry(&b, mx->width, mx->height, &ps[t], &err);
            }
        } else if (is_a) {
            size_t flac = box_begin(&b, "fLaC", &err);
            if (bbuf_zeros(&b, 6u) != 0 || bbuf_u16(&b, 1u) != 0 ||
                bbuf_zeros(&b, 8u) != 0 || bbuf_u16(&b, 2u) != 0 ||
                bbuf_u16(&b, 16u) != 0 || bbuf_u16(&b, 0u) != 0 ||
                bbuf_u16(&b, 0u) != 0 || bbuf_u32(&b, mx->timescale << 16) != 0) {
                err = 1;
            }
            size_t dfla = box_begin(&b, "dfLa", &err);
            uint64_t packed = ((uint64_t)mx->timescale << 44) |
                              ((uint64_t)1u << 41) | ((uint64_t)15u << 36);
            if (bbuf_u32(&b, 0u) != 0 || bbuf_u8(&b, 0x80u) != 0 ||
                bbuf_u24(&b, 34u) != 0 || bbuf_u16(&b, 16u) != 0 ||
                bbuf_u16(&b, 65535u) != 0 || bbuf_u24(&b, 0u) != 0 ||
                bbuf_u24(&b, 0u) != 0 || bbuf_u64(&b, packed) != 0 ||
                bbuf_zeros(&b, 16u) != 0) {
                err = 1;
            }
            box_end(&b, dfla, &err);
            box_end(&b, flac, &err);
        } else {
            size_t mett = box_begin(&b, "mett", &err);
            if (bbuf_zeros(&b, 6u) != 0 || bbuf_u16(&b, 1u) != 0 ||
                bbuf_u8(&b, 0u) != 0 ||
                bbuf_bytes(&b, MIRO_EGO_FMP4_META_MIME,
                           strlen(MIRO_EGO_FMP4_META_MIME) + 1u) != 0) {
                err = 1;
            }
            box_end(&b, mett, &err);
        }
        box_end(&b, stsd, &err);

        size_t s1 = box_begin(&b, "stts", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0) err = 1;
        box_end(&b, s1, &err);
        size_t s2 = box_begin(&b, "stsc", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0) err = 1;
        box_end(&b, s2, &err);
        size_t s3 = box_begin(&b, "stsz", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0) err = 1;
        box_end(&b, s3, &err);
        size_t s4 = box_begin(&b, "stco", &err);
        if (bbuf_u32(&b, 0u) != 0 || bbuf_u32(&b, 0u) != 0) err = 1;
        box_end(&b, s4, &err);

        box_end(&b, stbl, &err);
        box_end(&b, minf, &err);
        box_end(&b, mdia, &err);
        box_end(&b, trak, &err);
    }
    box_end(&b, moov, &err);

    if (err != 0) {
        free(b.data);
        return -1;
    }
    mx->file_pos = (uint64_t)b.len;
    *out_hdr = b;
    return 0;
}

int miro_ego_fmp4_write_header(miro_ego_fmp4_t *mx, const miro_ego_video_ps_t ps[2])
{
    if (mx == NULL || mx->fd < 0 || ps == NULL) {
        return -1;
    }
    miro_ego_bbuf_t b = {0};
    if (miro_ego_fmp4_build_header(mx, ps, &b, 1) != 0) {
        return -1;
    }
    int rc = write_all_fd(mx->fd, b.data, b.len) != 0 ? -1 : 0;
    free(b.data);
    return rc;
}

int miro_ego_fmp4_record_sample(miro_ego_fmp4_t *mx, int track_idx, uint32_t duration,
                                uint32_t size, uint32_t flags)
{
    if (mx == NULL || track_idx < 0 || track_idx >= mx->num_tracks) {
        return -1;
    }
    miro_ego_fmp4_track_t *tr = &mx->tracks[track_idx];
    if (tr->n_samples == tr->cap_samples) {
        size_t ncap = tr->cap_samples ? tr->cap_samples * 2u : 256u;
        if (ncap > SIZE_MAX / sizeof(*tr->samples)) {
            return -1;
        }
        miro_ego_fmp4_sample_t *p = realloc(tr->samples, ncap * sizeof(*p));
        if (p == NULL) {
            return -1;
        }
        tr->samples = p;
        tr->cap_samples = ncap;
    }
    tr->samples[tr->n_samples++] = (miro_ego_fmp4_sample_t){
        .duration = duration,
        .size = size,
        .flags = flags,
    };
    return 0;
}

int miro_ego_fmp4_push_sample(miro_ego_fmp4_t *mx, int track_idx, uint32_t duration,
                              const uint8_t *data, uint32_t size, uint32_t flags)
{
    if (mx == NULL || track_idx < 0 || track_idx >= mx->num_tracks ||
        (size > 0u && data == NULL)) {
        return -1;
    }
    miro_ego_fmp4_track_t *tr = &mx->tracks[track_idx];
    const size_t prev_len = tr->payload.len;
    if (bbuf_bytes(&tr->payload, data, size) != 0) {
        return -1;
    }
    if (miro_ego_fmp4_record_sample(mx, track_idx, duration, size, flags) != 0) {
        tr->payload.len = prev_len;
        return -1;
    }
    return 0;
}

static int compute_fragment_layout(const miro_ego_fmp4_t *mx,
                                   size_t *out_moof_sz,
                                   uint64_t *out_mdat_sz_64)
{
    uint64_t moof_sz_64 = 8ULL + 16ULL;
    uint64_t mdat_sz_64 = 8ULL;
    for (int t = 0; t < mx->num_tracks; t += 1) {
        const size_t s_cnt = mx->tracks[t].n_samples;
        if ((uint64_t)s_cnt > (uint64_t)INT32_MAX / 12ULL) {
            return -1;
        }
        const uint64_t track_moof_bytes = 64ULL + 12ULL * (uint64_t)s_cnt;
        if (track_moof_bytes > (uint64_t)INT32_MAX - moof_sz_64) {
            return -1;
        }
        moof_sz_64 += track_moof_bytes;
        const uint64_t payload_len = (uint64_t)mx->tracks[t].payload.len;
        if (payload_len > (uint64_t)INT32_MAX - mdat_sz_64) {
            return -1;
        }
        mdat_sz_64 += payload_len;
    }
    /* ISO/IEC 14496-12 §8.8.8.2 defines trun.data_offset as signed int32_t, and
     * moof + mdat must fit within INT32_MAX and SIZE_MAX without wrapping. */
    if (moof_sz_64 > (uint64_t)INT32_MAX - mdat_sz_64 ||
        moof_sz_64 + mdat_sz_64 > (uint64_t)SIZE_MAX) {
        return -1;
    }
    *out_moof_sz = (size_t)moof_sz_64;
    *out_mdat_sz_64 = mdat_sz_64;
    return 0;
}

int miro_ego_fmp4_build_fragment_header(miro_ego_fmp4_t *mx, miro_ego_bbuf_t *out_hdr,
                                        uint64_t *out_frag_off, uint64_t *out_frag_dur_ticks,
                                        size_t *out_total_bytes)
{
    if (mx == NULL || out_hdr == NULL) {
        return -1;
    }
    out_hdr->len = 0u;
    if (out_frag_off != NULL) {
        *out_frag_off = mx->file_pos;
    }
    if (out_frag_dur_ticks != NULL) {
        *out_frag_dur_ticks = 0u;
    }
    if (out_total_bytes != NULL) {
        *out_total_bytes = 0u;
    }
    if (mx->tracks[0].n_samples == 0u) {
        return 0;
    }

    size_t moof_sz = 0u;
    uint64_t mdat_sz_64 = 0ULL;
    if (compute_fragment_layout(mx, &moof_sz, &mdat_sz_64) != 0) {
        return -1;
    }
    const size_t hdr_bytes = moof_sz + 8u;
    if (bbuf_reserve_exact(out_hdr, hdr_bytes) != 0) {
        return -1;
    }

    /* Pre-grow mfra index tables before mutating moof_seq / base_dts so OOM fails atomically. */
    for (int t = 0; t < mx->video_tracks && t < mx->num_tracks; t += 1) {
        miro_ego_fmp4_track_t *tr = &mx->tracks[t];
        if (tr->n_mfra == tr->cap_mfra) {
            size_t ncap = tr->cap_mfra ? tr->cap_mfra * 2u : 128u;
            if (ncap > SIZE_MAX / sizeof(uint64_t)) {
                return -1;
            }
            uint64_t *pt = realloc(tr->mfra_time, ncap * sizeof(uint64_t));
            if (pt != NULL) {
                tr->mfra_time = pt;
            }
            uint64_t *po = realloc(tr->mfra_moof_off, ncap * sizeof(uint64_t));
            if (po != NULL) {
                tr->mfra_moof_off = po;
            }
            if (pt == NULL || po == NULL) {
                return -1;
            }
            tr->cap_mfra = ncap;
        }
    }

    mx->moof_seq += 1u;
    uint64_t moof_off = mx->file_pos;

    int err = 0;
    size_t moof_box = box_begin(out_hdr, "moof", &err);
    size_t mfhd = box_begin(out_hdr, "mfhd", &err);
    if (bbuf_u32(out_hdr, 0u) != 0 || bbuf_u32(out_hdr, mx->moof_seq) != 0) {
        err = 1;
    }
    box_end(out_hdr, mfhd, &err);

    size_t mdat_cur = 8u;
    uint64_t track0_dur = 0u;
    for (int t = 0; t < mx->num_tracks; t += 1) {
        miro_ego_fmp4_track_t *tr = &mx->tracks[t];
        if (t < mx->video_tracks) {
            tr->mfra_time[tr->n_mfra] = tr->base_dts;
            tr->mfra_moof_off[tr->n_mfra] = moof_off;
            tr->n_mfra += 1u;
        }

        size_t traf = box_begin(out_hdr, "traf", &err);
        size_t tfhd = box_begin(out_hdr, "tfhd", &err);
        if (bbuf_u32(out_hdr, 0x020000u) != 0 || bbuf_u32(out_hdr, tr->track_id) != 0) {
            err = 1;
        }
        box_end(out_hdr, tfhd, &err);

        size_t tfdt = box_begin(out_hdr, "tfdt", &err);
        if (bbuf_u32(out_hdr, 0x01000000u) != 0 || bbuf_u64(out_hdr, tr->base_dts) != 0) {
            err = 1;
        }
        box_end(out_hdr, tfdt, &err);

        size_t trun = box_begin(out_hdr, "trun", &err);
        if (bbuf_u32(out_hdr, 0x000701u) != 0 ||
            bbuf_u32(out_hdr, (uint32_t)tr->n_samples) != 0 ||
            bbuf_u32(out_hdr, (uint32_t)(moof_sz + mdat_cur)) != 0) {
            err = 1;
        }
        uint64_t dur = 0u;
        for (size_t s = 0u; s < tr->n_samples; s += 1u) {
            if (bbuf_u32(out_hdr, tr->samples[s].duration) != 0 ||
                bbuf_u32(out_hdr, tr->samples[s].size) != 0 ||
                bbuf_u32(out_hdr, tr->samples[s].flags) != 0) {
                err = 1;
            }
            dur += (uint64_t)tr->samples[s].duration;
        }
        box_end(out_hdr, trun, &err);
        box_end(out_hdr, traf, &err);

        if (t == 0) {
            track0_dur = dur;
        }
        tr->base_dts += dur;
        mdat_cur += tr->payload.len;
        tr->n_samples = 0u;
    }
    box_end(out_hdr, moof_box, &err);
    if (err != 0 || out_hdr->len != moof_sz) {
        return -1;
    }

    if (bbuf_u32(out_hdr, (uint32_t)mdat_sz_64) != 0 ||
        bbuf_fourcc(out_hdr, "mdat") != 0) {
        return -1;
    }

    const size_t total_frag_bytes = moof_sz + (size_t)mdat_sz_64;
    mx->file_pos += (uint64_t)total_frag_bytes;
    if (out_frag_off != NULL) {
        *out_frag_off = moof_off;
    }
    if (out_frag_dur_ticks != NULL) {
        *out_frag_dur_ticks = track0_dur;
    }
    if (out_total_bytes != NULL) {
        *out_total_bytes = total_frag_bytes;
    }
    return 0;
}

int miro_ego_fmp4_build_fragment(miro_ego_fmp4_t *mx, miro_ego_bbuf_t *out_frag,
                                 uint64_t *out_frag_off, uint64_t *out_frag_dur_ticks)
{
    if (mx == NULL || out_frag == NULL) {
        return -1;
    }
    out_frag->len = 0u;
    if (out_frag_off != NULL) {
        *out_frag_off = mx->file_pos;
    }
    if (out_frag_dur_ticks != NULL) {
        *out_frag_dur_ticks = 0u;
    }
    if (mx->tracks[0].n_samples == 0u) {
        return 0;
    }

    size_t moof_sz = 0u;
    uint64_t mdat_sz_64 = 0ULL;
    if (compute_fragment_layout(mx, &moof_sz, &mdat_sz_64) != 0) {
        return -1;
    }
    const size_t total_frag_bytes = moof_sz + (size_t)mdat_sz_64;
    if (bbuf_reserve_exact(out_frag, total_frag_bytes) != 0) {
        return -1;
    }

    size_t built_total = 0u;
    if (miro_ego_fmp4_build_fragment_header(mx, out_frag, out_frag_off,
                                            out_frag_dur_ticks, &built_total) != 0) {
        return -1;
    }
    for (int t = 0; t < mx->num_tracks; t += 1) {
        if (bbuf_bytes(out_frag, mx->tracks[t].payload.data,
                       mx->tracks[t].payload.len) != 0) {
            return -1;
        }
        mx->tracks[t].payload.len = 0u;
    }
    return (out_frag->len == built_total) ? 0 : -1;
}

int miro_ego_fmp4_build_mfra(const miro_ego_fmp4_t *mx, miro_ego_bbuf_t *out_mfra)
{
    if (mx == NULL || out_mfra == NULL) {
        return -1;
    }
    out_mfra->len = 0u;
    int err = 0;
    size_t mb = box_begin(out_mfra, "mfra", &err);
    for (int t = 0; t < mx->video_tracks && t < mx->num_tracks; t += 1) {
        const miro_ego_fmp4_track_t *tr = &mx->tracks[t];
        size_t tfra = box_begin(out_mfra, "tfra", &err);
        if (bbuf_u32(out_mfra, 0x01000000u) != 0 ||
            bbuf_u32(out_mfra, tr->track_id) != 0 ||
            bbuf_u32(out_mfra, 0u) != 0 ||
            bbuf_u32(out_mfra, (uint32_t)tr->n_mfra) != 0) {
            err = 1;
        }
        for (size_t k = 0u; k < tr->n_mfra; k += 1u) {
            /* ISO/IEC 14496-12 §8.8.10: traf_number is 1-based within moof (track 1 -> 1, track 2 -> 2). */
            if (bbuf_u64(out_mfra, tr->mfra_time[k]) != 0 ||
                bbuf_u64(out_mfra, tr->mfra_moof_off[k]) != 0 ||
                bbuf_u8(out_mfra, (uint8_t)(t + 1)) != 0 ||
                bbuf_u8(out_mfra, 1u) != 0 ||
                bbuf_u8(out_mfra, 1u) != 0) {
                err = 1;
            }
        }
        box_end(out_mfra, tfra, &err);
    }
    size_t mfro = box_begin(out_mfra, "mfro", &err);
    if (bbuf_u32(out_mfra, 0u) != 0 || bbuf_u32(out_mfra, 0u) != 0) {
        err = 1;
    }
    box_end(out_mfra, mfro, &err);
    box_end(out_mfra, mb, &err);
    if (err != 0 || out_mfra->len < 4u || out_mfra->len > UINT32_MAX) {
        return -1;
    }
    uint32_t msz = (uint32_t)out_mfra->len;
    out_mfra->data[out_mfra->len - 4u] = (uint8_t)(msz >> 24);
    out_mfra->data[out_mfra->len - 3u] = (uint8_t)(msz >> 16);
    out_mfra->data[out_mfra->len - 2u] = (uint8_t)(msz >> 8);
    out_mfra->data[out_mfra->len - 1u] = (uint8_t)msz;
    return 0;
}

int miro_ego_fmp4_patch_moov_durations(const miro_ego_fmp4_t *mx, int fd,
                                       uint64_t duration_ticks)
{
    if (mx == NULL || fd < 0) {
        return -1;
    }
    uint32_t d32 = duration_ticks > UINT32_MAX ? UINT32_MAX : (uint32_t)duration_ticks;
    uint8_t be[4] = {
        (uint8_t)(d32 >> 24),
        (uint8_t)(d32 >> 16),
        (uint8_t)(d32 >> 8),
        (uint8_t)d32,
    };
    if (pwrite_all_fd(fd, be, 4u, (off_t)mx->mvhd_dur_file_off) != 0) {
        return -1;
    }
    if (mx->mehd_dur_file_off > 0u &&
        pwrite_all_fd(fd, be, 4u, (off_t)mx->mehd_dur_file_off) != 0) {
        return -1;
    }
    for (int t = 0; t < mx->num_tracks; t += 1) {
        if (pwrite_all_fd(fd, be, 4u, (off_t)mx->tracks[t].tkhd_dur_file_off) != 0) {
            return -1;
        }
    }
    return 0;
}

void miro_ego_fmp4_destroy(miro_ego_fmp4_t *mx)
{
    if (mx == NULL) {
        return;
    }
    for (int t = 0; t < MIRO_EGO_FMP4_MAX_TRACKS; t += 1) {
        free(mx->tracks[t].samples);
        free(mx->tracks[t].mfra_time);
        free(mx->tracks[t].mfra_moof_off);
        miro_ego_bbuf_free(&mx->tracks[t].payload);
    }
    memset(mx, 0, sizeof(*mx));
}
