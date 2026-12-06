#define _GNU_SOURCE
#include "miro_ego_stereo_pipeline.h"
#include "miro_ego_cli_common.h"
#include "miro_ego_flac.h"
#include "miro_ego_fmp4.h"
#include "miro_ego_packet_queue.h"
#include "miro_ego_sha256.h"
#include "miro_ego_split.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "hb_media_codec.h"

#if defined(HB_SDK_ROOT) && !defined(MIRO_EGO_STUB_HB_MEDIA_CODEC_H)
#include "hb_mem_mgr.h"
#elif !defined(MIRO_EGO_STUB_HB_MEDIA_CODEC_H)
extern int32_t hb_mem_invalidate_buf_with_vaddr(uint64_t virt_addr, uint64_t size)
    __attribute__((weak));
extern int32_t hb_mem_flush_buf_with_vaddr(uint64_t virt_addr, uint64_t size)
    __attribute__((weak));
#endif

#ifndef HB_MEDIA_ERR_WAIT_TIME
#define HB_MEDIA_ERR_WAIT_TIME (-268435443)
#endif

#define DECODER_INPUT_TIMEOUT_MS 200
#define DECODER_OUTPUT_TIMEOUT_MS 35
#define ENCODER_INPUT_TIMEOUT_MS 200
#define ENCODER_OUTPUT_TIMEOUT_MS 35
#define DRAIN_TIMEOUT_NS 5000000000ULL /* 5s ceiling on a stuck JPU/VPU drain */
#define DEFAULT_INPUT_STALL_TIMEOUT_MS 5000 /* 5s continuous input backpressure ceiling */
#define INPUT_RETRY_MIN_BACKOFF_NS 2000000ULL /* 2ms sleep floor when SDK returns immediately */
#define ERROR_LEN 256
#define PATH_LEN 4096
#define MUX_QUEUE_BYTES (64u * 1024u * 1024u) /* per eye, compressed packets */
#define MUX_QUEUE_SECONDS 32u
/* Bound active muxers independently of closed files waiting for hash + disk sync.
 * Both limits include their respective in-flight work. */
#define MAX_PENDING_FRAGMENTS 16u
#define MAX_SYNC_QUEUE_ITEMS 2048u
#define MAX_RECYCLED_FRAG_JOBS 4u
#define MAX_RECYCLED_SYNC_ITEMS 32u
#define MAX_FDATASYNC_CADENCE 60

/* Conservative 4 KiB-aligned Hobot ION/CMA bitstream buffer bounds:
 * - JPU MJPEG input @ 3840x1080 -> 2 MiB (4x-8x typical 260-600 KiB frames)
 * - VPU HEVC/H.264 output @ 1920x1080 CBR 12 Mbps -> 1 MiB, scaling up to 8 MiB
 *   for 4K, FixQP, VBR, or high-bitrate / low-fps IDR bursts. */
#define BITSTREAM_BUF_ALIGN 4096ULL
#define JPU_BITSTREAM_MIN_BYTES (2u * 1024u * 1024u)
#define JPU_BITSTREAM_MAX_BYTES (4u * 1024u * 1024u)
#define VPU_BITSTREAM_MIN_BYTES (1u * 1024u * 1024u)
#define VPU_BITSTREAM_MAX_BYTES (8u * 1024u * 1024u)

typedef struct sync_item {
    struct sync_item *next;
    uint64_t frame_seq;
    uint64_t monotonic_ns;
    uint64_t sample_number;
    uint32_t duration_ticks;
    uint32_t pcm_len;
    uint32_t meta_len;
    size_t data_cap;
    uint8_t *pcm;
    uint8_t *meta_json;
    _Alignas(8) uint8_t inline_data[];
} sync_item_t;

typedef struct frag_job {
    struct frag_job *next;
    miro_ego_bbuf_t moof_hdr;
    miro_ego_bbuf_t track_payloads[MIRO_EGO_FMP4_MAX_TRACKS];
    miro_ego_bbuf_t imu_payload;
    int num_tracks;
    size_t len;
    int index;
    unsigned long long start_frame;
    unsigned long long end_frame;
    unsigned long long duration_ticks;
    unsigned long long frag_offset;
} frag_job_t;

typedef struct {
    int sbs_width;
    int height;
    int fps;
    int bitrate_kbps;
    int hevc;
    int single_sbs;
    int rate_control;
    int eff_intra_period;
    int min_qp;
    int max_qp;
    int intra_qp;
    int initial_qp;
    int vbv_ms;
} codec_key_t;

struct miro_ego_warm_codecs {
    codec_key_t key;
    int encoder_count;
    media_codec_context_t decoder;
    int decoder_initialized;
    int decoder_started;
    atomic_int decoder_used;
    media_codec_context_t encoders[MIRO_EGO_EYES];
    int encoder_initialized[MIRO_EGO_EYES];
    int encoder_started[MIRO_EGO_EYES];
    atomic_int encoder_used[MIRO_EGO_EYES];
};

typedef struct {
    miro_ego_pipeline_t *pipeline;
    int eye;
    media_codec_context_t *codec;
    pthread_t thread;
    miro_ego_packet_queue_t packets;
    pthread_mutex_t ps_lock;
    int ps_lock_initialized;
    miro_ego_video_ps_t ps;
    int ps_complete;
    int codec_started;
    int output_started;
    int packets_initialized;
    atomic_ullong max_write_ns;
} eye_t;

struct miro_ego_pipeline {
    miro_ego_pipeline_config_t config;
    char *out_dir_owned;
    char *path_prefix_owned;
    char *output_file_owned;
    char *imu_sidecar_owned;
    int encoder_count;
    int enc_width;
    int eye_width;
    int fragment_frames;
    uint32_t timescale;
    int audio_tracks;
    int fdatasync_every_fragments;

    const miro_ego_split_ops_t *split_ops;
    void *split_ctx;
    int split_ops_initialized;

    /* Incremental streaming SHA-256 for O(1) seal. */
    miro_ego_sha256_ctx_t stream_sha;
    uint64_t stream_sha_bytes;
    int stream_sha_init;
    miro_ego_sha256_ctx_t imu_stream_sha;
    uint64_t imu_stream_sha_bytes;
    int imu_stream_sha_init;

    /* Heap-stable JPU decoder + Left/Right VPU encoder contexts (either freshly
     * created or adopted from persistent standby without relocating contexts). */
    miro_ego_warm_codecs_t *codecs;
    media_codec_context_t *decoder;
    eye_t eyes[MIRO_EGO_EYES];
    pthread_t split_thread;
    pthread_t combiner_thread;
    pthread_t writer_thread;
    int decoder_started;
    int split_started;
    int combiner_started;
    int writer_started;
    int finish_lock_initialized;
    int error_initialized;
    int sync_lock_initialized;
    int sync_cond_initialized;
    int writer_lock_initialized;
    int writer_cond_initialized;
    int writer_space_cond_initialized;
    pthread_mutex_t finish_lock;
    int finished;

    miro_ego_fragment_fn on_fragment;
    miro_ego_sealed_fn on_sealed;
    void *user;

    pthread_mutex_t sync_lock;
    pthread_cond_t sync_cond;
    sync_item_t *sync_head;
    sync_item_t *sync_tail;
    size_t sync_count;
    sync_item_t *sync_free_head;
    size_t sync_free_count;
    int sync_stop;

    pthread_mutex_t writer_lock;
    pthread_cond_t writer_cond;
    pthread_cond_t writer_space_cond;
    frag_job_t *writer_head;
    frag_job_t *writer_tail;
    size_t pending_frags;
    frag_job_t *writer_free_head;
    size_t writer_free_count;
    int writer_stop;
    int writer_fd;
    int writer_imu_fd;

    atomic_ullong max_seal_ns;
    atomic_ullong offered;
    atomic_ullong submitted;
    atomic_ullong decoded;
    atomic_ullong fed[MIRO_EGO_EYES];
    atomic_ullong encoded[MIRO_EGO_EYES];
    atomic_ullong bytes[MIRO_EGO_EYES];
    atomic_ullong drop_decoder_input;
    atomic_ullong drop_encoder_input;
    atomic_ullong drop_decoder_output;
    atomic_ullong muxed_frames;
    atomic_ullong fragments_written;
    atomic_ullong total_ticks;
    atomic_ullong fdatasync_count;
    atomic_ullong sum_fdatasync_ns;
    atomic_ullong max_fdatasync_ns;
    atomic_ullong dir_sync_count;

    atomic_int input_stop_requested; /* signal-safe graceful stop of input retries/submits */
    atomic_int stopping;             /* producer EOF: no more frames will be submitted */
    atomic_int abort_requested;      /* immediate signal/abort stop */
    atomic_int split_done;      /* the split thread fed the encoders everything */
    atomic_int failed;
    pthread_mutex_t error_lock;
    char error[ERROR_LEN];
};

static const char *const EYE_NAMES[MIRO_EGO_EYES] = {"left", "right"};

static unsigned long long monotonic_time_ns(void);
static void observe_max(atomic_ullong *counter, unsigned long long elapsed);

static void set_current_thread_name(const char *name)
{
#ifdef __linux__
    if (name != NULL) {
        (void)pthread_setname_np(pthread_self(), name);
    }
#else
    (void)name;
#endif
}

static int spawn_thread_masked(pthread_t *thread, void *(*start_routine)(void *), void *arg)
{
    sigset_t block_mask, old_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGINT);
    sigaddset(&block_mask, SIGTERM);
    const int masked = (pthread_sigmask(SIG_BLOCK, &block_mask, &old_mask) == 0);
    const int ret = pthread_create(thread, NULL, start_routine, arg);
    if (masked) {
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    }
    return ret;
}

static void fail(miro_ego_pipeline_t *pipeline, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static void fail(miro_ego_pipeline_t *pipeline, const char *format, ...)
{
    va_list arguments;
    pthread_mutex_lock(&pipeline->error_lock);
    if (pipeline->error[0] == '\0') {
        va_start(arguments, format);
        vsnprintf(pipeline->error, sizeof(pipeline->error), format, arguments);
        va_end(arguments);
    }
    pthread_mutex_unlock(&pipeline->error_lock);
    atomic_store(&pipeline->failed, 1);
    /* Lock each mutex around condvar broadcasts so concurrent waiters entering
     * pthread_cond_wait() cannot miss the wakeup on failure (eliminates lost-wakeup stalls). */
    if (pipeline->sync_lock_initialized && pipeline->sync_cond_initialized) {
        pthread_mutex_lock(&pipeline->sync_lock);
        pthread_cond_broadcast(&pipeline->sync_cond);
        pthread_mutex_unlock(&pipeline->sync_lock);
    } else if (pipeline->sync_cond_initialized) {
        pthread_cond_broadcast(&pipeline->sync_cond);
    }
    if (pipeline->writer_lock_initialized) {
        pthread_mutex_lock(&pipeline->writer_lock);
        if (pipeline->writer_space_cond_initialized) {
            pthread_cond_broadcast(&pipeline->writer_space_cond);
        }
        if (pipeline->writer_cond_initialized) {
            pthread_cond_broadcast(&pipeline->writer_cond);
        }
        pthread_mutex_unlock(&pipeline->writer_lock);
    } else {
        if (pipeline->writer_space_cond_initialized) {
            pthread_cond_broadcast(&pipeline->writer_space_cond);
        }
        if (pipeline->writer_cond_initialized) {
            pthread_cond_broadcast(&pipeline->writer_cond);
        }
    }
}

/* ---------------------------------------------------------------- codec --- */

static uint32_t clamp_align4k(uint64_t raw_bytes, uint32_t min_bytes, uint32_t max_bytes)
{
    if (raw_bytes <= (uint64_t)min_bytes) {
        return min_bytes;
    }
    if (raw_bytes >= (uint64_t)max_bytes) {
        return max_bytes;
    }
    uint64_t aligned = (raw_bytes + (BITSTREAM_BUF_ALIGN - 1ULL)) & ~(BITSTREAM_BUF_ALIGN - 1ULL);
    if (aligned > (uint64_t)max_bytes) {
        return max_bytes;
    }
    return (uint32_t)aligned;
}

static int codec_prepare(media_codec_context_t *context)
{
    int ret = hb_mm_mc_initialize(context);
    if (ret != 0) {
        return ret;
    }
    ret = hb_mm_mc_configure(context);
    if (ret != 0) {
        (void)hb_mm_mc_release(context);
        return ret;
    }
    return 0;
}

static int codec_begin(media_codec_context_t *context)
{
    mc_av_codec_startup_params_t startup;
    memset(&startup, 0, sizeof(startup));
    return hb_mm_mc_start(context, &startup);
}

static void codec_release_state(media_codec_context_t *context, int initialized,
                                int started, int had_frames)
{
    if (context == NULL || !initialized) {
        return;
    }
    if (started) {
        /* Skip hb_mm_mc_pause() on a 0-frame started codec (e.g. early abort
         * before frame 0) so libmultimedia never stalls or errors pausing a
         * codec that received no frames. */
        if (had_frames) {
            (void)hb_mm_mc_pause(context);
        }
        (void)hb_mm_mc_stop(context);
    }
    (void)hb_mm_mc_release(context);
}

static void configure_decoder(media_codec_context_t *context,
                              const miro_ego_pipeline_config_t *config)
{
    memset(context, 0, sizeof(*context));
    context->codec_id = MEDIA_CODEC_ID_MJPEG;
    context->encoder = false;
    mc_video_codec_dec_params_t *params = &context->video_dec_params;
    params->feed_mode = MC_FEEDING_MODE_FRAME_SIZE;
    params->pix_fmt = MC_PIXEL_FORMAT_NV12;
    const uint64_t raw_bs = ((uint64_t)config->sbs_width * (uint64_t)config->height) / 2ULL;
    params->bitstream_buf_size =
        clamp_align4k(raw_bs, JPU_BITSTREAM_MIN_BYTES, JPU_BITSTREAM_MAX_BYTES);
    params->bitstream_buf_count = 6;
    params->frame_buf_count = 6;
    params->mjpeg_dec_config.rot_degree = MC_CCW_0;
    params->mjpeg_dec_config.mir_direction = MC_DIRECTION_NONE;
    params->mjpeg_dec_config.frame_crop_enable = false;
}

static int configure_encoder(media_codec_context_t *context,
                             const miro_ego_pipeline_config_t *config, int eye_width)
{
    memset(context, 0, sizeof(*context));
    context->codec_id = config->hevc ? MEDIA_CODEC_ID_H265 : MEDIA_CODEC_ID_H264;
    context->encoder = true;
    mc_video_codec_enc_params_t *params = &context->video_enc_params;
    params->width = eye_width;
    params->height = config->height;
    params->pix_fmt = MC_PIXEL_FORMAT_NV12;
    const uint64_t res_bs = ((uint64_t)eye_width * (uint64_t)config->height) / 2ULL;
    const uint64_t fps = (uint64_t)(config->fps > 0 ? config->fps : 30);
    const uint64_t bytes_per_sec = (uint64_t)config->bitrate_kbps * 125ULL;
    uint64_t rc_bs = 0ULL;
    if (config->rate_control == 2 || config->rate_control == 1) {
        /* FixQP / VBR have no hard bitrate cap; reserve extra headroom for textured IDRs. */
        const uint64_t base_bs = res_bs > VPU_BITSTREAM_MIN_BYTES ? res_bs : VPU_BITSTREAM_MIN_BYTES;
        rc_bs = (config->rate_control == 2 && config->intra_qp < 24) ? (base_bs * 2ULL) : res_bs;
    } else {
        /* CBR / AVBR: cover ~6x average frame size (or 0.5s bitrate) for worst-case IDR bursts. */
        const uint64_t avg_frame_bs = (bytes_per_sec + fps - 1ULL) / fps;
        const uint64_t burst_bs = avg_frame_bs * 6ULL;
        const uint64_t half_sec_bs = bytes_per_sec / 2ULL;
        rc_bs = burst_bs > half_sec_bs ? burst_bs : half_sec_bs;
    }
    const uint64_t raw_bs = res_bs > rc_bs ? res_bs : rc_bs;
    params->bitstream_buf_size =
        clamp_align4k(raw_bs, VPU_BITSTREAM_MIN_BYTES, VPU_BITSTREAM_MAX_BYTES);
    params->frame_buf_count = 8;
    params->external_frame_buf = false;
    params->bitstream_buf_count = 8;
    /* X5 Wave521CL encodes no B frames and keeps a single reference. */
    params->gop_params.gop_preset_idx = 9;
    params->gop_params.decoding_refresh_type = 2;
    params->rot_degree = MC_CCW_0;
    params->mir_direction = MC_DIRECTION_NONE;
    params->frame_cropping_flag = false;
    params->enable_user_pts = 0;

    const mc_video_rate_control_mode_t modes[2][4] = {
        {MC_AV_RC_MODE_H264CBR, MC_AV_RC_MODE_H264VBR, MC_AV_RC_MODE_H264FIXQP, MC_AV_RC_MODE_H264AVBR},
        {MC_AV_RC_MODE_H265CBR, MC_AV_RC_MODE_H265VBR, MC_AV_RC_MODE_H265FIXQP, MC_AV_RC_MODE_H265AVBR},
    };
    params->rc_params.mode = modes[config->hevc][config->rate_control];
    int ret = hb_mm_mc_get_rate_control_config(context, &params->rc_params);
    if (ret != 0) {
        return ret;
    }
    params->rc_params.mode = modes[config->hevc][config->rate_control];
    const uint32_t period = (uint32_t)(config->intra_period > 0 ? config->intra_period : config->fps);

    /* Never alias the H.264 and HEVC union members. */
#define SET_BUDGET_RC(member, block_field) do { \
    params->rc_params.member.frame_rate = (uint32_t)config->fps; \
    params->rc_params.member.bit_rate = (uint32_t)config->bitrate_kbps; \
    params->rc_params.member.intra_period = period; \
    params->rc_params.member.intra_qp = (uint32_t)config->intra_qp; \
    params->rc_params.member.initial_rc_qp = config->initial_qp; \
    params->rc_params.member.vbv_buffer_size = config->vbv_ms; \
    params->rc_params.member.block_field = 1; \
    params->rc_params.member.min_qp_I = params->rc_params.member.min_qp_P = \
        params->rc_params.member.min_qp_B = (uint32_t)config->min_qp; \
    params->rc_params.member.max_qp_I = params->rc_params.member.max_qp_P = \
        params->rc_params.member.max_qp_B = (uint32_t)config->max_qp; \
    params->rc_params.member.hvs_qp_enable = 1; \
    params->rc_params.member.hvs_qp_scale = 2; \
    params->rc_params.member.max_delta_qp = 10; \
    params->rc_params.member.qp_map_enable = 0; \
} while (0)
#define SET_VBR(member) do { \
    params->rc_params.member.frame_rate = (uint32_t)config->fps; \
    params->rc_params.member.intra_period = period; \
    params->rc_params.member.intra_qp = (uint32_t)config->intra_qp; \
    params->rc_params.member.qp_map_enable = 0; \
} while (0)
#define SET_FIXQP(member) do { \
    params->rc_params.member.frame_rate = (uint32_t)config->fps; \
    params->rc_params.member.intra_period = period; \
    params->rc_params.member.force_qp_I = (uint32_t)config->intra_qp; \
    params->rc_params.member.force_qp_P = params->rc_params.member.force_qp_B = (uint32_t)config->initial_qp; \
} while (0)
    if (config->hevc) {
        params->h265_enc_config.main_still_picture_profile_enable = 0;
        params->h265_enc_config.h265_level = MC_H265_LEVEL_UNSPECIFIED;
        switch (config->rate_control) {
        case 0:
            SET_BUDGET_RC(h265_cbr_params, ctu_level_rc_enalbe);
            break;
        case 1:
            SET_VBR(h265_vbr_params);
            break;
        case 2:
            SET_FIXQP(h265_fixqp_params);
            break;
        case 3:
            SET_BUDGET_RC(h265_avbr_params, ctu_level_rc_enalbe);
            break;
        }
    } else {
        switch (config->rate_control) {
        case 0:
            SET_BUDGET_RC(h264_cbr_params, mb_level_rc_enalbe);
            break;
        case 1:
            SET_VBR(h264_vbr_params);
            break;
        case 2:
            SET_FIXQP(h264_fixqp_params);
            break;
        case 3:
            SET_BUDGET_RC(h264_avbr_params, mb_level_rc_enalbe);
            break;
        }
        params->h264_enc_config.h264_profile = MC_H264_PROFILE_HP;
        params->h264_enc_config.h264_level = MC_H264_LEVEL_UNSPECIFIED;
    }
#undef SET_BUDGET_RC
#undef SET_VBR
#undef SET_FIXQP
    return 0;
}

static int validate_codec_config(const miro_ego_pipeline_config_t *config)
{
    if (config == NULL ||
        config->sbs_width <= 0 || config->sbs_width % 4 != 0 || config->sbs_width > 16384 ||
        config->height <= 0 || config->height % 2 != 0 || config->height > 16384 ||
        config->fps <= 0 || config->fps > 60 ||
        config->intra_period < 0 || config->intra_period > 300 ||
        config->hevc < 0 || config->hevc > 1 ||
        config->single_sbs < 0 || config->single_sbs > 1 ||
        config->rate_control < 0 || config->rate_control > 3 ||
        config->bitrate_kbps < 1 || config->bitrate_kbps > 100000 ||
        config->min_qp < 0 || config->max_qp > 51 || config->min_qp > config->max_qp ||
        config->intra_qp < config->min_qp || config->intra_qp > config->max_qp ||
        config->initial_qp < config->min_qp || config->initial_qp > config->max_qp ||
        config->vbv_ms < 1 || config->vbv_ms > 3000) {
        return -1;
    }
    return 0;
}

static codec_key_t codec_key_from_config(const miro_ego_pipeline_config_t *config)
{
    codec_key_t key;
    key.sbs_width = config->sbs_width;
    key.height = config->height;
    key.fps = config->fps;
    key.bitrate_kbps = config->bitrate_kbps;
    key.hevc = config->hevc;
    key.single_sbs = config->single_sbs;
    key.rate_control = config->rate_control;
    key.eff_intra_period = config->intra_period > 0 ? config->intra_period : config->fps;
    key.min_qp = config->min_qp;
    key.max_qp = config->max_qp;
    key.intra_qp = config->intra_qp;
    key.initial_qp = config->initial_qp;
    key.vbv_ms = config->vbv_ms;
    return key;
}

static int codec_key_equal(const codec_key_t *a, const codec_key_t *b)
{
    return a->sbs_width == b->sbs_width &&
           a->height == b->height &&
           a->fps == b->fps &&
           a->bitrate_kbps == b->bitrate_kbps &&
           a->hevc == b->hevc &&
           a->single_sbs == b->single_sbs &&
           a->rate_control == b->rate_control &&
           a->eff_intra_period == b->eff_intra_period &&
           a->min_qp == b->min_qp &&
           a->max_qp == b->max_qp &&
           a->intra_qp == b->intra_qp &&
           a->initial_qp == b->initial_qp &&
           a->vbv_ms == b->vbv_ms;
}

typedef struct {
    const miro_ego_pipeline_config_t *config;
    miro_ego_warm_codecs_t *warm;
    int ret;
} jpu_prepare_task_t;

static void *jpu_prepare_thread_main(void *arg)
{
    set_current_thread_name("enc-jpu-init");
    jpu_prepare_task_t *task = (jpu_prepare_task_t *)arg;
    configure_decoder(&task->warm->decoder, task->config);
    task->ret = codec_prepare(&task->warm->decoder);
    if (task->ret == 0) {
        task->warm->decoder_initialized = 1;
    }
    return NULL;
}

typedef struct {
    miro_ego_warm_codecs_t *warm;
} jpu_release_task_t;

static void *jpu_release_thread_main(void *arg)
{
    set_current_thread_name("enc-jpu-stop");
    jpu_release_task_t *task = (jpu_release_task_t *)arg;
    codec_release_state(&task->warm->decoder, task->warm->decoder_initialized,
                        task->warm->decoder_started,
                        atomic_load(&task->warm->decoder_used) != 0);
    task->warm->decoder_started = 0;
    task->warm->decoder_initialized = 0;
    return NULL;
}

int miro_ego_warm_codecs_create(const miro_ego_pipeline_config_t *config,
                                miro_ego_warm_codecs_t **out,
                                char *error, size_t error_len)
{
    if (out != NULL) {
        *out = NULL;
    }
    if (out == NULL || validate_codec_config(config) != 0) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "invalid_configuration");
        }
        return -1;
    }
    miro_ego_warm_codecs_t *warm = calloc(1, sizeof(*warm));
    if (warm == NULL) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "out_of_memory");
        }
        return -1;
    }
    warm->key = codec_key_from_config(config);

    /* Keep warm standby codecs in initialized+configured state ONLY; deferring
     * hb_mm_mc_start() until recording begins eliminates Hobot libmultimedia's
     * continuous idle worker-thread CPU burn during persistent standby.
     * Overlap independent JPU (/dev/jpu) and VPU (/dev/vpu) init across 2 threads
     * while keeping both VPU encoder instances serialized on the caller thread. */
    jpu_prepare_task_t jpu_task = {
        .config = config,
        .warm = warm,
        .ret = 0,
    };
    pthread_t jpu_thread;
    const int jpu_async = (spawn_thread_masked(&jpu_thread, jpu_prepare_thread_main, &jpu_task) == 0);
    if (!jpu_async) {
        jpu_prepare_thread_main(&jpu_task);
    }

    const int encoder_count = config->single_sbs ? 1 : MIRO_EGO_EYES;
    const int enc_width = config->single_sbs ? config->sbs_width : (config->sbs_width / MIRO_EGO_EYES);
    warm->encoder_count = encoder_count;
    int vpu_ret = 0;
    int vpu_failed_eye = -1;
    for (int eye = 0; eye < encoder_count; eye += 1) {
        int ret = configure_encoder(&warm->encoders[eye], config, enc_width);
        if (ret == 0) {
            ret = codec_prepare(&warm->encoders[eye]);
        }
        if (ret != 0) {
            vpu_ret = ret;
            vpu_failed_eye = eye;
            break;
        }
        warm->encoder_initialized[eye] = 1;
    }

    if (jpu_async) {
        (void)pthread_join(jpu_thread, NULL);
    }

    if (jpu_task.ret != 0) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len,
                     "jpu_unavailable: MJPEG decoder init/configure failed (%d)", jpu_task.ret);
        }
        miro_ego_warm_codecs_destroy(warm);
        return -1;
    }
    if (vpu_ret != 0) {
        if (error != NULL && error_len > 0) {
            const char *eye_label = config->single_sbs
                                        ? "stereo"
                                        : EYE_NAMES[vpu_failed_eye >= 0 ? vpu_failed_eye : 0];
            snprintf(error, error_len,
                     "vpu_unavailable: %s video encoder init/configure failed (%d)",
                     eye_label, vpu_ret);
        }
        miro_ego_warm_codecs_destroy(warm);
        return -1;
    }

    *out = warm;
    return 0;
}

static int warm_codecs_start(miro_ego_warm_codecs_t *warm, char *error, size_t error_len)
{
    if (warm == NULL || !warm->decoder_initialized ||
        warm->encoder_count < 1 || warm->encoder_count > MIRO_EGO_EYES) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "invalid_codec_state");
        }
        return -1;
    }
    for (int eye = 0; eye < warm->encoder_count; eye += 1) {
        if (!warm->encoder_initialized[eye]) {
            if (error != NULL && error_len > 0) {
                snprintf(error, error_len, "invalid_codec_state");
            }
            return -1;
        }
    }
    if (!warm->decoder_started) {
        int ret = codec_begin(&warm->decoder);
        if (ret != 0) {
            if (error != NULL && error_len > 0) {
                snprintf(error, error_len,
                         "jpu_unavailable: MJPEG decoder start failed (%d)", ret);
            }
            return -1;
        }
        warm->decoder_started = 1;
    }
    for (int eye = 0; eye < warm->encoder_count; eye += 1) {
        if (!warm->encoder_started[eye]) {
            int ret = codec_begin(&warm->encoders[eye]);
            if (ret != 0) {
                if (error != NULL && error_len > 0) {
                    const char *eye_label =
                        warm->key.single_sbs ? "stereo" : EYE_NAMES[eye];
                    snprintf(error, error_len,
                             "vpu_unavailable: %s video encoder start failed (%d)",
                             eye_label, ret);
                }
                return -1;
            }
            warm->encoder_started[eye] = 1;
        }
    }
    return 0;
}

int miro_ego_warm_codecs_matches(const miro_ego_warm_codecs_t *warm,
                                 const miro_ego_pipeline_config_t *config)
{
    if (warm == NULL || validate_codec_config(config) != 0) {
        return 0;
    }
    if (!warm->decoder_initialized ||
        warm->encoder_count < 1 || warm->encoder_count > MIRO_EGO_EYES) {
        return 0;
    }
    if (warm->decoder_started) {
        return 0;
    }
    for (int eye = 0; eye < warm->encoder_count; eye += 1) {
        if (!warm->encoder_initialized[eye] || warm->encoder_started[eye]) {
            return 0;
        }
    }
    codec_key_t want = codec_key_from_config(config);
    return codec_key_equal(&warm->key, &want);
}

void miro_ego_warm_codecs_destroy(miro_ego_warm_codecs_t *warm)
{
    if (warm == NULL) {
        return;
    }
    const int has_vpu = warm->encoder_initialized[0] || warm->encoder_initialized[1];
    jpu_release_task_t jpu_task = {.warm = warm};
    pthread_t jpu_thread;
    int jpu_async = 0;
    if (warm->decoder_initialized && has_vpu) {
        jpu_async = (spawn_thread_masked(&jpu_thread, jpu_release_thread_main, &jpu_task) == 0);
    }

    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
        if (warm->encoder_initialized[eye]) {
            codec_release_state(&warm->encoders[eye], warm->encoder_initialized[eye],
                                warm->encoder_started[eye],
                                atomic_load(&warm->encoder_used[eye]) != 0);
            warm->encoder_started[eye] = 0;
            warm->encoder_initialized[eye] = 0;
        }
    }

    if (jpu_async) {
        (void)pthread_join(jpu_thread, NULL);
    } else if (warm->decoder_initialized) {
        jpu_release_thread_main(&jpu_task);
    }
    free(warm);
}

/* --------------------------------------------------------------- muxer --- */

static void sync_item_free(sync_item_t *item)
{
    free(item);
}

static sync_item_t *sync_item_acquire(miro_ego_pipeline_t *pipeline, size_t payload_bytes)
{
    sync_item_t *item = NULL;
    pthread_mutex_lock(&pipeline->sync_lock);
    if (pipeline->sync_free_head != NULL) {
        item = pipeline->sync_free_head;
        pipeline->sync_free_head = item->next;
        pipeline->sync_free_count -= 1u;
        item->next = NULL;
    }
    pthread_mutex_unlock(&pipeline->sync_lock);

    if (item == NULL) {
        if (payload_bytes > SIZE_MAX - sizeof(sync_item_t)) {
            return NULL;
        }
        item = malloc(sizeof(sync_item_t) + payload_bytes);
        if (item == NULL) {
            return NULL;
        }
        item->data_cap = payload_bytes;
    } else if (item->data_cap < payload_bytes) {
        if (payload_bytes > SIZE_MAX - sizeof(sync_item_t)) {
            free(item);
            return NULL;
        }
        sync_item_t *grown = realloc(item, sizeof(sync_item_t) + payload_bytes);
        if (grown == NULL) {
            free(item);
            return NULL;
        }
        item = grown;
        item->data_cap = payload_bytes;
    }
    item->next = NULL;
    item->frame_seq = 0ULL;
    item->monotonic_ns = 0ULL;
    item->sample_number = 0ULL;
    item->duration_ticks = 0u;
    item->pcm_len = 0u;
    item->meta_len = 0u;
    item->pcm = NULL;
    item->meta_json = NULL;
    return item;
}

static void sync_item_recycle(miro_ego_pipeline_t *pipeline, sync_item_t *item)
{
    if (item == NULL) {
        return;
    }
    pthread_mutex_lock(&pipeline->sync_lock);
    if (pipeline->sync_free_count < MAX_RECYCLED_SYNC_ITEMS) {
        item->next = pipeline->sync_free_head;
        pipeline->sync_free_head = item;
        pipeline->sync_free_count += 1u;
        pthread_mutex_unlock(&pipeline->sync_lock);
        return;
    }
    pthread_mutex_unlock(&pipeline->sync_lock);
    sync_item_free(item);
}

static void frag_job_free(frag_job_t *job)
{
    if (job == NULL) {
        return;
    }
    miro_ego_bbuf_free(&job->moof_hdr);
    for (int t = 0; t < MIRO_EGO_FMP4_MAX_TRACKS; t += 1) {
        miro_ego_bbuf_free(&job->track_payloads[t]);
    }
    miro_ego_bbuf_free(&job->imu_payload);
    free(job);
}

static frag_job_t *writer_acquire_job(miro_ego_pipeline_t *pipeline)
{
    pthread_mutex_lock(&pipeline->writer_lock);
    frag_job_t *job = pipeline->writer_free_head;
    if (job != NULL) {
        pipeline->writer_free_head = job->next;
        pipeline->writer_free_count -= 1u;
        job->next = NULL;
    }
    pthread_mutex_unlock(&pipeline->writer_lock);
    if (job == NULL) {
        job = calloc(1, sizeof(*job));
    }
    return job;
}

static void writer_recycle_job(miro_ego_pipeline_t *pipeline, frag_job_t *job)
{
    if (job == NULL) {
        return;
    }
    job->moof_hdr.len = 0u;
    for (int t = 0; t < MIRO_EGO_FMP4_MAX_TRACKS; t += 1) {
        job->track_payloads[t].len = 0u;
    }
    job->imu_payload.len = 0u;
    job->num_tracks = 0;
    job->len = 0u;
    pthread_mutex_lock(&pipeline->writer_lock);
    if (pipeline->writer_free_count < MAX_RECYCLED_FRAG_JOBS) {
        job->next = pipeline->writer_free_head;
        pipeline->writer_free_head = job;
        pipeline->writer_free_count += 1u;
        pthread_mutex_unlock(&pipeline->writer_lock);
        return;
    }
    pthread_mutex_unlock(&pipeline->writer_lock);
    frag_job_free(job);
}

static int sync_push_locked(miro_ego_pipeline_t *pipeline, sync_item_t *item)
{
    if (pipeline->sync_count >= MAX_SYNC_QUEUE_ITEMS) {
        return -1;
    }
    item->next = NULL;
    if (pipeline->sync_tail != NULL) {
        pipeline->sync_tail->next = item;
    } else {
        pipeline->sync_head = item;
    }
    pipeline->sync_tail = item;
    pipeline->sync_count += 1u;
    pthread_cond_signal(&pipeline->sync_cond);
    return 0;
}

static int sync_remove_tail_locked(miro_ego_pipeline_t *pipeline, sync_item_t *target)
{
    if (pipeline->sync_tail != target) {
        return 0;
    }
    sync_item_t *prev = NULL;
    sync_item_t *cur = pipeline->sync_head;
    while (cur != NULL && cur != target) {
        prev = cur;
        cur = cur->next;
    }
    if (cur == target) {
        if (prev != NULL) {
            prev->next = NULL;
        } else {
            pipeline->sync_head = NULL;
        }
        pipeline->sync_tail = prev;
        pipeline->sync_count -= 1u;
        return 1;
    }
    return 0;
}

static sync_item_t *sync_pop(miro_ego_pipeline_t *pipeline)
{
    pthread_mutex_lock(&pipeline->sync_lock);
    while (pipeline->sync_head == NULL && !pipeline->sync_stop &&
           atomic_load(&pipeline->failed) == 0) {
        pthread_cond_wait(&pipeline->sync_cond, &pipeline->sync_lock);
    }
    sync_item_t *item = pipeline->sync_head;
    if (item != NULL) {
        pipeline->sync_head = item->next;
        if (pipeline->sync_head == NULL) {
            pipeline->sync_tail = NULL;
        }
        item->next = NULL;
        pipeline->sync_count -= 1u;
    }
    pthread_mutex_unlock(&pipeline->sync_lock);
    return item;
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

static int writev_all_fd(int fd, struct iovec *iov, int iovcnt)
{
    int idx = 0;
    while (idx < iovcnt) {
        if (iov[idx].iov_len == 0u) {
            idx += 1;
            continue;
        }
        ssize_t n = writev(fd, &iov[idx], iovcnt - idx);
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
        size_t rem = (size_t)n;
        while (idx < iovcnt && rem >= iov[idx].iov_len) {
            rem -= iov[idx].iov_len;
            idx += 1;
        }
        if (idx < iovcnt && rem > 0u) {
            iov[idx].iov_base = (uint8_t *)iov[idx].iov_base + rem;
            iov[idx].iov_len -= rem;
        }
    }
    return 0;
}

static int durable_sync_fd(int fd)
{
    int sync_ret;
    do {
        sync_ret = fdatasync(fd);
    } while (sync_ret < 0 && errno == EINTR);
    if (sync_ret < 0 && (errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP)) {
        do {
            sync_ret = fsync(fd);
        } while (sync_ret < 0 && errno == EINTR);
    }
    return sync_ret;
}

static int durable_sync_dir(const char *dir_path)
{
    int dir_fd;
    do {
        dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (dir_fd < 0 && errno == EINTR);
    if (dir_fd < 0) {
        return -1;
    }
    int sync_ret;
    do {
        sync_ret = fsync(dir_fd);
    } while (sync_ret < 0 && errno == EINTR);
    if (sync_ret != 0 && (errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP)) {
        do {
            sync_ret = syncfs(dir_fd);
        } while (sync_ret < 0 && errno == EINTR);
    }
    int saved_errno = errno;
    close(dir_fd);
    if (sync_ret != 0 && saved_errno != EINVAL && saved_errno != ENOSYS &&
        saved_errno != EOPNOTSUPP) {
        errno = saved_errno;
        return -1;
    }
    return 0;
}

static int writer_enqueue(miro_ego_pipeline_t *pipeline, frag_job_t *job)
{
    pthread_mutex_lock(&pipeline->writer_lock);
    while (pipeline->pending_frags >= MAX_PENDING_FRAGMENTS &&
           !pipeline->writer_stop && atomic_load(&pipeline->failed) == 0) {
        pthread_cond_wait(&pipeline->writer_space_cond, &pipeline->writer_lock);
    }
    if (pipeline->writer_stop || atomic_load(&pipeline->failed) != 0) {
        pthread_mutex_unlock(&pipeline->writer_lock);
        return -1;
    }
    job->next = NULL;
    if (pipeline->writer_tail != NULL) {
        pipeline->writer_tail->next = job;
    } else {
        pipeline->writer_head = job;
    }
    pipeline->writer_tail = job;
    pipeline->pending_frags += 1u;
    pthread_cond_signal(&pipeline->writer_cond);
    pthread_mutex_unlock(&pipeline->writer_lock);
    return 0;
}

static void *writer_thread_main(void *argument)
{
    set_current_thread_name("enc-writer");
    miro_ego_pipeline_t *pipeline = (miro_ego_pipeline_t *)argument;
    const int sync_cadence =
        pipeline->fdatasync_every_fragments > 0 ? pipeline->fdatasync_every_fragments : 1;
    int has_unsynced = 0;
    uint64_t unsynced_start = 0ULL;
    uint64_t unsynced_len = 0ULL;
    int has_imu_unsynced = 0;
    uint64_t imu_unsynced_start = 0ULL;
    uint64_t imu_unsynced_len = 0ULL;

    for (;;) {
        pthread_mutex_lock(&pipeline->writer_lock);
        while (pipeline->writer_head == NULL && !pipeline->writer_stop) {
            pthread_cond_wait(&pipeline->writer_cond, &pipeline->writer_lock);
        }
        frag_job_t *job = pipeline->writer_head;
        if (job != NULL) {
            pipeline->writer_head = job->next;
            if (pipeline->writer_head == NULL) {
                pipeline->writer_tail = NULL;
            }
            pipeline->pending_frags -= 1u;
            pthread_cond_signal(&pipeline->writer_space_cond);
        }
        int fd = pipeline->writer_fd;
        int imu_fd = pipeline->writer_imu_fd;
        pthread_mutex_unlock(&pipeline->writer_lock);

        if (job == NULL) {
            break;
        }
        if (atomic_load(&pipeline->failed) == 0 && fd >= 0) {
            unsigned long long w0 = monotonic_time_ns();
            struct iovec iov[1 + MIRO_EGO_FMP4_MAX_TRACKS];
            int iovcnt = 0;
            if (job->moof_hdr.len > 0u) {
                iov[iovcnt].iov_base = job->moof_hdr.data;
                iov[iovcnt].iov_len = job->moof_hdr.len;
                iovcnt += 1;
            }
            for (int t = 0; t < job->num_tracks && t < MIRO_EGO_FMP4_MAX_TRACKS; t += 1) {
                if (job->track_payloads[t].len > 0u) {
                    iov[iovcnt].iov_base = job->track_payloads[t].data;
                    iov[iovcnt].iov_len = job->track_payloads[t].len;
                    iovcnt += 1;
                }
            }
            int write_ok = 1;
            if (writev_all_fd(fd, iov, iovcnt) != 0) {
                fail(pipeline, "fragment_write_failed: index=%d: %s",
                     job->index, strerror(errno));
                write_ok = 0;
            }
            if (write_ok && imu_fd >= 0 && job->imu_payload.len > 0u) {
                uint64_t imu_off = pipeline->imu_stream_sha_bytes;
                if (write_all_fd(imu_fd, job->imu_payload.data, job->imu_payload.len) != 0) {
                    fail(pipeline, "imu_sidecar_write_failed: index=%d: %s",
                         job->index, strerror(errno));
                    write_ok = 0;
                } else {
#ifdef __linux__
                    (void)sync_file_range(imu_fd, (off_t)imu_off, (off_t)job->imu_payload.len,
                                          SYNC_FILE_RANGE_WRITE);
#endif
                    if (pipeline->imu_stream_sha_init) {
                        miro_ego_sha256_update(&pipeline->imu_stream_sha,
                                               job->imu_payload.data,
                                               job->imu_payload.len);
                        pipeline->imu_stream_sha_bytes += (uint64_t)job->imu_payload.len;
                    }
                    if (!has_imu_unsynced) {
                        imu_unsynced_start = imu_off;
                        imu_unsynced_len = (uint64_t)job->imu_payload.len;
                        has_imu_unsynced = 1;
                    } else {
                        imu_unsynced_len += (uint64_t)job->imu_payload.len;
                    }
                }
            }
            if (write_ok) {
#ifdef __linux__
                /* Kick off async page-cache writeback on every fragment so SD I/O
                 * overlaps with CPU SHA-256 hashing and subsequent encoding. */
                if (job->len > 0u) {
                    (void)sync_file_range(fd, (off_t)job->frag_offset, (off_t)job->len,
                                          SYNC_FILE_RANGE_WRITE);
                }
#endif
                if (pipeline->stream_sha_init && job->len > 0u) {
                    if (job->moof_hdr.len > 0u) {
                        miro_ego_sha256_update(&pipeline->stream_sha,
                                               job->moof_hdr.data,
                                               job->moof_hdr.len);
                    }
                    for (int t = 0; t < job->num_tracks && t < MIRO_EGO_FMP4_MAX_TRACKS; t += 1) {
                        if (job->track_payloads[t].len > 0u) {
                            miro_ego_sha256_update(&pipeline->stream_sha,
                                                   job->track_payloads[t].data,
                                                   job->track_payloads[t].len);
                        }
                    }
                    pipeline->stream_sha_bytes += (uint64_t)job->len;
                }
                if (!has_unsynced) {
                    unsynced_start = job->frag_offset;
                    unsynced_len = (uint64_t)job->len;
                    has_unsynced = 1;
                } else {
                    unsynced_len += (uint64_t)job->len;
                }
                const int should_sync =
                    (sync_cadence <= 1) || (((job->index + 1) % sync_cadence) == 0);
                int sync_ok = 1;
                if (should_sync) {
                    unsigned long long fs0 = monotonic_time_ns();
                    if (durable_sync_fd(fd) != 0) {
                        fail(pipeline, "fragment_sync_failed: index=%d: %s",
                             job->index, strerror(errno));
                        sync_ok = 0;
                    } else {
                        unsigned long long fs_dt = monotonic_time_ns() - fs0;
                        atomic_fetch_add(&pipeline->fdatasync_count, 1ULL);
                        atomic_fetch_add(&pipeline->sum_fdatasync_ns, fs_dt);
                        observe_max(&pipeline->max_fdatasync_ns, fs_dt);
                        if (unsynced_len > 0ULL) {
                            (void)posix_fadvise(fd, (off_t)unsynced_start,
                                                (off_t)unsynced_len, POSIX_FADV_DONTNEED);
                        }
                        has_unsynced = 0;
                        unsynced_len = 0ULL;
                        if (imu_fd >= 0 && has_imu_unsynced) {
                            if (durable_sync_fd(imu_fd) != 0) {
                                fail(pipeline, "imu_sidecar_sync_failed: index=%d: %s",
                                     job->index, strerror(errno));
                                sync_ok = 0;
                            } else {
                                if (imu_unsynced_len > 0ULL) {
                                    (void)posix_fadvise(imu_fd, (off_t)imu_unsynced_start,
                                                        (off_t)imu_unsynced_len,
                                                        POSIX_FADV_DONTNEED);
                                }
                                has_imu_unsynced = 0;
                                imu_unsynced_len = 0ULL;
                            }
                        }
                    }
                }
                if (sync_ok) {
                    observe_max(&pipeline->eyes[0].max_write_ns, monotonic_time_ns() - w0);
                    atomic_fetch_add(&pipeline->fragments_written, 1ULL);
                    if (pipeline->on_fragment != NULL) {
                        pipeline->on_fragment(pipeline->user, job->index,
                                              job->start_frame, job->end_frame,
                                              job->duration_ticks,
                                              job->frag_offset,
                                              (unsigned long long)job->len);
                    }
                }
            }
        }
        writer_recycle_job(pipeline, job);
    }
    return NULL;
}

static int resolve_output_paths(const miro_ego_pipeline_t *pipeline,
                                char *rel_out, size_t rel_cap,
                                char *abs_out, size_t abs_cap)
{
    if (pipeline->out_dir_owned == NULL || pipeline->out_dir_owned[0] == '\0') {
        return -1;
    }
    const char *name = (pipeline->output_file_owned != NULL &&
                        pipeline->output_file_owned[0] != '\0')
                           ? pipeline->output_file_owned
                           : "session.mp4";
    if (!miro_ego_is_valid_output_filename(name)) {
        return -1;
    }
    int n1 = snprintf(rel_out, rel_cap, "%s", name);
    int n2 = snprintf(abs_out, abs_cap, "%s/%s", pipeline->out_dir_owned, name);
    if (n1 < 0 || (size_t)n1 >= rel_cap || n2 < 0 || (size_t)n2 >= abs_cap) {
        return -1;
    }
    return 0;
}

static int resolve_imu_sidecar_paths(const miro_ego_pipeline_t *pipeline,
                                     char *rel_out, size_t rel_cap,
                                     char *abs_out, size_t abs_cap)
{
    if (pipeline->imu_sidecar_owned == NULL || pipeline->imu_sidecar_owned[0] == '\0') {
        rel_out[0] = '\0';
        abs_out[0] = '\0';
        return 0;
    }
    if (pipeline->out_dir_owned == NULL || pipeline->out_dir_owned[0] == '\0' ||
        !miro_ego_is_valid_output_filename(pipeline->imu_sidecar_owned)) {
        return -1;
    }
    int n1 = snprintf(rel_out, rel_cap, "%s", pipeline->imu_sidecar_owned);
    int n2 = snprintf(abs_out, abs_cap, "%s/%s",
                      pipeline->out_dir_owned, pipeline->imu_sidecar_owned);
    if (n1 < 0 || (size_t)n1 >= rel_cap || n2 < 0 || (size_t)n2 >= abs_cap) {
        return -1;
    }
    return 1;
}

static int append_json_escaped_string(miro_ego_bbuf_t *buf, const char *str)
{
    if (miro_ego_bbuf_append(buf, "\"", 1u) != 0) {
        return -1;
    }
    const unsigned char *p = (const unsigned char *)(str != NULL ? str : "");
    while (*p != '\0') {
        char esc[8];
        size_t esc_len = 0u;
        switch (*p) {
        case '"':  esc[0] = '\\'; esc[1] = '"';  esc_len = 2u; break;
        case '\\': esc[0] = '\\'; esc[1] = '\\'; esc_len = 2u; break;
        case '\b': esc[0] = '\\'; esc[1] = 'b';  esc_len = 2u; break;
        case '\f': esc[0] = '\\'; esc[1] = 'f';  esc_len = 2u; break;
        case '\n': esc[0] = '\\'; esc[1] = 'n';  esc_len = 2u; break;
        case '\r': esc[0] = '\\'; esc[1] = 'r';  esc_len = 2u; break;
        case '\t': esc[0] = '\\'; esc[1] = 't';  esc_len = 2u; break;
        default:
            if (*p < 0x20u) {
                int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
                if (n <= 0 || (size_t)n >= sizeof(esc)) {
                    return -1;
                }
                esc_len = (size_t)n;
            } else {
                esc[0] = (char)*p;
                esc_len = 1u;
            }
            break;
        }
        if (miro_ego_bbuf_append(buf, esc, esc_len) != 0) {
            return -1;
        }
        p += 1;
    }
    return miro_ego_bbuf_append(buf, "\"", 1u);
}

static unsigned long long count_meta_imu_samples(const uint8_t *meta, size_t len)
{
    if (meta == NULL || len < 2u) {
        return 0ULL;
    }
    int depth = 0;
    int in_str = 0;
    int esc = 0;
    size_t i = 0u;
    while (i < len) {
        uint8_t c = meta[i];
        if (in_str) {
            if (esc) {
                esc = 0;
            } else if (c == '\\') {
                esc = 1;
            } else if (c == '"') {
                in_str = 0;
            }
            i += 1u;
            continue;
        }
        if (c == '"') {
            if (depth == 1 && i + 5u <= len && memcmp(meta + i, "\"imu\"", 5u) == 0) {
                size_t j = i + 5u;
                while (j < len && (meta[j] == ' ' || meta[j] == '\t' ||
                                   meta[j] == '\r' || meta[j] == '\n')) {
                    j += 1u;
                }
                if (j < len && meta[j] == ':') {
                    j += 1u;
                    while (j < len && (meta[j] == ' ' || meta[j] == '\t' ||
                                       meta[j] == '\r' || meta[j] == '\n')) {
                        j += 1u;
                    }
                    if (j < len && meta[j] == '[') {
                        j += 1u;
                        while (j < len && (meta[j] == ' ' || meta[j] == '\t' ||
                                           meta[j] == '\r' || meta[j] == '\n')) {
                            j += 1u;
                        }
                        if (j < len && meta[j] == ']') {
                            return 0ULL;
                        }
                        unsigned long long count = 0ULL;
                        int arr_depth = 1;
                        int elem_in_str = 0;
                        int elem_esc = 0;
                        int saw_elem = 0;
                        while (j < len && arr_depth > 0) {
                            uint8_t ch = meta[j++];
                            if (elem_in_str) {
                                if (elem_esc) {
                                    elem_esc = 0;
                                } else if (ch == '\\') {
                                    elem_esc = 1;
                                } else if (ch == '"') {
                                    elem_in_str = 0;
                                }
                                continue;
                            }
                            if (ch == '"') {
                                if (arr_depth == 1) {
                                    saw_elem = 1;
                                }
                                elem_in_str = 1;
                            } else if (ch == '[' || ch == '{') {
                                if (arr_depth == 1) {
                                    saw_elem = 1;
                                }
                                arr_depth += 1;
                            } else if (ch == ']' || ch == '}') {
                                arr_depth -= 1;
                                if (arr_depth == 0) {
                                    if (saw_elem) {
                                        count += 1ULL;
                                    }
                                    return count;
                                }
                            } else if (ch == ',' && arr_depth == 1) {
                                if (saw_elem) {
                                    count += 1ULL;
                                    saw_elem = 0;
                                }
                            } else if (arr_depth == 1 && ch != ' ' && ch != '\t' &&
                                       ch != '\r' && ch != '\n') {
                                saw_elem = 1;
                            }
                        }
                        return count;
                    }
                }
            }
            in_str = 1;
            i += 1u;
            continue;
        }
        if (c == '{' || c == '[') {
            depth += 1;
        } else if ((c == '}' || c == ']') && depth > 0) {
            depth -= 1;
        }
        i += 1u;
    }
    return 0ULL;
}

static int append_imu_sidecar_frame(miro_ego_bbuf_t *buf, unsigned long long ordinal,
                                    unsigned long long pts_ticks,
                                    const uint8_t *meta_ptr, size_t meta_len)
{
    if (buf == NULL || meta_ptr == NULL || meta_len < 2u) {
        return -1;
    }
    size_t start = 0u;
    size_t end = meta_len;
    while (start < end && (meta_ptr[start] == ' ' || meta_ptr[start] == '\t' ||
                           meta_ptr[start] == '\r' || meta_ptr[start] == '\n')) {
        start += 1u;
    }
    while (end > start && (meta_ptr[end - 1u] == ' ' || meta_ptr[end - 1u] == '\t' ||
                           meta_ptr[end - 1u] == '\r' || meta_ptr[end - 1u] == '\n')) {
        end -= 1u;
    }
    if (end - start < 2u || meta_ptr[start] != '{' || meta_ptr[end - 1u] != '}') {
        return -1;
    }
    size_t inner_start = start + 1u;
    size_t inner_end = end - 1u;
    while (inner_start < inner_end &&
           (meta_ptr[inner_start] == ' ' || meta_ptr[inner_start] == '\t' ||
            meta_ptr[inner_start] == '\r' || meta_ptr[inner_start] == '\n')) {
        inner_start += 1u;
    }
    while (inner_end > inner_start &&
           (meta_ptr[inner_end - 1u] == ' ' || meta_ptr[inner_end - 1u] == '\t' ||
            meta_ptr[inner_end - 1u] == '\r' || meta_ptr[inner_end - 1u] == '\n')) {
        inner_end -= 1u;
    }

    char prefix[64];
    int pn = snprintf(prefix, sizeof(prefix),
                      ordinal == 0ULL ? "\n{\"pts_ticks\":%llu" : ",\n{\"pts_ticks\":%llu",
                      pts_ticks);
    if (pn <= 0 || (size_t)pn >= sizeof(prefix)) {
        return -1;
    }
    if (miro_ego_bbuf_append(buf, prefix, (size_t)pn) != 0) {
        return -1;
    }
    if (inner_end > inner_start) {
        if (miro_ego_bbuf_append(buf, ",", 1u) != 0 ||
            miro_ego_bbuf_append(buf, meta_ptr + inner_start, inner_end - inner_start) != 0) {
            return -1;
        }
    }
    return miro_ego_bbuf_append(buf, "}", 1u);
}

static void *mux_combiner_thread_main(void *argument)
{
    set_current_thread_name("enc-mux");
    miro_ego_pipeline_t *pipeline = (miro_ego_pipeline_t *)argument;
    const int enc_count = pipeline->encoder_count;
    miro_ego_fmp4_t mx;
    memset(&mx, 0, sizeof(mx));
    miro_ego_bbuf_t tail_frag_buf = {0};
    miro_ego_bbuf_t mfra_buf = {0};
    miro_ego_bbuf_t imu_pending_buf = {0};
    miro_ego_bbuf_t imu_trailer_buf = {0};
    uint8_t *flac_buf = NULL;
    size_t flac_cap = 0u;
    size_t flac_len = 0u;
    int16_t *flac_l = NULL;
    int16_t *flac_r = NULL;
    int16_t *silent_pcm = NULL;
    size_t silent_cap_samples = 0u;
    int out_fd = -1;
    int imu_fd = -1;

    if (pipeline->audio_tracks > 0) {
        flac_l = malloc(65536u * sizeof(int16_t));
        flac_r = malloc(65536u * sizeof(int16_t));
        if (flac_l == NULL || flac_r == NULL) {
            fail(pipeline, "out_of_memory: flac scratch");
            goto cleanup;
        }
    }

    char rel_path[PATH_LEN] = {0};
    char abs_path[PATH_LEN] = {0};
    if (resolve_output_paths(pipeline, rel_path, sizeof(rel_path),
                             abs_path, sizeof(abs_path)) != 0) {
        fail(pipeline, "output_path_too_long");
        goto cleanup;
    }

    char imu_rel_path[PATH_LEN] = {0};
    char imu_abs_path[PATH_LEN] = {0};
    const int want_imu_sidecar = resolve_imu_sidecar_paths(
        pipeline, imu_rel_path, sizeof(imu_rel_path), imu_abs_path, sizeof(imu_abs_path));
    if (want_imu_sidecar < 0) {
        fail(pipeline, "imu_sidecar_path_invalid");
        goto cleanup;
    }

    const uint32_t default_dur =
        pipeline->config.fps > 0
            ? (pipeline->timescale / (uint32_t)pipeline->config.fps)
            : 1600u;

    int mx_opened = 0;
    int writable = 1;
    int frag_index = 0;
    unsigned long long ordinal = 0ULL;
    unsigned long long frag_start_frame = 0ULL;
    unsigned long long total_ticks = 0ULL;
    unsigned long long imu_sample_count = 0ULL;

    for (;;) {
        miro_ego_packet_t *pkt_l = miro_ego_packet_queue_pop(&pipeline->eyes[0].packets);
        miro_ego_packet_t *pkt_r =
            enc_count > 1 ? miro_ego_packet_queue_pop(&pipeline->eyes[1].packets) : NULL;
        if (pkt_l == NULL || (enc_count > 1 && pkt_r == NULL)) {
            if (pkt_l != NULL) miro_ego_packet_queue_done(&pipeline->eyes[0].packets, pkt_l);
            if (pkt_r != NULL) miro_ego_packet_queue_done(&pipeline->eyes[1].packets, pkt_r);
            break;
        }
        sync_item_t *sb = sync_pop(pipeline);

        if (writable && atomic_load(&pipeline->failed) == 0) {
            int is_idr_l = pkt_l->key_frame;
            int is_idr_r = enc_count > 1 ? pkt_r->key_frame : 1;
            if (!pkt_l->is_avcc || pkt_l->size > UINT32_MAX ||
                (enc_count > 1 && (!pkt_r->is_avcc || pkt_r->size > UINT32_MAX))) {
                fail(pipeline, "video_annexb_parse_failed: frame=%llu", ordinal);
                writable = 0;
            }
            if (writable && ordinal == frag_start_frame && (!is_idr_l || !is_idr_r)) {
                fail(pipeline, "segment_missing_idr: frame=%llu", ordinal);
                writable = 0;
            }

            if (writable && !mx_opened) {
                if (!pkt_l->ps_complete || (enc_count > 1 && !pkt_r->ps_complete)) {
                    fail(pipeline, "video_missing_parameter_sets: frame=%llu", ordinal);
                    writable = 0;
                } else {
                    miro_ego_bbuf_t hdr_buf = {0};
                    miro_ego_video_ps_t eye_ps[MIRO_EGO_EYES] = {{0}, {0}};
                    int ps_ok = 1;
                    for (int e = 0; e < enc_count; e += 1) {
                        pthread_mutex_lock(&pipeline->eyes[e].ps_lock);
                        if (!pipeline->eyes[e].ps_complete ||
                            !miro_ego_video_ps_is_complete(pipeline->config.hevc,
                                                           &pipeline->eyes[e].ps) ||
                            miro_ego_video_ps_clone(&pipeline->eyes[e].ps, &eye_ps[e]) != 0) {
                            ps_ok = 0;
                        }
                        pthread_mutex_unlock(&pipeline->eyes[e].ps_lock);
                    }
                    if (!ps_ok) {
                        for (int e = 0; e < enc_count; e += 1) {
                            miro_ego_video_ps_free(&eye_ps[e]);
                        }
                        fail(pipeline, "video_missing_parameter_sets: frame=%llu", ordinal);
                        writable = 0;
                    } else {
                        do {
                            out_fd = open(abs_path,
                                          O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                                          0640);
                        } while (out_fd < 0 && errno == EINTR);
                        if (out_fd < 0) {
                            fail(pipeline, "segment_open_failed: open %s: %s",
                                 rel_path, strerror(errno));
                            writable = 0;
                        } else if (miro_ego_fmp4_init_ex(&mx, out_fd, pipeline->config.hevc,
                                                         enc_count, pipeline->audio_tracks,
                                                         pipeline->enc_width,
                                                         pipeline->config.height,
                                                         pipeline->timescale) != 0 ||
                                   miro_ego_fmp4_build_header(&mx, eye_ps, &hdr_buf, 0) != 0 ||
                                   write_all_fd(out_fd, hdr_buf.data, hdr_buf.len) != 0 ||
                                   durable_sync_fd(out_fd) != 0) {
                            miro_ego_bbuf_free(&hdr_buf);
                            fail(pipeline, "muxer_header_failed: %s", rel_path);
                            writable = 0;
                        } else {
                            miro_ego_sha256_init(&pipeline->stream_sha);
                            miro_ego_sha256_update(&pipeline->stream_sha,
                                                   hdr_buf.data, hdr_buf.len);
                            pipeline->stream_sha_bytes = (uint64_t)hdr_buf.len;
                            pipeline->stream_sha_init = 1;
                            miro_ego_bbuf_free(&hdr_buf);
                            if (want_imu_sidecar > 0) {
                                char imu_hdr[512];
                                int ih = snprintf(
                                    imu_hdr, sizeof(imu_hdr),
                                    "{\"schema\":\"miro-ego.imu-sync.v1\","
                                    "\"timescale\":%u,"
                                    "\"units\":\"raw_int16\","
                                    "\"coordinate_frame\":\"raw_device_axes\","
                                    "\"imu_columns\":[\"host_monotonic_ns\",\"accel_x\","
                                    "\"accel_y\",\"accel_z\",\"gyro_x\",\"gyro_y\",\"gyro_z\"],"
                                    "\"frames\":[",
                                    pipeline->timescale);
                                do {
                                    imu_fd = open(
                                        imu_abs_path,
                                        O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                                        0640);
                                } while (imu_fd < 0 && errno == EINTR);
                                if (imu_fd < 0 || ih <= 0 || (size_t)ih >= sizeof(imu_hdr) ||
                                    write_all_fd(imu_fd, (const uint8_t *)imu_hdr, (size_t)ih) != 0 ||
                                    durable_sync_fd(imu_fd) != 0) {
                                    fail(pipeline, "imu_sidecar_open_failed: %s: %s",
                                         imu_rel_path, strerror(errno));
                                    writable = 0;
                                } else {
                                    miro_ego_sha256_init(&pipeline->imu_stream_sha);
                                    miro_ego_sha256_update(&pipeline->imu_stream_sha,
                                                           (const uint8_t *)imu_hdr, (size_t)ih);
                                    pipeline->imu_stream_sha_bytes = (uint64_t)ih;
                                    pipeline->imu_stream_sha_init = 1;
                                }
                            }
                            if (writable) {
                                pthread_mutex_lock(&pipeline->writer_lock);
                                pipeline->writer_fd = out_fd;
                                pipeline->writer_imu_fd = imu_fd;
                                pthread_mutex_unlock(&pipeline->writer_lock);
                                mx_opened = 1;
                            }
                        }
                        for (int e = 0; e < enc_count; e += 1) {
                            miro_ego_video_ps_free(&eye_ps[e]);
                        }
                    }
                }
            }

            if (writable) {
                uint32_t dur = (sb != NULL && sb->duration_ticks > 0u)
                                   ? sb->duration_ticks
                                   : default_dur;
                uint64_t sample_no = total_ticks;

                if (pipeline->audio_tracks > 0) {
                    const int16_t *pcm_ptr = NULL;
                    uint32_t blocksize = dur;
                    if (sb != NULL && sb->pcm_len > 0u) {
                        if (sb->pcm_len % 4u != 0u ||
                            sb->pcm_len / 4u != dur ||
                            dur == 0u || dur > 65535u) {
                            fail(pipeline, "sync_audio_duration_mismatch: frame=%llu pcm=%u dur=%u",
                                 ordinal, sb->pcm_len, dur);
                            writable = 0;
                        } else {
                            pcm_ptr = (const int16_t *)sb->pcm;
                            blocksize = sb->pcm_len / 4u;
                        }
                    } else {
                        if (blocksize == 0u || blocksize > 65535u) {
                            fail(pipeline, "invalid_audio_blocksize: %u", blocksize);
                            writable = 0;
                        } else {
                            if ((size_t)blocksize * 2u > silent_cap_samples) {
                                int16_t *np = realloc(silent_pcm,
                                                      (size_t)blocksize * 2u * sizeof(int16_t));
                                if (np == NULL) {
                                    fail(pipeline, "out_of_memory: silent pcm");
                                    writable = 0;
                                } else {
                                    memset(np, 0, (size_t)blocksize * 2u * sizeof(int16_t));
                                    silent_pcm = np;
                                    silent_cap_samples = (size_t)blocksize * 2u;
                                }
                            }
                            pcm_ptr = silent_pcm;
                        }
                    }
                    if (writable &&
                        miro_ego_flac_encode_frame(&flac_buf, &flac_cap, &flac_len, pcm_ptr,
                                                   blocksize, sample_no, flac_l, flac_r) != 0) {
                        fail(pipeline, "flac_encode_failed: frame=%llu", ordinal);
                        writable = 0;
                    }
                }

                char fallback_meta[128];
                const uint8_t *meta_ptr = NULL;
                uint32_t meta_len = 0u;
                if (sb != NULL && sb->meta_json != NULL && sb->meta_len > 0u) {
                    meta_ptr = sb->meta_json;
                    meta_len = sb->meta_len;
                } else {
                    int ml = snprintf(fallback_meta, sizeof(fallback_meta),
                                      "{\"seq\":%llu,\"ticks\":%u}", ordinal, dur);
                    meta_ptr = (const uint8_t *)fallback_meta;
                    meta_len = ml > 0 ? (uint32_t)ml : 2u;
                }

                if (writable) {
                    uint32_t flags_l = is_idr_l ? 0x02000000u : 0x01010000u;
                    int audio_track = enc_count;
                    int meta_track = enc_count + (pipeline->audio_tracks > 0 ? 1 : 0);
                    int push_err = 0;
                    if (miro_ego_fmp4_push_sample(&mx, 0, dur, pkt_l->data,
                                                  (uint32_t)pkt_l->size, flags_l) != 0) {
                        push_err = 1;
                    }
                    if (!push_err && enc_count > 1) {
                        uint32_t flags_r = is_idr_r ? 0x02000000u : 0x01010000u;
                        if (miro_ego_fmp4_push_sample(&mx, 1, dur, pkt_r->data,
                                                      (uint32_t)pkt_r->size, flags_r) != 0) {
                            push_err = 1;
                        }
                    }
                    if (!push_err && pipeline->audio_tracks > 0) {
                        if (miro_ego_fmp4_push_sample(&mx, audio_track, dur, flac_buf,
                                                      (uint32_t)flac_len, 0x02000000u) != 0) {
                            push_err = 1;
                        }
                    }
                    if (!push_err &&
                        miro_ego_fmp4_push_sample(&mx, meta_track, dur, meta_ptr,
                                                  meta_len, 0x02000000u) != 0) {
                        push_err = 1;
                    }
                    if (push_err) {
                        fail(pipeline, "fmp4_push_sample_failed: frame=%llu", ordinal);
                        writable = 0;
                    }
                }

                if (writable && want_imu_sidecar > 0) {
                    if (append_imu_sidecar_frame(&imu_pending_buf, ordinal, total_ticks,
                                                 meta_ptr, (size_t)meta_len) != 0) {
                        fail(pipeline, "imu_sidecar_format_failed: frame=%llu", ordinal);
                        writable = 0;
                    } else {
                        imu_sample_count += count_meta_imu_samples(meta_ptr, (size_t)meta_len);
                    }
                }

                if (writable) {
                    const size_t raw_l = pkt_l->raw_bytes ? pkt_l->raw_bytes : pkt_l->size;
                    atomic_fetch_add(&pipeline->bytes[0], (unsigned long long)raw_l);
                    if (enc_count > 1) {
                        const size_t raw_r = pkt_r->raw_bytes ? pkt_r->raw_bytes : pkt_r->size;
                        atomic_fetch_add(&pipeline->bytes[1], (unsigned long long)raw_r);
                    }
                    ordinal += 1ULL;
                    total_ticks += (unsigned long long)dur;
                    atomic_store(&pipeline->muxed_frames, ordinal);
                    atomic_store(&pipeline->total_ticks, total_ticks);

                    if (pipeline->fragment_frames > 0 &&
                        (ordinal - frag_start_frame) >= (unsigned long long)pipeline->fragment_frames) {
                        frag_job_t *job = writer_acquire_job(pipeline);
                        if (job == NULL) {
                            fail(pipeline, "out_of_memory: frag job");
                            writable = 0;
                        } else {
                            uint64_t frag_off = 0u;
                            uint64_t frag_dur = 0u;
                            size_t frag_total = 0u;
                            if (miro_ego_fmp4_build_fragment_header(
                                    &mx, &job->moof_hdr, &frag_off, &frag_dur, &frag_total) != 0) {
                                writer_recycle_job(pipeline, job);
                                fail(pipeline, "fmp4_build_fragment_failed: index=%d", frag_index);
                                writable = 0;
                            } else if (job->moof_hdr.len > 0u) {
                                /* Swap track & imu sidecar payloads O(1) into writer job. */
                                job->num_tracks = mx.num_tracks;
                                for (int t = 0; t < mx.num_tracks; t += 1) {
                                    miro_ego_bbuf_t recycled = job->track_payloads[t];
                                    job->track_payloads[t] = mx.tracks[t].payload;
                                    recycled.len = 0u;
                                    mx.tracks[t].payload = recycled;
                                }
                                if (want_imu_sidecar > 0) {
                                    miro_ego_bbuf_t recycled_imu = job->imu_payload;
                                    job->imu_payload = imu_pending_buf;
                                    recycled_imu.len = 0u;
                                    imu_pending_buf = recycled_imu;
                                } else {
                                    job->imu_payload.len = 0u;
                                }
                                job->len = frag_total;
                                job->index = frag_index;
                                job->start_frame = frag_start_frame;
                                job->end_frame = ordinal;
                                job->duration_ticks = frag_dur;
                                job->frag_offset = frag_off;
                                if (writer_enqueue(pipeline, job) != 0) {
                                    writer_recycle_job(pipeline, job);
                                    writable = 0;
                                } else {
                                    frag_index += 1;
                                    frag_start_frame = ordinal;
                                }
                            } else {
                                writer_recycle_job(pipeline, job);
                            }
                        }
                    }
                }
            }
        }

        sync_item_recycle(pipeline, sb);
        miro_ego_packet_queue_done(&pipeline->eyes[0].packets, pkt_l);
        if (enc_count > 1 && pkt_r != NULL) {
            miro_ego_packet_queue_done(&pipeline->eyes[1].packets, pkt_r);
        }
    }

    uint64_t tail_frag_off = 0u;
    uint64_t tail_frag_dur = 0u;
    int has_tail_frag = 0;
    int tail_frag_index = frag_index;
    if (writable && mx_opened && atomic_load(&pipeline->failed) == 0 &&
        mx.tracks[0].n_samples > 0u) {
        if (miro_ego_fmp4_build_fragment(&mx, &tail_frag_buf, &tail_frag_off, &tail_frag_dur) != 0) {
            fail(pipeline, "fmp4_build_fragment_failed: tail index=%d", tail_frag_index);
            writable = 0;
        } else if (tail_frag_buf.len > 0u) {
            has_tail_frag = 1;
            frag_index += 1;
        }
    }

    pthread_mutex_lock(&pipeline->writer_lock);
    pipeline->writer_stop = 1;
    pthread_cond_broadcast(&pipeline->writer_cond);
    pthread_cond_broadcast(&pipeline->writer_space_cond);
    pthread_mutex_unlock(&pipeline->writer_lock);
    if (pipeline->writer_started) {
        pthread_join(pipeline->writer_thread, NULL);
        pipeline->writer_started = 0;
    }

    if (writable && mx_opened && atomic_load(&pipeline->failed) == 0) {
        unsigned long long seal_started = monotonic_time_ns();
        /* Merge the optional tail fragment and mfra box into a single fdatasync
         * after writer_thread has drained all earlier full fragments. */
        if (miro_ego_fmp4_build_mfra(&mx, &mfra_buf) != 0) {
            fail(pipeline, "segment_seal_failed: build mfra %s", rel_path);
        } else if (has_tail_frag &&
                   write_all_fd(out_fd, tail_frag_buf.data, tail_frag_buf.len) != 0) {
            fail(pipeline, "fragment_write_failed: index=%d: %s",
                 tail_frag_index, strerror(errno));
        } else if (write_all_fd(out_fd, mfra_buf.data, mfra_buf.len) != 0) {
            fail(pipeline, "segment_seal_failed: finalize %s: %s",
                 rel_path, strerror(errno));
        } else {
            /* Kick off asynchronous block-device DMA writeback of tail+mfra immediately so
             * scalar SHA-256 on A55 overlaps with SD card write I/O before durable_sync_fd. */
#ifdef __linux__
            (void)sync_file_range(out_fd, 0, 0, SYNC_FILE_RANGE_WRITE);
#endif
            if (has_tail_frag && pipeline->stream_sha_init && tail_frag_buf.len > 0u) {
                miro_ego_sha256_update(&pipeline->stream_sha, tail_frag_buf.data,
                                       tail_frag_buf.len);
                pipeline->stream_sha_bytes += (uint64_t)tail_frag_buf.len;
            }
            unsigned long long fs0 = monotonic_time_ns();
            if (durable_sync_fd(out_fd) != 0) {
                fail(pipeline, "segment_seal_failed: finalize %s: %s",
                     rel_path, strerror(errno));
            } else {
                unsigned long long fs_dt = monotonic_time_ns() - fs0;
                atomic_fetch_add(&pipeline->fdatasync_count, 1ULL);
                atomic_fetch_add(&pipeline->sum_fdatasync_ns, fs_dt);
                observe_max(&pipeline->max_fdatasync_ns, fs_dt);
                if (has_tail_frag) {
                    observe_max(&pipeline->eyes[0].max_write_ns,
                                monotonic_time_ns() - seal_started);
                    atomic_fetch_add(&pipeline->fragments_written, 1ULL);
                    if (pipeline->on_fragment != NULL) {
                        pipeline->on_fragment(pipeline->user, tail_frag_index,
                                              frag_start_frame, ordinal,
                                              tail_frag_dur, tail_frag_off,
                                              (unsigned long long)tail_frag_buf.len);
                    }
                }
                struct stat st;
                memset(&st, 0, sizeof(st));
                char sha256_hex[MIRO_EGO_SHA256_HEX_LEN] = {0};
                uint8_t digest[MIRO_EGO_SHA256_DIGEST_LEN] = {0};
                if (fstat(out_fd, &st) != 0 || st.st_size < 0) {
                    fail(pipeline, "segment_seal_failed: fstat %s: %s",
                         rel_path, strerror(errno));
                } else if (!pipeline->stream_sha_init) {
                    fail(pipeline, "segment_seal_failed: stream sha uninitialized for %s",
                         rel_path);
                } else {
                    const unsigned long long bytes = (unsigned long long)st.st_size;
                    miro_ego_sha256_update(&pipeline->stream_sha, mfra_buf.data, mfra_buf.len);
                    pipeline->stream_sha_bytes += (uint64_t)mfra_buf.len;
                    miro_ego_sha256_final(&pipeline->stream_sha, digest);
                    miro_ego_sha256_to_hex(digest, sha256_hex);
                    if (pipeline->stream_sha_bytes != bytes) {
                        fail(pipeline, "segment_seal_failed: sha256 %s (stat=%llu hashed=%llu)",
                             rel_path, bytes, (unsigned long long)pipeline->stream_sha_bytes);
                    } else {
                        (void)posix_fadvise(out_fd, 0, 0, POSIX_FADV_DONTNEED);
                        pthread_mutex_lock(&pipeline->writer_lock);
                        pipeline->writer_fd = -1;
                        pthread_mutex_unlock(&pipeline->writer_lock);
                        close(out_fd);
                        out_fd = -1;

                        int imu_seal_ok = 1;
                        unsigned long long imu_bytes = 0ULL;
                        char imu_sha256_hex[MIRO_EGO_SHA256_HEX_LEN] = {0};
                        if (want_imu_sidecar > 0 && imu_fd >= 0) {
                            char tbuf[256];
                            int tn = snprintf(
                                tbuf, sizeof(tbuf),
                                "\n],\"frame_count\":%llu,\"duration_ticks\":%llu,"
                                "\"imu_sample_count\":%llu,\"media_file\":",
                                ordinal, total_ticks, imu_sample_count);
                            imu_trailer_buf.len = 0u;
                            if (tn <= 0 || (size_t)tn >= sizeof(tbuf) ||
                                miro_ego_bbuf_append(&imu_trailer_buf, tbuf, (size_t)tn) != 0 ||
                                append_json_escaped_string(&imu_trailer_buf, rel_path) != 0 ||
                                miro_ego_bbuf_append(&imu_trailer_buf, ",\"media_sha256\":", 16u) != 0 ||
                                append_json_escaped_string(&imu_trailer_buf, sha256_hex) != 0 ||
                                miro_ego_bbuf_append(&imu_trailer_buf, "}\n", 2u) != 0) {
                                fail(pipeline, "imu_sidecar_seal_failed: trailer %s", imu_rel_path);
                                imu_seal_ok = 0;
                            } else if (imu_pending_buf.len > 0u &&
                                       write_all_fd(imu_fd, imu_pending_buf.data,
                                                    imu_pending_buf.len) != 0) {
                                fail(pipeline, "imu_sidecar_seal_failed: tail %s: %s",
                                     imu_rel_path, strerror(errno));
                                imu_seal_ok = 0;
                            } else if (write_all_fd(imu_fd, imu_trailer_buf.data,
                                                    imu_trailer_buf.len) != 0) {
                                fail(pipeline, "imu_sidecar_seal_failed: write %s: %s",
                                     imu_rel_path, strerror(errno));
                                imu_seal_ok = 0;
                            } else {
                                if (pipeline->imu_stream_sha_init) {
                                    if (imu_pending_buf.len > 0u) {
                                        miro_ego_sha256_update(&pipeline->imu_stream_sha,
                                                               imu_pending_buf.data,
                                                               imu_pending_buf.len);
                                        pipeline->imu_stream_sha_bytes +=
                                            (uint64_t)imu_pending_buf.len;
                                    }
                                    miro_ego_sha256_update(&pipeline->imu_stream_sha,
                                                           imu_trailer_buf.data,
                                                           imu_trailer_buf.len);
                                    pipeline->imu_stream_sha_bytes +=
                                        (uint64_t)imu_trailer_buf.len;
                                }
                                if (durable_sync_fd(imu_fd) != 0) {
                                    fail(pipeline, "imu_sidecar_seal_failed: sync %s: %s",
                                         imu_rel_path, strerror(errno));
                                    imu_seal_ok = 0;
                                } else {
                                    struct stat imu_st;
                                    memset(&imu_st, 0, sizeof(imu_st));
                                    uint8_t imu_digest[MIRO_EGO_SHA256_DIGEST_LEN] = {0};
                                    if (fstat(imu_fd, &imu_st) != 0 || imu_st.st_size < 0 ||
                                        !pipeline->imu_stream_sha_init) {
                                        fail(pipeline, "imu_sidecar_seal_failed: fstat %s: %s",
                                             imu_rel_path, strerror(errno));
                                        imu_seal_ok = 0;
                                    } else {
                                        imu_bytes = (unsigned long long)imu_st.st_size;
                                        miro_ego_sha256_final(&pipeline->imu_stream_sha,
                                                              imu_digest);
                                        miro_ego_sha256_to_hex(imu_digest, imu_sha256_hex);
                                        if (pipeline->imu_stream_sha_bytes != imu_bytes) {
                                            fail(pipeline,
                                                 "imu_sidecar_seal_failed: sha256 %s "
                                                 "(stat=%llu hashed=%llu)",
                                                 imu_rel_path, imu_bytes,
                                                 (unsigned long long)pipeline->imu_stream_sha_bytes);
                                            imu_seal_ok = 0;
                                        } else {
                                            (void)posix_fadvise(imu_fd, 0, 0, POSIX_FADV_DONTNEED);
                                            pthread_mutex_lock(&pipeline->writer_lock);
                                            pipeline->writer_imu_fd = -1;
                                            pthread_mutex_unlock(&pipeline->writer_lock);
                                            close(imu_fd);
                                            imu_fd = -1;
                                        }
                                    }
                                }
                            }
                        }

                        int dir_sync_ok = imu_seal_ok;
                        if (dir_sync_ok && !pipeline->config.skip_dir_sync) {
                            if (durable_sync_dir(pipeline->out_dir_owned) != 0) {
                                fail(pipeline, "segment_seal_failed: sync directory: %s",
                                     strerror(errno));
                                dir_sync_ok = 0;
                            } else {
                                atomic_fetch_add(&pipeline->dir_sync_count, 1ULL);
                            }
                        }
                        if (dir_sync_ok) {
                            observe_max(&pipeline->max_seal_ns, monotonic_time_ns() - seal_started);
                            if (pipeline->on_sealed != NULL) {
                                miro_ego_sealed_info_t info = {
                                    .artifact_path = rel_path,
                                    .bytes = bytes,
                                    .sha256_hex = sha256_hex,
                                    .total_frames = ordinal,
                                    .total_ticks = total_ticks,
                                    .moof_count = (unsigned long long)mx.moof_seq,
                                    .has_audio = pipeline->audio_tracks,
                                    .single_sbs = pipeline->config.single_sbs,
                                    .imu_sidecar_path =
                                        (want_imu_sidecar > 0) ? imu_rel_path : NULL,
                                    .imu_sidecar_bytes =
                                        (want_imu_sidecar > 0) ? imu_bytes : 0ULL,
                                    .imu_sidecar_sha256 =
                                        (want_imu_sidecar > 0) ? imu_sha256_hex : NULL,
                                };
                                pipeline->on_sealed(pipeline->user, &info);
                            }
                        }
                    }
                }
            }
        }
    }

cleanup:
    if (out_fd >= 0) {
        pthread_mutex_lock(&pipeline->writer_lock);
        pipeline->writer_fd = -1;
        pthread_mutex_unlock(&pipeline->writer_lock);
        close(out_fd);
    }
    if (imu_fd >= 0) {
        pthread_mutex_lock(&pipeline->writer_lock);
        pipeline->writer_imu_fd = -1;
        pthread_mutex_unlock(&pipeline->writer_lock);
        close(imu_fd);
    }
    miro_ego_fmp4_destroy(&mx);
    miro_ego_bbuf_free(&tail_frag_buf);
    miro_ego_bbuf_free(&mfra_buf);
    miro_ego_bbuf_free(&imu_pending_buf);
    miro_ego_bbuf_free(&imu_trailer_buf);
    free(flac_buf);
    free(flac_l);
    free(flac_r);
    free(silent_pcm);
    return NULL;
}

/* -------------------------------------------------------------- threads --- */

static unsigned long long monotonic_time_ns(void)
{
    struct timespec value = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        return 0;
    }
    return (unsigned long long)value.tv_sec * 1000000000ULL + (unsigned long long)value.tv_nsec;
}

static void observe_max(atomic_ullong *counter, unsigned long long elapsed)
{
    unsigned long long previous = atomic_load(counter);
    while (previous < elapsed && !atomic_compare_exchange_weak(counter, &previous, elapsed)) {
    }
}

static int is_transient_dequeue_timeout(int ret)
{
    return ret == HB_MEDIA_ERR_WAIT_TIME ||
           ret == -ETIMEDOUT ||
           ret == -EAGAIN ||
           ret == -EBUSY;
}

static void sleep_ns(unsigned long long ns)
{
    if (ns == 0ULL) {
        return;
    }
    struct timespec req = {
        .tv_sec = (time_t)(ns / 1000000000ULL),
        .tv_nsec = (long)(ns % 1000000000ULL),
    };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

static void backoff_if_fast_retry(unsigned long long call_started_ns)
{
    const unsigned long long now_ns = monotonic_time_ns();
    if (now_ns >= call_started_ns && (now_ns - call_started_ns) < INPUT_RETRY_MIN_BACKOFF_NS) {
        sleep_ns(INPUT_RETRY_MIN_BACKOFF_NS - (now_ns - call_started_ns));
    }
}

static int drain_deadline_expired(int *draining,
                                  unsigned long long *drain_started_ns,
                                  unsigned long long timeout_ns)
{
    const unsigned long long now_ns = monotonic_time_ns();
    if (!*draining) {
        *draining = 1;
        *drain_started_ns = now_ns;
        return 0;
    }
    return now_ns >= *drain_started_ns && (now_ns - *drain_started_ns) >= timeout_ns;
}

static int dequeue_input_with_retry(miro_ego_pipeline_t *pipeline,
                                    media_codec_context_t *codec,
                                    media_codec_buffer_t *buffer,
                                    int slice_timeout_ms,
                                    int respect_stopping)
{
    const int stall_ms = pipeline->config.input_stall_timeout_ms > 0
                             ? pipeline->config.input_stall_timeout_ms
                             : DEFAULT_INPUT_STALL_TIMEOUT_MS;
    const unsigned long long stall_ceiling_ns = (unsigned long long)stall_ms * 1000000ULL;
    const unsigned long long started_ns = monotonic_time_ns();
    int poll_ms = slice_timeout_ms > 0 ? slice_timeout_ms : DECODER_INPUT_TIMEOUT_MS;
    if (poll_ms > stall_ms) {
        poll_ms = stall_ms;
    }

    for (;;) {
        const unsigned long long call_started_ns = monotonic_time_ns();
        memset(buffer, 0, sizeof(*buffer));
        buffer->type = codec->encoder ? MC_VIDEO_FRAME_BUFFER : MC_VIDEO_STREAM_BUFFER;
        int ret = hb_mm_mc_dequeue_input_buffer(codec, buffer, poll_ms);
        if (ret == 0) {
            return 0;
        }
        if (!is_transient_dequeue_timeout(ret)) {
            return ret;
        }
        if (atomic_load(&pipeline->failed) != 0 ||
            atomic_load(&pipeline->abort_requested) != 0 ||
            (respect_stopping && (atomic_load(&pipeline->stopping) != 0 ||
                                  atomic_load(&pipeline->input_stop_requested) != 0))) {
            return ret;
        }
        const unsigned long long now_ns = monotonic_time_ns();
        if (now_ns >= started_ns && (now_ns - started_ns) >= stall_ceiling_ns) {
            return ret;
        }
        backoff_if_fast_retry(call_started_ns);
    }
}

static void ion_invalidate_range(const uint8_t *ptr, uint64_t size)
{
    if (ptr == NULL || size == 0ULL) {
        return;
    }
#if defined(HB_SDK_ROOT)
    (void)hb_mem_invalidate_buf_with_vaddr((uint64_t)(uintptr_t)ptr, size);
#elif !defined(MIRO_EGO_STUB_HB_MEDIA_CODEC_H)
    if (hb_mem_invalidate_buf_with_vaddr != NULL) {
        (void)hb_mem_invalidate_buf_with_vaddr((uint64_t)(uintptr_t)ptr, size);
    }
#else
    (void)ptr;
    (void)size;
#endif
}

static void ion_flush_range(const uint8_t *ptr, uint64_t size)
{
    if (ptr == NULL || size == 0ULL) {
        return;
    }
#if defined(HB_SDK_ROOT)
    (void)hb_mem_flush_buf_with_vaddr((uint64_t)(uintptr_t)ptr, size);
#elif !defined(MIRO_EGO_STUB_HB_MEDIA_CODEC_H)
    if (hb_mem_flush_buf_with_vaddr != NULL) {
        (void)hb_mem_flush_buf_with_vaddr((uint64_t)(uintptr_t)ptr, size);
    }
#else
    (void)ptr;
    (void)size;
#endif
}

static void ion_cache_nv12_frame(const media_codec_buffer_t *frame, int invalidate)
{
    if (frame == NULL || frame->vframe_buf.size == 0u ||
        frame->vframe_buf.vir_ptr[0] == NULL) {
        return;
    }
    void (*op)(const uint8_t *, uint64_t) =
        invalidate ? ion_invalidate_range : ion_flush_range;
    const int stride = frame->vframe_buf.stride > 0
                           ? frame->vframe_buf.stride
                           : frame->vframe_buf.width;
    const int height = frame->vframe_buf.height;
    if (stride <= 0 || height <= 0) {
        op(frame->vframe_buf.vir_ptr[0], frame->vframe_buf.size);
        return;
    }
    const uint64_t y_bytes = (uint64_t)stride * (uint64_t)height;
    const uint64_t uv_bytes = (uint64_t)stride * (uint64_t)(height / 2);
    const uintptr_t y_addr = (uintptr_t)frame->vframe_buf.vir_ptr[0];
    const uintptr_t uv_addr = (uintptr_t)frame->vframe_buf.vir_ptr[1];
    if (frame->vframe_buf.vir_ptr[1] != NULL &&
        uv_addr >= y_addr &&
        (uint64_t)(uv_addr - y_addr) <= (uint64_t)frame->vframe_buf.size) {
        const uint64_t uv_offset = (uint64_t)(uv_addr - y_addr);
        const uint64_t total_bytes = uv_offset + uv_bytes;
        op(frame->vframe_buf.vir_ptr[0],
           total_bytes <= (uint64_t)frame->vframe_buf.size
               ? total_bytes
               : (uint64_t)frame->vframe_buf.size);
    } else {
        op(frame->vframe_buf.vir_ptr[0], y_bytes);
        op(frame->vframe_buf.vir_ptr[1], uv_bytes);
    }
}

static void ion_invalidate_nv12_frame(const media_codec_buffer_t *frame)
{
    ion_cache_nv12_frame(frame, 1);
}

static void ion_flush_nv12_frame(const media_codec_buffer_t *frame)
{
    ion_cache_nv12_frame(frame, 0);
}

static void *encoder_output_thread(void *argument)
{
    eye_t *eye = (eye_t *)argument;
    miro_ego_pipeline_t *pipeline = eye->pipeline;
    set_current_thread_name(
        pipeline->config.single_sbs ? "enc-out-sbs" : (eye->eye == 0 ? "enc-out-l" : "enc-out-r"));
    int draining = 0;
    unsigned long long drain_started_ns = 0ULL;
    for (;;) {
        if (atomic_load(&pipeline->split_done) != 0 &&
            (atomic_load(&pipeline->failed) != 0 ||
             atomic_load(&pipeline->encoded[eye->eye]) >= atomic_load(&pipeline->fed[eye->eye]))) {
            break;
        }
        const unsigned long long call_started_ns = monotonic_time_ns();
        media_codec_buffer_t buffer;
        media_codec_output_buffer_info_t info;
        memset(&buffer, 0, sizeof(buffer));
        memset(&info, 0, sizeof(info));
        const int enc_timeout_ms =
            atomic_load(&pipeline->split_done) != 0 ? 5 : ENCODER_OUTPUT_TIMEOUT_MS;
        int ret = hb_mm_mc_dequeue_output_buffer(eye->codec, &buffer, &info,
                                                 enc_timeout_ms);
        if (ret != 0) {
            if (atomic_load(&pipeline->split_done) != 0 &&
                (atomic_load(&pipeline->failed) != 0 ||
                 atomic_load(&pipeline->encoded[eye->eye]) >= atomic_load(&pipeline->fed[eye->eye]))) {
                break;
            }
            if (!is_transient_dequeue_timeout(ret)) {
                if (atomic_load(&pipeline->failed) == 0) {
                    fail(pipeline, "encoder_output_dequeue_failed: eye=%s ret=%d",
                         EYE_NAMES[eye->eye], ret);
                }
                break;
            }
            /* Only the split thread knows how many frames this eye owes, so the
             * encoder cannot stop draining before the split thread is done. */
            if (atomic_load(&pipeline->split_done) != 0) {
                if (atomic_load(&pipeline->failed) != 0 ||
                    atomic_load(&pipeline->encoded[eye->eye]) >= atomic_load(&pipeline->fed[eye->eye])) {
                    break;
                }
                if (drain_deadline_expired(&draining, &drain_started_ns, DRAIN_TIMEOUT_NS)) {
                    fail(pipeline, "encoder_drain_timeout: eye=%s ret=%d fed=%llu encoded=%llu",
                         EYE_NAMES[eye->eye], ret, atomic_load(&pipeline->fed[eye->eye]),
                         atomic_load(&pipeline->encoded[eye->eye]));
                    break;
                }
            } else {
                draining = 0;
            }
            backoff_if_fast_retry(call_started_ns);
            continue;
        }
        draining = 0;
        if (buffer.vstream_buf.size == 0 || buffer.vstream_buf.vir_ptr == NULL) {
            fail(pipeline, "encoder_output_invalid: eye=%s bytes=%u",
                 EYE_NAMES[eye->eye], buffer.vstream_buf.size);
            int qret = hb_mm_mc_queue_output_buffer(eye->codec, &buffer,
                                                    ENCODER_OUTPUT_TIMEOUT_MS);
            if (qret != 0) {
                fail(pipeline, "encoder_output_queue_failed: eye=%s ret=%d",
                     EYE_NAMES[eye->eye], qret);
            }
            break;
        }
        const size_t raw_len = (size_t)buffer.vstream_buf.size;
        ion_invalidate_range(buffer.vstream_buf.vir_ptr, (uint64_t)raw_len);
        /* Convert Annex-B -> AVCC directly from the invalidated VPU ION buffer into a
         * pooled packet in parallel per eye, eliminating steady-state malloc/free and
         * offloading NAL parsing from the single-threaded muxer. */
        const size_t reserve_len = raw_len <= SIZE_MAX - 16u ? raw_len + 16u : raw_len;
        miro_ego_packet_t *pkt =
            (raw_len <= eye->packets.max_bytes)
                ? miro_ego_packet_queue_acquire(&eye->packets, reserve_len)
                : NULL;
        int parse_ret = -1;
        if (pkt != NULL) {
            miro_ego_bbuf_t avcc_view = {
                .data = pkt->data,
                .len = 0u,
                .cap = pkt->cap,
            };
            int is_idr = 0;
            int pkt_ps_complete = 0;
            if (eye->ps_complete) {
                parse_ret = miro_ego_annexb_to_avcc(pipeline->config.hevc,
                                                    buffer.vstream_buf.vir_ptr,
                                                    raw_len, NULL,
                                                    &avcc_view, &is_idr);
                pkt_ps_complete = 1;
            } else {
                pthread_mutex_lock(&eye->ps_lock);
                parse_ret = miro_ego_annexb_to_avcc(pipeline->config.hevc,
                                                    buffer.vstream_buf.vir_ptr,
                                                    raw_len, &eye->ps,
                                                    &avcc_view, &is_idr);
                if (parse_ret == 0 &&
                    miro_ego_video_ps_is_complete(pipeline->config.hevc, &eye->ps)) {
                    eye->ps_complete = 1;
                }
                pkt_ps_complete = eye->ps_complete;
                pthread_mutex_unlock(&eye->ps_lock);
            }
            pkt->data = avcc_view.data;
            pkt->cap = avcc_view.cap;
            pkt->size = avcc_view.len;
            pkt->raw_bytes = raw_len;
            pkt->key_frame = is_idr;
            pkt->is_avcc = 1;
            pkt->ps_complete = pkt_ps_complete;
        }
        /* Release the VPU buffer before any queue or filesystem operation can block. */
        int qret = hb_mm_mc_queue_output_buffer(eye->codec, &buffer, ENCODER_OUTPUT_TIMEOUT_MS);
        if (pkt == NULL) {
            fail(pipeline, "video_write_backpressure: eye=%s capacity_bytes=%u capacity_frames=%u",
                 EYE_NAMES[eye->eye], MUX_QUEUE_BYTES,
                 (unsigned)pipeline->config.fps * MUX_QUEUE_SECONDS);
            break;
        }
        if (parse_ret != 0 || pkt->size == 0u || pkt->size > UINT32_MAX) {
            miro_ego_packet_queue_recycle(&eye->packets, pkt);
            fail(pipeline, "video_annexb_parse_failed: eye=%s bytes=%zu",
                 EYE_NAMES[eye->eye], raw_len);
            break;
        }
        int queued = miro_ego_packet_queue_push_packet(&eye->packets, pkt);
        if (queued != 0) {
            fail(pipeline, "video_write_backpressure: eye=%s capacity_bytes=%u capacity_frames=%u",
                 EYE_NAMES[eye->eye], MUX_QUEUE_BYTES,
                 (unsigned)pipeline->config.fps * MUX_QUEUE_SECONDS);
            break;
        }
        if (qret != 0) {
            fail(pipeline, "encoder_output_queue_failed: eye=%s ret=%d",
                 EYE_NAMES[eye->eye], qret);
            break;
        }
        atomic_fetch_add(&pipeline->encoded[eye->eye], 1ULL);
        if (atomic_load(&pipeline->split_done) != 0 &&
            atomic_load(&pipeline->encoded[eye->eye]) >= atomic_load(&pipeline->fed[eye->eye])) {
            break;
        }
    }
    miro_ego_packet_queue_close(&eye->packets);
    return NULL;
}

static uint32_t finalize_nv12_target_size(const miro_ego_nv12_frame_t *dst_frame,
                                          int eye_width, int height,
                                          uint32_t target_capacity)
{
    uint64_t dst_bytes = dst_frame->size;
    const int dst_stride = dst_frame->stride > 0 ? dst_frame->stride : eye_width;
    if (dst_frame->y != NULL && dst_frame->uv != NULL && dst_stride > 0 && height > 0) {
        const uintptr_t y_addr = (uintptr_t)dst_frame->y;
        const uintptr_t uv_addr = (uintptr_t)dst_frame->uv;
        const uint64_t uv_bytes = (uint64_t)dst_stride * (uint64_t)(height / 2);
        if (uv_addr >= y_addr && (uint64_t)(uv_addr - y_addr) <= (uint64_t)target_capacity) {
            const uint64_t span = (uint64_t)(uv_addr - y_addr) + uv_bytes;
            if (span <= (uint64_t)target_capacity && span > dst_bytes) {
                dst_bytes = span;
            }
        } else {
            const uint64_t packed =
                (uint64_t)dst_stride * ((uint64_t)height + (uint64_t)(height / 2));
            if (dst_bytes == 0u && packed <= (uint64_t)target_capacity) {
                dst_bytes = packed;
            }
        }
    }
    return dst_bytes <= UINT32_MAX ? (uint32_t)dst_bytes : target_capacity;
}

static void split_eye_buffer(const miro_ego_pipeline_t *pipeline,
                             const media_codec_buffer_t *source,
                             media_codec_buffer_t *target,
                             int eye_width, int height, int x_offset)
{
    if (target == NULL) {
        return;
    }
    const uint32_t target_capacity = target->vframe_buf.size;
    target->vframe_buf.size = 0;
    if (source == NULL || source->vframe_buf.pix_fmt != MC_PIXEL_FORMAT_NV12) {
        return;
    }
    miro_ego_nv12_frame_t src_frame = {
        .y = source->vframe_buf.vir_ptr[0],
        .uv = source->vframe_buf.vir_ptr[1],
        .width = source->vframe_buf.width,
        .height = source->vframe_buf.height,
        .stride = source->vframe_buf.stride,
        .size = source->vframe_buf.size,
    };
    miro_ego_nv12_frame_t dst_frame = {
        .y = target->vframe_buf.vir_ptr[0],
        .uv = target->vframe_buf.vir_ptr[1],
        .width = eye_width,
        .height = height,
        .stride = target->vframe_buf.stride,
        .size = target_capacity,
    };
    if (pipeline->split_ops->split_eye(pipeline->split_ctx, &src_frame, &dst_frame,
                                       eye_width, height, x_offset) == 0) {
        target->vframe_buf.size =
            finalize_nv12_target_size(&dst_frame, eye_width, height, target_capacity);
    }
}

static void copy_full_nv12_buffer(const media_codec_buffer_t *source,
                                  media_codec_buffer_t *target,
                                  int width, int height)
{
    if (target == NULL) {
        return;
    }
    const uint32_t target_capacity = target->vframe_buf.size;
    target->vframe_buf.size = 0u;
    if (source == NULL || source->vframe_buf.pix_fmt != MC_PIXEL_FORMAT_NV12 ||
        width <= 0 || height <= 0 || (width & 1) != 0 || (height & 1) != 0) {
        return;
    }
    const uint8_t *src_y = source->vframe_buf.vir_ptr[0];
    const uint8_t *src_uv = source->vframe_buf.vir_ptr[1];
    uint8_t *dst_y = target->vframe_buf.vir_ptr[0];
    uint8_t *dst_uv = target->vframe_buf.vir_ptr[1];
    if (src_y == NULL || src_uv == NULL || dst_y == NULL || dst_uv == NULL) {
        return;
    }
    const int src_stride = source->vframe_buf.stride > 0
                               ? source->vframe_buf.stride
                               : source->vframe_buf.width;
    const int dst_stride = target->vframe_buf.stride > 0
                               ? target->vframe_buf.stride
                               : width;
    if (source->vframe_buf.width < width || source->vframe_buf.height < height ||
        src_stride < width || dst_stride < width) {
        return;
    }

    const uint64_t src_y_bytes = (uint64_t)src_stride * (uint64_t)height;
    const uint64_t src_uv_bytes = (uint64_t)src_stride * (uint64_t)(height / 2);
    const uintptr_t sy_addr = (uintptr_t)src_y;
    const uintptr_t suv_addr = (uintptr_t)src_uv;
    if (suv_addr >= sy_addr && (uint64_t)(suv_addr - sy_addr) <= (uint64_t)source->vframe_buf.size) {
        const uint64_t uv_off = (uint64_t)(suv_addr - sy_addr);
        if (uv_off < src_y_bytes || uv_off + src_uv_bytes > (uint64_t)source->vframe_buf.size) {
            return;
        }
    } else if ((uint64_t)source->vframe_buf.size < src_y_bytes + src_uv_bytes) {
        return;
    }

    const uint64_t dst_y_bytes = (uint64_t)dst_stride * (uint64_t)height;
    const uint64_t dst_uv_bytes = (uint64_t)dst_stride * (uint64_t)(height / 2);
    const uintptr_t dy_addr = (uintptr_t)dst_y;
    const uintptr_t duv_addr = (uintptr_t)dst_uv;
    if (duv_addr >= dy_addr && (uint64_t)(duv_addr - dy_addr) <= (uint64_t)target_capacity) {
        const uint64_t uv_off = (uint64_t)(duv_addr - dy_addr);
        if (uv_off < dst_y_bytes || uv_off + dst_uv_bytes > (uint64_t)target_capacity) {
            return;
        }
    } else if ((uint64_t)target_capacity < dst_y_bytes + dst_uv_bytes) {
        return;
    }

    if (src_stride == dst_stride) {
        memcpy(dst_y, src_y, (size_t)dst_y_bytes);
        memcpy(dst_uv, src_uv, (size_t)dst_uv_bytes);
    } else {
        for (int row = 0; row < height; row += 1) {
            memcpy(dst_y + (size_t)row * (size_t)dst_stride,
                   src_y + (size_t)row * (size_t)src_stride,
                   (size_t)width);
        }
        for (int row = 0; row < height / 2; row += 1) {
            memcpy(dst_uv + (size_t)row * (size_t)dst_stride,
                   src_uv + (size_t)row * (size_t)src_stride,
                   (size_t)width);
        }
    }

    miro_ego_nv12_frame_t dst_frame = {
        .y = dst_y,
        .uv = dst_uv,
        .width = width,
        .height = height,
        .stride = dst_stride,
        .size = target_capacity,
    };
    target->vframe_buf.size =
        finalize_nv12_target_size(&dst_frame, width, height, target_capacity);
}

static void split_stereo_buffers(const miro_ego_pipeline_t *pipeline,
                                 const media_codec_buffer_t *source,
                                 media_codec_buffer_t *left_target,
                                 media_codec_buffer_t *right_target,
                                 int eye_width, int height)
{
    if (left_target == NULL || right_target == NULL) {
        return;
    }
    const uint32_t left_capacity = left_target->vframe_buf.size;
    const uint32_t right_capacity = right_target->vframe_buf.size;
    left_target->vframe_buf.size = 0u;
    right_target->vframe_buf.size = 0u;
    if (source == NULL || source->vframe_buf.pix_fmt != MC_PIXEL_FORMAT_NV12) {
        return;
    }
    miro_ego_nv12_frame_t src_frame = {
        .y = source->vframe_buf.vir_ptr[0],
        .uv = source->vframe_buf.vir_ptr[1],
        .width = source->vframe_buf.width,
        .height = source->vframe_buf.height,
        .stride = source->vframe_buf.stride,
        .size = source->vframe_buf.size,
    };
    miro_ego_nv12_frame_t left_frame = {
        .y = left_target->vframe_buf.vir_ptr[0],
        .uv = left_target->vframe_buf.vir_ptr[1],
        .width = eye_width,
        .height = height,
        .stride = left_target->vframe_buf.stride,
        .size = left_capacity,
    };
    miro_ego_nv12_frame_t right_frame = {
        .y = right_target->vframe_buf.vir_ptr[0],
        .uv = right_target->vframe_buf.vir_ptr[1],
        .width = eye_width,
        .height = height,
        .stride = right_target->vframe_buf.stride,
        .size = right_capacity,
    };
    if (pipeline->split_ops->split_stereo(pipeline->split_ctx, &src_frame,
                                          &left_frame, &right_frame, NULL) == 0) {
        left_target->vframe_buf.size =
            finalize_nv12_target_size(&left_frame, eye_width, height, left_capacity);
        right_target->vframe_buf.size =
            finalize_nv12_target_size(&right_frame, eye_width, height, right_capacity);
    }
}

static void *split_thread_main(void *argument)
{
    set_current_thread_name("enc-split");
    miro_ego_pipeline_t *pipeline = (miro_ego_pipeline_t *)argument;
    const int eye_width = pipeline->eye_width;
    const int height = pipeline->config.height;
    int draining = 0;
    unsigned long long drain_started_ns = 0ULL;

    for (;;) {
        if (atomic_load(&pipeline->failed) != 0) {
            break;
        }
        if (atomic_load(&pipeline->stopping) != 0 &&
            atomic_load(&pipeline->decoded) >= atomic_load(&pipeline->submitted)) {
            break;
        }
        const unsigned long long call_started_ns = monotonic_time_ns();
        media_codec_buffer_t frame;
        media_codec_output_buffer_info_t info;
        memset(&frame, 0, sizeof(frame));
        memset(&info, 0, sizeof(info));
        const int dec_timeout_ms =
            atomic_load(&pipeline->stopping) != 0 ? 5 : DECODER_OUTPUT_TIMEOUT_MS;
        int ret = hb_mm_mc_dequeue_output_buffer(pipeline->decoder, &frame, &info,
                                                 dec_timeout_ms);
        if (ret != 0) {
            if (atomic_load(&pipeline->failed) != 0) {
                break;
            }
            if (atomic_load(&pipeline->stopping) != 0 &&
                atomic_load(&pipeline->decoded) >= atomic_load(&pipeline->submitted)) {
                break;
            }
            if (!is_transient_dequeue_timeout(ret)) {
                fail(pipeline, "decoder_output_dequeue_failed: ret=%d", ret);
                break;
            }
            if (atomic_load(&pipeline->stopping) != 0) {
                if (atomic_load(&pipeline->decoded) >= atomic_load(&pipeline->submitted)) {
                    break;
                }
                if (drain_deadline_expired(&draining, &drain_started_ns, DRAIN_TIMEOUT_NS)) {
                    fail(pipeline, "decoder_drain_timeout: ret=%d submitted=%llu decoded=%llu",
                         ret, atomic_load(&pipeline->submitted),
                         atomic_load(&pipeline->decoded));
                    break;
                }
            } else {
                draining = 0;
            }
            backoff_if_fast_retry(call_started_ns);
            continue;
        }
        draining = 0;
        if (frame.type != MC_VIDEO_FRAME_BUFFER || frame.vframe_buf.size == 0 ||
            info.video_frame_info.decode_result == 0) {
            atomic_fetch_add(&pipeline->drop_decoder_output, 1ULL);
            fail(pipeline, "decoder_output_invalid: type=%d bytes=%u result=%d",
                 frame.type, frame.vframe_buf.size, info.video_frame_info.decode_result);
            int qret = hb_mm_mc_queue_output_buffer(pipeline->decoder, &frame,
                                                    DECODER_INPUT_TIMEOUT_MS);
            if (qret != 0) {
                fail(pipeline, "decoder_output_queue_failed: ret=%d", qret);
            }
            break;
        }
        if (frame.vframe_buf.width != pipeline->config.sbs_width ||
            frame.vframe_buf.height != height) {
            fail(pipeline, "decoder_geometry_mismatch: got %dx%d expected %dx%d",
                 frame.vframe_buf.width, frame.vframe_buf.height,
                 pipeline->config.sbs_width, height);
            int qret = hb_mm_mc_queue_output_buffer(pipeline->decoder, &frame,
                                                    DECODER_INPUT_TIMEOUT_MS);
            if (qret != 0) {
                fail(pipeline, "decoder_output_queue_failed: ret=%d", qret);
            }
            break;
        }
        ion_invalidate_nv12_frame(&frame);
        atomic_fetch_add(&pipeline->decoded, 1ULL);

        if (pipeline->config.single_sbs) {
            media_codec_buffer_t input;
            ret = dequeue_input_with_retry(pipeline, pipeline->eyes[0].codec, &input,
                                           ENCODER_INPUT_TIMEOUT_MS, 0);
            if (ret != 0) {
                atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                fail(pipeline, "encoder_input_dequeue_failed: eye=stereo ret=%d timeout_ms=%d",
                     ret, ENCODER_INPUT_TIMEOUT_MS);
            } else {
                input.type = MC_VIDEO_FRAME_BUFFER;
                input.vframe_buf.width = pipeline->enc_width;
                input.vframe_buf.height = height;
                input.vframe_buf.pix_fmt = MC_PIXEL_FORMAT_NV12;
                copy_full_nv12_buffer(&frame, &input, pipeline->enc_width, height);
                if (input.vframe_buf.size == 0u) {
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_copy_failed: eye=stereo pix_fmt=%d",
                         frame.vframe_buf.pix_fmt);
                    input.vframe_buf.size = 0u;
                    (void)hb_mm_mc_queue_input_buffer(pipeline->eyes[0].codec, &input,
                                                      ENCODER_INPUT_TIMEOUT_MS);
                } else {
                    ion_flush_nv12_frame(&input);
                    ret = hb_mm_mc_queue_input_buffer(pipeline->eyes[0].codec, &input,
                                                      ENCODER_INPUT_TIMEOUT_MS);
                    if (ret != 0) {
                        atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                        fail(pipeline, "encoder_input_queue_failed: eye=stereo ret=%d", ret);
                    } else {
                        if (pipeline->codecs != NULL) {
                            atomic_store(&pipeline->codecs->encoder_used[0], 1);
                        }
                        atomic_fetch_add(&pipeline->fed[0], 1ULL);
                    }
                }
            }
        } else if (pipeline->split_ops->split_stereo != NULL) {
            media_codec_buffer_t inputs[MIRO_EGO_EYES];
            int dequeued = 0;
            int stereo_failed = 0;
            for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
                ret = dequeue_input_with_retry(pipeline, pipeline->eyes[eye].codec, &inputs[eye],
                                               ENCODER_INPUT_TIMEOUT_MS, 0);
                if (ret != 0) {
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_input_dequeue_failed: eye=%s ret=%d timeout_ms=%d",
                         EYE_NAMES[eye], ret, ENCODER_INPUT_TIMEOUT_MS);
                    stereo_failed = 1;
                    break;
                }
                inputs[eye].type = MC_VIDEO_FRAME_BUFFER;
                inputs[eye].vframe_buf.width = eye_width;
                inputs[eye].vframe_buf.height = height;
                inputs[eye].vframe_buf.pix_fmt = MC_PIXEL_FORMAT_NV12;
                dequeued += 1;
            }
            if (stereo_failed) {
                for (int prev = 0; prev < dequeued; prev += 1) {
                    inputs[prev].vframe_buf.size = 0u;
                    (void)hb_mm_mc_queue_input_buffer(pipeline->eyes[prev].codec, &inputs[prev],
                                                      ENCODER_INPUT_TIMEOUT_MS);
                }
            } else {
                split_stereo_buffers(pipeline, &frame, &inputs[0], &inputs[1], eye_width, height);
                if (inputs[0].vframe_buf.size == 0u || inputs[1].vframe_buf.size == 0u) {
                    const int bad_eye = inputs[0].vframe_buf.size == 0u ? 0 : 1;
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_split_failed: eye=%s pix_fmt=%d",
                         EYE_NAMES[bad_eye], frame.vframe_buf.pix_fmt);
                    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
                        inputs[eye].vframe_buf.size = 0u;
                        (void)hb_mm_mc_queue_input_buffer(pipeline->eyes[eye].codec, &inputs[eye],
                                                          ENCODER_INPUT_TIMEOUT_MS);
                    }
                } else {
                    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
                        ion_flush_nv12_frame(&inputs[eye]);
                        ret = hb_mm_mc_queue_input_buffer(pipeline->eyes[eye].codec, &inputs[eye],
                                                          ENCODER_INPUT_TIMEOUT_MS);
                        if (ret != 0) {
                            atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                            fail(pipeline, "encoder_input_queue_failed: eye=%s ret=%d",
                                 EYE_NAMES[eye], ret);
                            for (int rem = eye + 1; rem < MIRO_EGO_EYES; rem += 1) {
                                inputs[rem].vframe_buf.size = 0u;
                                (void)hb_mm_mc_queue_input_buffer(pipeline->eyes[rem].codec,
                                                                  &inputs[rem],
                                                                  ENCODER_INPUT_TIMEOUT_MS);
                            }
                            break;
                        }
                        if (pipeline->codecs != NULL) {
                            atomic_store(&pipeline->codecs->encoder_used[eye], 1);
                        }
                        atomic_fetch_add(&pipeline->fed[eye], 1ULL);
                    }
                }
            }
        } else {
            for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
                media_codec_buffer_t input;
                ret = dequeue_input_with_retry(pipeline, pipeline->eyes[eye].codec, &input,
                                               ENCODER_INPUT_TIMEOUT_MS, 0);
                if (ret != 0) {
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_input_dequeue_failed: eye=%s ret=%d timeout_ms=%d",
                         EYE_NAMES[eye], ret, ENCODER_INPUT_TIMEOUT_MS);
                    break;
                }
                input.type = MC_VIDEO_FRAME_BUFFER;
                input.vframe_buf.width = eye_width;
                input.vframe_buf.height = height;
                input.vframe_buf.pix_fmt = MC_PIXEL_FORMAT_NV12;
                split_eye_buffer(pipeline, &frame, &input, eye_width, height, eye * eye_width);
                if (input.vframe_buf.size == 0) {
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_split_failed: eye=%s pix_fmt=%d",
                         EYE_NAMES[eye], frame.vframe_buf.pix_fmt);
                    input.vframe_buf.size = 0;
                    hb_mm_mc_queue_input_buffer(pipeline->eyes[eye].codec, &input,
                                                ENCODER_INPUT_TIMEOUT_MS);
                    break;
                }
                ion_flush_nv12_frame(&input);
                ret = hb_mm_mc_queue_input_buffer(pipeline->eyes[eye].codec, &input,
                                                  ENCODER_INPUT_TIMEOUT_MS);
                if (ret != 0) {
                    atomic_fetch_add(&pipeline->drop_encoder_input, 1ULL);
                    fail(pipeline, "encoder_input_queue_failed: eye=%s ret=%d",
                         EYE_NAMES[eye], ret);
                    break;
                }
                if (pipeline->codecs != NULL) {
                    atomic_store(&pipeline->codecs->encoder_used[eye], 1);
                }
                atomic_fetch_add(&pipeline->fed[eye], 1ULL);
            }
        }
        int qret = hb_mm_mc_queue_output_buffer(pipeline->decoder, &frame,
                                                DECODER_INPUT_TIMEOUT_MS);
        if (qret != 0) {
            fail(pipeline, "decoder_output_queue_failed: ret=%d", qret);
            break;
        }
        if (atomic_load(&pipeline->failed) != 0) {
            break;
        }
        if (atomic_load(&pipeline->stopping) != 0 &&
            atomic_load(&pipeline->decoded) >= atomic_load(&pipeline->submitted)) {
            break;
        }
    }
    atomic_store(&pipeline->split_done, 1);
    return NULL;
}

/* ------------------------------------------------------------- lifetime --- */

int miro_ego_pipeline_open_with_warm(const miro_ego_pipeline_config_t *config,
                                     miro_ego_warm_codecs_t **warm_inout,
                                     int *out_warm_hit,
                                     miro_ego_fragment_fn on_fragment,
                                     miro_ego_sealed_fn on_sealed,
                                     void *user,
                                     miro_ego_pipeline_t **out, char *error, size_t error_len)
{
    if (out != NULL) {
        *out = NULL;
    }
    if (out_warm_hit != NULL) {
        *out_warm_hit = 0;
    }
    const char *eff_output_file =
        (config != NULL && config->output_file != NULL && config->output_file[0] != '\0')
            ? config->output_file
            : "session.mp4";
    const int has_imu_sidecar =
        (config != NULL && config->imu_sidecar_file != NULL &&
         config->imu_sidecar_file[0] != '\0');
    const uint32_t eff_timescale =
        (config != NULL && config->timescale > 0) ? (uint32_t)config->timescale : 48000u;
    if (config == NULL || out == NULL || config->out_dir == NULL || config->out_dir[0] == '\0' ||
        (config->output_file != NULL && config->output_file[0] != '\0' &&
         !miro_ego_is_valid_output_filename(config->output_file)) ||
        (has_imu_sidecar &&
         (!miro_ego_is_valid_output_filename(config->imu_sidecar_file) ||
          strcmp(config->imu_sidecar_file, eff_output_file) == 0)) ||
        validate_codec_config(config) != 0 ||
        config->segment_frames < 0 || config->fragment_frames < 0 ||
        config->timescale < 0 || config->timescale > 1000000 ||
        config->audio_tracks < 0 || config->audio_tracks > 1 ||
        (config->audio_tracks > 0 && eff_timescale != 48000u) ||
        config->input_stall_timeout_ms < 0 || config->input_stall_timeout_ms > 60000 ||
        config->skip_dir_sync < 0 || config->skip_dir_sync > 1 ||
        config->fdatasync_every_fragments < 0 ||
        config->fdatasync_every_fragments > MAX_FDATASYNC_CADENCE) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "invalid_configuration");
        }
        return -1;
    }
    const int eff_intra = config->intra_period > 0 ? config->intra_period : config->fps;
    const int eff_frag = config->fragment_frames > 0
                             ? config->fragment_frames
                             : (config->segment_frames > 0 ? config->segment_frames : eff_intra);
    if (eff_frag > 0 && eff_frag % eff_intra != 0) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "invalid_configuration");
        }
        return -1;
    }

    const miro_ego_split_ops_t *split_ops =
        config->split_ops != NULL ? config->split_ops : miro_ego_split_ops_cpu();
    if (!config->single_sbs && (split_ops == NULL || split_ops->split_eye == NULL)) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "invalid_split_ops");
        }
        return -1;
    }

    miro_ego_pipeline_t *pipeline = calloc(1, sizeof(*pipeline));
    if (pipeline == NULL) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "out_of_memory");
        }
        return -1;
    }
    pipeline->writer_fd = -1;
    pipeline->writer_imu_fd = -1;
    pipeline->config = *config;
    pipeline->split_ops = split_ops;
    pipeline->out_dir_owned = strdup(config->out_dir);
    pipeline->path_prefix_owned = strdup(config->path_prefix != NULL ? config->path_prefix : "");
    pipeline->output_file_owned = strdup(eff_output_file);
    pipeline->imu_sidecar_owned = has_imu_sidecar ? strdup(config->imu_sidecar_file) : NULL;
    if (pipeline->out_dir_owned == NULL || pipeline->path_prefix_owned == NULL ||
        pipeline->output_file_owned == NULL ||
        (has_imu_sidecar && pipeline->imu_sidecar_owned == NULL)) {
        if (error != NULL && error_len > 0) {
            snprintf(error, error_len, "out_of_memory");
        }
        goto open_failed;
    }

    pipeline->config.out_dir = pipeline->out_dir_owned;
    pipeline->config.path_prefix = pipeline->path_prefix_owned;
    pipeline->config.output_file = pipeline->output_file_owned;
    pipeline->config.imu_sidecar_file = pipeline->imu_sidecar_owned;
    pipeline->encoder_count = config->single_sbs ? 1 : MIRO_EGO_EYES;
    pipeline->eye_width = config->sbs_width / MIRO_EGO_EYES;
    pipeline->enc_width = config->single_sbs ? config->sbs_width : pipeline->eye_width;
    pipeline->fragment_frames = eff_frag;
    pipeline->timescale = eff_timescale;
    pipeline->audio_tracks = config->audio_tracks;
    pipeline->fdatasync_every_fragments =
        config->fdatasync_every_fragments > 0 ? config->fdatasync_every_fragments : 1;
    pipeline->on_fragment = on_fragment;
    pipeline->on_sealed = on_sealed;
    pipeline->user = user;

    const char *resource = "finish lock";
    int ret = pthread_mutex_init(&pipeline->finish_lock, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->finish_lock_initialized = 1;
    resource = "error lock";
    ret = pthread_mutex_init(&pipeline->error_lock, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->error_initialized = 1;
    resource = "sync lock";
    ret = pthread_mutex_init(&pipeline->sync_lock, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->sync_lock_initialized = 1;
    resource = "sync condition";
    ret = pthread_cond_init(&pipeline->sync_cond, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->sync_cond_initialized = 1;
    resource = "writer lock";
    ret = pthread_mutex_init(&pipeline->writer_lock, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->writer_lock_initialized = 1;
    resource = "writer condition";
    ret = pthread_cond_init(&pipeline->writer_cond, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->writer_cond_initialized = 1;
    resource = "writer space condition";
    ret = pthread_cond_init(&pipeline->writer_space_cond, NULL);
    if (ret != 0) goto sync_failed;
    pipeline->writer_space_cond_initialized = 1;

    /* Complete shared queue setup before any worker can observe an eye. */
    for (int eye = 0; eye < pipeline->encoder_count; eye += 1) {
        pipeline->eyes[eye].pipeline = pipeline;
        pipeline->eyes[eye].eye = eye;
        resource = eye == 0 ? "left queue" : "right queue";
        ret = miro_ego_packet_queue_init(&pipeline->eyes[eye].packets, MUX_QUEUE_BYTES,
                                         (size_t)config->fps * MUX_QUEUE_SECONDS);
        if (ret != 0) goto sync_failed;
        pipeline->eyes[eye].packets_initialized = 1;
        resource = eye == 0 ? "left ps lock" : "right ps lock";
        ret = pthread_mutex_init(&pipeline->eyes[eye].ps_lock, NULL);
        if (ret != 0) goto sync_failed;
        pipeline->eyes[eye].ps_lock_initialized = 1;
    }

    if (!config->single_sbs && pipeline->split_ops != NULL && pipeline->split_ops->init != NULL) {
        ret = pipeline->split_ops->init(&pipeline->split_ctx, config->sbs_width,
                                        config->height, &config->preview);
        if (ret != 0) {
            if (error != NULL && error_len > 0) {
                snprintf(error, error_len, "split_init_failed: %s (%d)",
                         pipeline->split_ops->name ? pipeline->split_ops->name : "unknown",
                         ret);
            }
            goto open_failed;
        }
        pipeline->split_ops_initialized = 1;
    }

    int adopted_warm = 0;
    if (warm_inout != NULL && *warm_inout != NULL &&
        miro_ego_warm_codecs_matches(*warm_inout, &pipeline->config)) {
        pipeline->codecs = *warm_inout;
        *warm_inout = NULL;
        adopted_warm = 1;
    } else {
        if (warm_inout != NULL && *warm_inout != NULL) {
            miro_ego_warm_codecs_destroy(*warm_inout);
            *warm_inout = NULL;
        }
        if (miro_ego_warm_codecs_create(&pipeline->config, &pipeline->codecs,
                                        error, error_len) != 0) {
            goto open_failed;
        }
    }
    if (warm_codecs_start(pipeline->codecs, error, error_len) != 0) {
        goto open_failed;
    }
    pipeline->decoder = &pipeline->codecs->decoder;
    pipeline->decoder_started = pipeline->codecs->decoder_started;
    for (int eye = 0; eye < pipeline->encoder_count; eye += 1) {
        pipeline->eyes[eye].codec = &pipeline->codecs->encoders[eye];
        pipeline->eyes[eye].codec_started = pipeline->codecs->encoder_started[eye];
    }

    /* Block SIGINT/SIGTERM while spawning pipeline worker threads so stop signals
     * are delivered exclusively to the main thread rather than interrupting codec
     * ioctls or racing pipeline teardown. */
    sigset_t block_mask, old_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGINT);
    sigaddset(&block_mask, SIGTERM);
    const int sig_masked = (pthread_sigmask(SIG_BLOCK, &block_mask, &old_mask) == 0);

    const char *worker = "writer";
    ret = pthread_create(&pipeline->writer_thread, NULL, writer_thread_main, pipeline);
    if (ret != 0) goto thread_failed;
    pipeline->writer_started = 1;
    worker = "combiner";
    ret = pthread_create(&pipeline->combiner_thread, NULL, mux_combiner_thread_main, pipeline);
    if (ret != 0) goto thread_failed;
    pipeline->combiner_started = 1;
    worker = "splitter";
    ret = pthread_create(&pipeline->split_thread, NULL, split_thread_main, pipeline);
    if (ret != 0) goto thread_failed;
    pipeline->split_started = 1;
    for (int eye = 0; eye < pipeline->encoder_count; eye += 1) {
        worker = config->single_sbs ? "stereo output"
                                    : (eye == 0 ? "left output" : "right output");
        ret = pthread_create(&pipeline->eyes[eye].thread, NULL, encoder_output_thread,
                             &pipeline->eyes[eye]);
        if (ret != 0) goto thread_failed;
        pipeline->eyes[eye].output_started = 1;
    }
    if (sig_masked) {
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    }

    if (out_warm_hit != NULL) {
        *out_warm_hit = adopted_warm;
    }
    *out = pipeline;
    return 0;

thread_failed:
    if (sig_masked) {
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    }
    if (error != NULL && error_len > 0) {
        snprintf(error, error_len, "thread_start_failed: %s (%d)", worker, ret);
    }
    goto open_failed;
sync_failed:
    if (error != NULL && error_len > 0) {
        snprintf(error, error_len, "sync_init_failed: %s (%d)", resource, ret);
    }
open_failed:
    atomic_store(&pipeline->failed, 1);
    miro_ego_pipeline_close(pipeline);
    return -1;
}

int miro_ego_pipeline_open(const miro_ego_pipeline_config_t *config,
                           miro_ego_fragment_fn on_fragment,
                           miro_ego_sealed_fn on_sealed,
                           void *user,
                           miro_ego_pipeline_t **out, char *error, size_t error_len)
{
    return miro_ego_pipeline_open_with_warm(config, NULL, NULL, on_fragment, on_sealed,
                                            user, out, error, error_len);
}

int miro_ego_pipeline_submit_bundle(miro_ego_pipeline_t *pipeline,
                                    const unsigned char *jpeg, size_t length,
                                    const miro_ego_sync_bundle_t *bundle,
                                    int timeout_ms)
{
    if (pipeline == NULL) {
        return -1;
    }
    atomic_fetch_add(&pipeline->offered, 1ULL);
    if (atomic_load(&pipeline->failed) != 0 || atomic_load(&pipeline->stopping) != 0 ||
        atomic_load(&pipeline->input_stop_requested) != 0 || pipeline->decoder == NULL) {
        return -1;
    }
    if (jpeg == NULL || length == 0) {
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "decoder_input_invalid: bytes=%zu", length);
        return -1;
    }
    const size_t configured_cap =
        (size_t)pipeline->decoder->video_dec_params.bitstream_buf_size;
    if (configured_cap > 0u && length > configured_cap) {
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "decoder_input_capacity: bytes=%zu capacity=%zu",
             length, configured_cap);
        return -1;
    }
    if (bundle != NULL &&
        ((bundle->pcm_len > 0u && bundle->pcm == NULL) ||
         (bundle->meta_len > 0u && bundle->meta_json == NULL))) {
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "sync_bundle_invalid");
        return -1;
    }

    const size_t pcm_bytes = bundle != NULL ? (size_t)bundle->pcm_len : 0u;
    const size_t meta_bytes = bundle != NULL ? (size_t)bundle->meta_len : 0u;
    if (pcm_bytes > SIZE_MAX - meta_bytes) {
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "out_of_memory: sync_item");
        return -1;
    }
    sync_item_t *item = sync_item_acquire(pipeline, pcm_bytes + meta_bytes);
    if (item == NULL) {
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "out_of_memory: sync_item");
        return -1;
    }
    if (bundle != NULL) {
        item->frame_seq = bundle->frame_seq;
        item->monotonic_ns = bundle->monotonic_ns;
        item->sample_number = bundle->sample_number;
        item->duration_ticks = bundle->duration_ticks;
        if (pcm_bytes > 0u) {
            item->pcm = item->inline_data;
            memcpy(item->pcm, bundle->pcm, pcm_bytes);
            item->pcm_len = bundle->pcm_len;
        }
        if (meta_bytes > 0u) {
            item->meta_json = item->inline_data + pcm_bytes;
            memcpy(item->meta_json, bundle->meta_json, meta_bytes);
            item->meta_len = bundle->meta_len;
        }
    }

    media_codec_buffer_t input;
    const int timeout = timeout_ms > 0 ? timeout_ms : DECODER_INPUT_TIMEOUT_MS;
    int ret = dequeue_input_with_retry(pipeline, pipeline->decoder, &input, timeout, 1);
    if (ret != 0) {
        sync_item_recycle(pipeline, item);
        if (atomic_load(&pipeline->input_stop_requested) != 0 &&
            atomic_load(&pipeline->abort_requested) == 0 &&
            is_transient_dequeue_timeout(ret)) {
            return -1;
        }
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "decoder_input_dequeue_failed: ret=%d timeout_ms=%d bytes=%zu",
             ret, timeout, length);
        return -1;
    }
    if (input.vstream_buf.size == 0u ||
        (size_t)input.vstream_buf.size < length ||
        (configured_cap > 0u && length > configured_cap) ||
        input.vstream_buf.vir_ptr == NULL) {
        sync_item_recycle(pipeline, item);
        fail(pipeline, "decoder_input_capacity: bytes=%zu capacity=%u",
             length, input.vstream_buf.size);
        input.vstream_buf.size = 0;
        input.vstream_buf.stream_end = 0;
        hb_mm_mc_queue_input_buffer(pipeline->decoder, &input, DECODER_INPUT_TIMEOUT_MS);
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        return -1;
    }
    input.type = MC_VIDEO_STREAM_BUFFER;
    input.vstream_buf.size = (uint32_t)length;
    input.vstream_buf.stream_end = 0;
    memcpy(input.vstream_buf.vir_ptr, jpeg, length);
    ion_flush_range(input.vstream_buf.vir_ptr, (uint64_t)length);

    pthread_mutex_lock(&pipeline->sync_lock);
    int sync_pushed = sync_push_locked(pipeline, item);
    pthread_mutex_unlock(&pipeline->sync_lock);
    if (sync_pushed != 0) {
        sync_item_recycle(pipeline, item);
        input.vstream_buf.size = 0;
        input.vstream_buf.stream_end = 0;
        hb_mm_mc_queue_input_buffer(pipeline->decoder, &input, DECODER_INPUT_TIMEOUT_MS);
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "sync_queue_exhausted");
        return -1;
    }

    /* Increment `submitted` BEFORE queueing into JPU so a concurrent SIGTERM setting
     * `stopping = 1` cannot let `split_thread` exit before decoding this queued frame. */
    atomic_fetch_add(&pipeline->submitted, 1ULL);
    ret = hb_mm_mc_queue_input_buffer(pipeline->decoder, &input, DECODER_INPUT_TIMEOUT_MS);
    if (ret != 0) {
        atomic_fetch_sub(&pipeline->submitted, 1ULL);
        pthread_mutex_lock(&pipeline->sync_lock);
        const int removed = sync_remove_tail_locked(pipeline, item);
        pthread_mutex_unlock(&pipeline->sync_lock);
        if (removed) {
            sync_item_recycle(pipeline, item);
        }
        atomic_fetch_add(&pipeline->drop_decoder_input, 1ULL);
        fail(pipeline, "decoder_input_queue_failed: ret=%d bytes=%zu", ret, length);
        return -1;
    }
    if (pipeline->codecs != NULL) {
        atomic_store(&pipeline->codecs->decoder_used, 1);
    }
    return 0;
}

int miro_ego_pipeline_submit(miro_ego_pipeline_t *pipeline, const unsigned char *jpeg,
                             size_t length, int timeout_ms)
{
    return miro_ego_pipeline_submit_bundle(pipeline, jpeg, length, NULL, timeout_ms);
}

static miro_ego_warm_codecs_t *detach_pipeline_codecs(miro_ego_pipeline_t *pipeline)
{
    miro_ego_warm_codecs_t *codecs = pipeline->codecs;
    pipeline->codecs = NULL;
    pipeline->decoder = NULL;
    pipeline->decoder_started = 0;
    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
        pipeline->eyes[eye].codec = NULL;
        pipeline->eyes[eye].codec_started = 0;
    }
    return codecs;
}

static void release_pipeline_codecs(miro_ego_pipeline_t *pipeline)
{
    miro_ego_warm_codecs_t *codecs = detach_pipeline_codecs(pipeline);
    if (codecs != NULL) {
        miro_ego_warm_codecs_destroy(codecs);
    }
}

void miro_ego_pipeline_abort(miro_ego_pipeline_t *pipeline, const char *reason)
{
    if (pipeline == NULL) {
        return;
    }
    atomic_store(&pipeline->input_stop_requested, 1);
    atomic_store(&pipeline->stopping, 1);
    atomic_store(&pipeline->abort_requested, 1);
    if (pipeline->error_initialized) {
        fail(pipeline, "%s", (reason != NULL && reason[0] != '\0') ? reason : "session_aborted");
    } else {
        atomic_store(&pipeline->failed, 1);
    }
}

int miro_ego_pipeline_finish_detach_codecs(miro_ego_pipeline_t *pipeline,
                                           miro_ego_warm_codecs_t **out_spent_codecs)
{
    if (out_spent_codecs != NULL) {
        *out_spent_codecs = NULL;
    }
    if (pipeline == NULL) {
        return -1;
    }
    atomic_store(&pipeline->input_stop_requested, 1);
    atomic_store(&pipeline->stopping, 1);
    if (!pipeline->finish_lock_initialized) {
        return atomic_load(&pipeline->failed) == 0 ? 0 : -1;
    }
    pthread_mutex_lock(&pipeline->finish_lock);
    if (!pipeline->finished) {
        if (pipeline->split_started) {
            pthread_join(pipeline->split_thread, NULL);
            pipeline->split_started = 0;
        } else {
            atomic_store(&pipeline->split_done, 1);
        }
        for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
            if (pipeline->eyes[eye].output_started) {
                pthread_join(pipeline->eyes[eye].thread, NULL);
                pipeline->eyes[eye].output_started = 0;
            }
            if (pipeline->eyes[eye].packets_initialized) {
                miro_ego_packet_queue_close(&pipeline->eyes[eye].packets);
            }
        }
        if (pipeline->sync_lock_initialized) {
            pthread_mutex_lock(&pipeline->sync_lock);
            pipeline->sync_stop = 1;
            if (pipeline->sync_cond_initialized) {
                pthread_cond_broadcast(&pipeline->sync_cond);
            }
            pthread_mutex_unlock(&pipeline->sync_lock);
        }
        /* All codec-touching threads (split_thread + eyes[0..1].thread) have joined
         * and no submit() calls remain. Either detach spent codecs so persistent mode
         * can emit `done` immediately once out_fd closes and run codec_stop() on the
         * warm_pool background thread, or overlap synchronous codec_stop() with disk
         * tail+mfra flush in one-shot mode. */
        if (out_spent_codecs != NULL) {
            *out_spent_codecs = detach_pipeline_codecs(pipeline);
        } else {
            release_pipeline_codecs(pipeline);
        }
        if (pipeline->combiner_started) {
            pthread_join(pipeline->combiner_thread, NULL);
            pipeline->combiner_started = 0;
        }
        if (pipeline->writer_lock_initialized) {
            pthread_mutex_lock(&pipeline->writer_lock);
            pipeline->writer_stop = 1;
            if (pipeline->writer_cond_initialized) {
                pthread_cond_broadcast(&pipeline->writer_cond);
            }
            if (pipeline->writer_space_cond_initialized) {
                pthread_cond_broadcast(&pipeline->writer_space_cond);
            }
            pthread_mutex_unlock(&pipeline->writer_lock);
        }
        if (pipeline->writer_started) {
            pthread_join(pipeline->writer_thread, NULL);
            pipeline->writer_started = 0;
        }
        pipeline->finished = 1;
    }
    pthread_mutex_unlock(&pipeline->finish_lock);
    return atomic_load(&pipeline->failed) == 0 ? 0 : -1;
}

int miro_ego_pipeline_finish(miro_ego_pipeline_t *pipeline)
{
    return miro_ego_pipeline_finish_detach_codecs(pipeline, NULL);
}

void miro_ego_pipeline_close(miro_ego_pipeline_t *pipeline)
{
    if (pipeline == NULL) {
        return;
    }
    miro_ego_pipeline_finish(pipeline);
    release_pipeline_codecs(pipeline);
    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
        if (pipeline->eyes[eye].packets_initialized) {
            miro_ego_packet_queue_destroy(&pipeline->eyes[eye].packets);
        }
        miro_ego_video_ps_free(&pipeline->eyes[eye].ps);
        if (pipeline->eyes[eye].ps_lock_initialized) {
            pthread_mutex_destroy(&pipeline->eyes[eye].ps_lock);
        }
    }
    while (pipeline->sync_head != NULL) {
        sync_item_t *item = pipeline->sync_head;
        pipeline->sync_head = item->next;
        sync_item_free(item);
    }
    while (pipeline->sync_free_head != NULL) {
        sync_item_t *item = pipeline->sync_free_head;
        pipeline->sync_free_head = item->next;
        sync_item_free(item);
    }
    while (pipeline->writer_head != NULL) {
        frag_job_t *job = pipeline->writer_head;
        pipeline->writer_head = job->next;
        frag_job_free(job);
    }
    while (pipeline->writer_free_head != NULL) {
        frag_job_t *job = pipeline->writer_free_head;
        pipeline->writer_free_head = job->next;
        frag_job_free(job);
    }
    if (pipeline->split_ops_initialized && pipeline->split_ops != NULL &&
        pipeline->split_ops->destroy != NULL) {
        pipeline->split_ops->destroy(pipeline->split_ctx);
    }
    if (pipeline->writer_space_cond_initialized) {
        pthread_cond_destroy(&pipeline->writer_space_cond);
    }
    if (pipeline->writer_cond_initialized) {
        pthread_cond_destroy(&pipeline->writer_cond);
    }
    if (pipeline->writer_lock_initialized) {
        pthread_mutex_destroy(&pipeline->writer_lock);
    }
    if (pipeline->sync_cond_initialized) {
        pthread_cond_destroy(&pipeline->sync_cond);
    }
    if (pipeline->sync_lock_initialized) {
        pthread_mutex_destroy(&pipeline->sync_lock);
    }
    if (pipeline->error_initialized) {
        pthread_mutex_destroy(&pipeline->error_lock);
    }
    if (pipeline->finish_lock_initialized) {
        pthread_mutex_destroy(&pipeline->finish_lock);
    }
    free(pipeline->out_dir_owned);
    free(pipeline->path_prefix_owned);
    free(pipeline->output_file_owned);
    free(pipeline->imu_sidecar_owned);
    free(pipeline);
}

void miro_ego_pipeline_stats(const miro_ego_pipeline_t *pipeline,
                             miro_ego_pipeline_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (pipeline == NULL) {
        return;
    }
    miro_ego_pipeline_t *mutable_pipeline = (miro_ego_pipeline_t *)pipeline;
    out->offered = atomic_load(&mutable_pipeline->offered);
    out->submitted = atomic_load(&mutable_pipeline->submitted);
    out->decoded = atomic_load(&mutable_pipeline->decoded);
    out->drop_decoder_input = atomic_load(&mutable_pipeline->drop_decoder_input);
    out->drop_encoder_input = atomic_load(&mutable_pipeline->drop_encoder_input);
    out->drop_decoder_output = atomic_load(&mutable_pipeline->drop_decoder_output);
    out->max_seal_ns = atomic_load(&mutable_pipeline->max_seal_ns);
    out->muxed_frames = atomic_load(&mutable_pipeline->muxed_frames);
    out->fragments_written = atomic_load(&mutable_pipeline->fragments_written);
    out->total_ticks = atomic_load(&mutable_pipeline->total_ticks);
    out->fdatasync_count = atomic_load(&mutable_pipeline->fdatasync_count);
    out->sum_fdatasync_ns = atomic_load(&mutable_pipeline->sum_fdatasync_ns);
    out->max_fdatasync_ns = atomic_load(&mutable_pipeline->max_fdatasync_ns);
    out->dir_sync_count = atomic_load(&mutable_pipeline->dir_sync_count);
    for (int eye = 0; eye < MIRO_EGO_EYES; eye += 1) {
        out->encoded[eye] = atomic_load(&mutable_pipeline->encoded[eye]);
        out->bytes[eye] = atomic_load(&mutable_pipeline->bytes[eye]);
        out->max_write_ns[eye] = atomic_load(&mutable_pipeline->eyes[eye].max_write_ns);
        if (mutable_pipeline->eyes[eye].packets_initialized) {
            miro_ego_packet_queue_t *queue = &mutable_pipeline->eyes[eye].packets;
            pthread_mutex_lock(&queue->lock);
            out->write_queue_peak_bytes[eye] = queue->peak_bytes;
            out->write_queue_peak_frames[eye] = queue->peak_frames;
            out->write_queue_rejected[eye] = queue->rejected;
            pthread_mutex_unlock(&queue->lock);
        }
    }
}

int miro_ego_pipeline_failed(const miro_ego_pipeline_t *pipeline)
{
    if (pipeline == NULL) {
        return 1;
    }
    miro_ego_pipeline_t *mutable_pipeline = (miro_ego_pipeline_t *)pipeline;
    return atomic_load(&mutable_pipeline->failed) != 0;
}

const char *miro_ego_pipeline_error(const miro_ego_pipeline_t *pipeline)
{
    if (pipeline == NULL || !pipeline->error_initialized) {
        return "";
    }
    /* An input error is reported before worker drain completes. Copy under the
     * lock so the caller never races the first error from another thread. */
    static _Thread_local char error[ERROR_LEN];
    miro_ego_pipeline_t *mutable_pipeline = (miro_ego_pipeline_t *)pipeline;
    pthread_mutex_lock(&mutable_pipeline->error_lock);
    memcpy(error, pipeline->error, sizeof(error));
    pthread_mutex_unlock(&mutable_pipeline->error_lock);
    return error;
}

void miro_ego_pipeline_request_stop(miro_ego_pipeline_t *pipeline)
{
    if (pipeline == NULL) {
        return;
    }
    /* Signal-safe graceful input stop: interrupts bounded input backpressure retry
     * loops and rejects new submit_bundle() calls, while leaving producer-EOF
     * `stopping == 0` until miro_ego_pipeline_finish_detach_codecs() runs after the
     * submit loop exits. This prevents a SIGTERM/SIGINT arriving mid-submit_bundle()
     * from letting split_thread_main exit before decoding the final in-flight frame. */
    atomic_store(&pipeline->input_stop_requested, 1);
}
