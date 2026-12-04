#define _GNU_SOURCE
#include "mock_hobot_sdk.h"

#include "hb_media_codec.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static mock_hobot_config_t g_cfg = {
    .sbs_width = 64,
    .height = 32,
    .intra_period = 3,
    .force_missing_idr = 0,
    .force_decoder_capacity = 0,
    .force_bad_decode_result = 0,
    .emit_stdout_noise = 1,
};

static pthread_mutex_t g_mock_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_enc_index = 0;
static mc_video_codec_dec_params_t g_last_dec_params;
static mc_video_codec_enc_params_t g_last_enc_params[2];
static int g_jpu_timeouts_left = 0;
static int g_vpu_timeouts_left = 0;
static int g_start_call_seq = 0;
static int g_decoder_dequeue_input_seq = 0;
static atomic_ullong g_jpu_timeouts_injected = 0;
static atomic_ullong g_vpu_timeouts_injected = 0;
static atomic_ullong g_codec_init_count = 0;
static atomic_ullong g_codec_configure_count = 0;
static atomic_ullong g_codec_start_count = 0;
static atomic_ullong g_codec_started_active_count = 0;
static atomic_ullong g_codec_pause_count = 0;
static atomic_ullong g_codec_stop_count = 0;
static atomic_ullong g_codec_release_count = 0;
static atomic_ullong g_codec_unstarted_release_count = 0;
static atomic_ullong g_codec_active_count = 0;
static atomic_ullong g_codec_peak_count = 0;
static atomic_ullong g_zero_frame_pause_count = 0;
static atomic_ullong g_invalid_transition_count = 0;
static atomic_int g_last_decoder_output_queue_timeout_ms = -1;
static atomic_int g_jpu_init_stop_signals_masked = 0;
static atomic_int g_jpu_release_stop_signals_masked = 0;
static pthread_once_t g_env_once = PTHREAD_ONCE_INIT;
static const char *g_stats_path = NULL;

static void mock_sleep_ms(int ms)
{
    if (ms <= 0) {
        return;
    }
    struct timespec req = {
        .tv_sec = ms / 1000,
        .tv_nsec = (long)(ms % 1000) * 1000000L,
    };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

static void mock_load_env_impl(void)
{
    const char *v;
    if ((v = getenv("MIRO_EGO_MOCK_STOP_DELAY_MS")) != NULL && v[0] != '\0') {
        g_cfg.stop_delay_ms = atoi(v);
    }
    if ((v = getenv("MIRO_EGO_MOCK_INIT_DELAY_MS")) != NULL && v[0] != '\0') {
        g_cfg.init_delay_ms = atoi(v);
    }
    if ((v = getenv("MIRO_EGO_MOCK_MAX_ACTIVE_CODECS")) != NULL && v[0] != '\0') {
        g_cfg.max_active_codecs = atoi(v);
    }
    if ((v = getenv("MIRO_EGO_MOCK_REJECT_ZERO_FRAME_PAUSE")) != NULL && atoi(v) != 0) {
        g_cfg.reject_zero_frame_pause = 1;
    }
    if ((v = getenv("MIRO_EGO_MOCK_STATS_PATH")) != NULL && v[0] != '\0') {
        g_stats_path = v;
    }
}

static void mock_ensure_env_loaded(void)
{
    pthread_once(&g_env_once, mock_load_env_impl);
}

static void mock_write_stats_file(void)
{
    if (g_stats_path == NULL) {
        return;
    }
    char tmp_path[512];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_stats_path);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return;
    }
    pthread_mutex_lock(&g_mock_lock);
    FILE *fp = fopen(tmp_path, "w");
    if (fp != NULL) {
        fprintf(fp,
                "init=%llu configure=%llu start=%llu started_active=%llu stop=%llu "
                "release=%llu unstarted_release=%llu active=%llu peak=%llu "
                "zero_frame_pause=%llu invalid_transition=%llu\n",
                atomic_load(&g_codec_init_count),
                atomic_load(&g_codec_configure_count),
                atomic_load(&g_codec_start_count),
                atomic_load(&g_codec_started_active_count),
                atomic_load(&g_codec_stop_count),
                atomic_load(&g_codec_release_count),
                atomic_load(&g_codec_unstarted_release_count),
                atomic_load(&g_codec_active_count),
                atomic_load(&g_codec_peak_count),
                atomic_load(&g_zero_frame_pause_count),
                atomic_load(&g_invalid_transition_count));
        fclose(fp);
        (void)rename(tmp_path, g_stats_path);
    }
    pthread_mutex_unlock(&g_mock_lock);
}

void mock_hobot_reset(const mock_hobot_config_t *cfg)
{
    mock_ensure_env_loaded();
    pthread_mutex_lock(&g_mock_lock);
    if (cfg != NULL) {
        g_cfg = *cfg;
    }
    g_enc_index = 0;
    memset(&g_last_dec_params, 0, sizeof(g_last_dec_params));
    memset(g_last_enc_params, 0, sizeof(g_last_enc_params));
    g_jpu_timeouts_left = g_cfg.transient_jpu_input_timeouts;
    g_vpu_timeouts_left = g_cfg.transient_vpu_input_timeouts;
    g_start_call_seq = 0;
    g_decoder_dequeue_input_seq = 0;
    atomic_store(&g_jpu_timeouts_injected, 0ULL);
    atomic_store(&g_vpu_timeouts_injected, 0ULL);
    atomic_store(&g_codec_init_count, 0ULL);
    atomic_store(&g_codec_configure_count, 0ULL);
    atomic_store(&g_codec_start_count, 0ULL);
    atomic_store(&g_codec_started_active_count, 0ULL);
    atomic_store(&g_codec_pause_count, 0ULL);
    atomic_store(&g_codec_stop_count, 0ULL);
    atomic_store(&g_codec_release_count, 0ULL);
    atomic_store(&g_codec_unstarted_release_count, 0ULL);
    atomic_store(&g_codec_active_count, 0ULL);
    atomic_store(&g_codec_peak_count, 0ULL);
    atomic_store(&g_zero_frame_pause_count, 0ULL);
    atomic_store(&g_invalid_transition_count, 0ULL);
    atomic_store(&g_last_decoder_output_queue_timeout_ms, -1);
    atomic_store(&g_jpu_init_stop_signals_masked, 0);
    atomic_store(&g_jpu_release_stop_signals_masked, 0);
    pthread_mutex_unlock(&g_mock_lock);
}

void mock_hobot_set_permanent_input_timeout(int enabled)
{
    pthread_mutex_lock(&g_mock_lock);
    g_cfg.permanent_input_timeout = enabled;
    pthread_mutex_unlock(&g_mock_lock);
}

void mock_hobot_last_dec_params(mc_video_codec_dec_params_t *out)
{
    if (out == NULL) {
        return;
    }
    pthread_mutex_lock(&g_mock_lock);
    *out = g_last_dec_params;
    pthread_mutex_unlock(&g_mock_lock);
}

void mock_hobot_last_enc_params(int eye, mc_video_codec_enc_params_t *out)
{
    if (out == NULL || eye < 0 || eye >= 2) {
        return;
    }
    pthread_mutex_lock(&g_mock_lock);
    *out = g_last_enc_params[eye];
    pthread_mutex_unlock(&g_mock_lock);
}

unsigned long long mock_hobot_jpu_timeout_injections(void)
{
    return atomic_load(&g_jpu_timeouts_injected);
}

unsigned long long mock_hobot_vpu_timeout_injections(void)
{
    return atomic_load(&g_vpu_timeouts_injected);
}

unsigned long long mock_hobot_codec_init_count(void)
{
    return atomic_load(&g_codec_init_count);
}

unsigned long long mock_hobot_codec_configure_count(void)
{
    return atomic_load(&g_codec_configure_count);
}

unsigned long long mock_hobot_codec_start_count(void)
{
    return atomic_load(&g_codec_start_count);
}

unsigned long long mock_hobot_codec_started_active_count(void)
{
    return atomic_load(&g_codec_started_active_count);
}

unsigned long long mock_hobot_codec_pause_count(void)
{
    return atomic_load(&g_codec_pause_count);
}

unsigned long long mock_hobot_codec_stop_count(void)
{
    return atomic_load(&g_codec_stop_count);
}

unsigned long long mock_hobot_codec_release_count(void)
{
    return atomic_load(&g_codec_release_count);
}

unsigned long long mock_hobot_codec_unstarted_release_count(void)
{
    return atomic_load(&g_codec_unstarted_release_count);
}

unsigned long long mock_hobot_codec_active_count(void)
{
    return atomic_load(&g_codec_active_count);
}

unsigned long long mock_hobot_codec_peak_count(void)
{
    return atomic_load(&g_codec_peak_count);
}

unsigned long long mock_hobot_zero_frame_pause_count(void)
{
    return atomic_load(&g_zero_frame_pause_count);
}

unsigned long long mock_hobot_invalid_transition_count(void)
{
    return atomic_load(&g_invalid_transition_count);
}

int mock_hobot_last_decoder_output_queue_timeout_ms(void)
{
    return atomic_load(&g_last_decoder_output_queue_timeout_ms);
}

int mock_hobot_jpu_init_stop_signals_masked(void)
{
    return atomic_load(&g_jpu_init_stop_signals_masked);
}

int mock_hobot_jpu_release_stop_signals_masked(void)
{
    return atomic_load(&g_jpu_release_stop_signals_masked);
}

typedef enum {
    MOCK_CODEC_INITIALIZED = 1,
    MOCK_CODEC_CONFIGURED = 2,
    MOCK_CODEC_STARTED = 3,
    MOCK_CODEC_PAUSED = 4,
    MOCK_CODEC_STOPPED = 5,
} mock_codec_state_t;

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    mock_codec_state_t state;
    int stopped;
    int is_encoder;
    int codec_id;
    int width;
    int height;
    int intra_period;
    uint32_t queued_inputs;
    uint32_t pending;
    uint32_t produced;
    uint8_t *in_buf;
    size_t in_buf_size;
    uint8_t *out_buf;
    size_t out_buf_size;
} mock_codec_t;

static void mock_fail_invalid_transition(const char *op, mock_codec_state_t state)
{
    atomic_fetch_add(&g_invalid_transition_count, 1ULL);
    mock_write_stats_file();
    fprintf(stderr, "mock-hobot-sdk: invalid %s in codec state %d\n", op, (int)state);
    abort();
}

hb_s32 hb_mm_mc_get_rate_control_config(media_codec_context_t *context,
                                        mc_rate_control_params_t *params)
{
    (void)context;
    if (params != NULL) {
        memset(params, 0, sizeof(*params));
    }
    return 0;
}

hb_s32 hb_mm_mc_initialize(media_codec_context_t *context)
{
    mock_ensure_env_loaded();
    if (g_cfg.init_delay_ms > 0) {
        mock_sleep_ms(g_cfg.init_delay_ms);
    }
    if (g_cfg.emit_stdout_noise) {
        /* Simulate noisy vendor multimedia library printing to stdout. */
        printf("mock-hobot-sdk: initialize codec_id=%d encoder=%d\n",
               context->codec_id, (int)context->encoder);
        fflush(stdout);
    }
    mock_codec_t *mc = calloc(1, sizeof(*mc));
    if (mc == NULL) {
        return -ENOMEM;
    }
    pthread_mutex_init(&mc->lock, NULL);
    pthread_cond_init(&mc->ready, NULL);
    mc->state = MOCK_CODEC_INITIALIZED;
    mc->is_encoder = context->encoder ? 1 : 0;
    if (!mc->is_encoder) {
        sigset_t cur_mask;
        if (pthread_sigmask(SIG_SETMASK, NULL, &cur_mask) == 0 &&
            sigismember(&cur_mask, SIGINT) == 1 &&
            sigismember(&cur_mask, SIGTERM) == 1) {
            atomic_store(&g_jpu_init_stop_signals_masked, 1);
        }
    }
    mc->codec_id = context->codec_id;
    context->instance_handle = mc;
    atomic_fetch_add(&g_codec_init_count, 1ULL);
    unsigned long long active = atomic_fetch_add(&g_codec_active_count, 1ULL) + 1ULL;
    unsigned long long prev_peak = atomic_load(&g_codec_peak_count);
    while (prev_peak < active &&
           !atomic_compare_exchange_weak(&g_codec_peak_count, &prev_peak, active)) {
    }
    mock_write_stats_file();
    if (g_cfg.max_active_codecs > 0 && active > (unsigned long long)g_cfg.max_active_codecs) {
        fprintf(stderr, "mock-hobot-sdk: peak active codecs exceeded (%llu > %d)\n",
                active, g_cfg.max_active_codecs);
        abort();
    }
    return 0;
}

hb_s32 hb_mm_mc_configure(media_codec_context_t *context)
{
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_INITIALIZED) {
        mock_fail_invalid_transition("hb_mm_mc_configure", cur_state);
    }
    if (mc->is_encoder) {
        const uint32_t bs = context->video_enc_params.bitstream_buf_size;
        if (bs == 0u || (bs & 0x3ffu) != 0u) {
            fprintf(stderr, "mock-hobot-sdk: invalid encoder bitstream_buf_size=%u\n", bs);
            abort();
        }
        pthread_mutex_lock(&g_mock_lock);
        g_last_enc_params[g_enc_index % 2] = context->video_enc_params;
        g_enc_index += 1;
        pthread_mutex_unlock(&g_mock_lock);
        mc->width = context->video_enc_params.width;
        mc->height = context->video_enc_params.height;
        mc->intra_period = g_cfg.intra_period > 0 ? g_cfg.intra_period : 3;
        uint32_t cfg_period = 0;
        switch (context->video_enc_params.rc_params.mode) {
        case MC_AV_RC_MODE_H264CBR:
            cfg_period = context->video_enc_params.rc_params.h264_cbr_params.intra_period;
            break;
        case MC_AV_RC_MODE_H264VBR:
            cfg_period = context->video_enc_params.rc_params.h264_vbr_params.intra_period;
            break;
        case MC_AV_RC_MODE_H264FIXQP:
            cfg_period = context->video_enc_params.rc_params.h264_fixqp_params.intra_period;
            break;
        case MC_AV_RC_MODE_H264AVBR:
            cfg_period = context->video_enc_params.rc_params.h264_avbr_params.intra_period;
            break;
        case MC_AV_RC_MODE_H265CBR:
            cfg_period = context->video_enc_params.rc_params.h265_cbr_params.intra_period;
            break;
        case MC_AV_RC_MODE_H265VBR:
            cfg_period = context->video_enc_params.rc_params.h265_vbr_params.intra_period;
            break;
        case MC_AV_RC_MODE_H265FIXQP:
            cfg_period = context->video_enc_params.rc_params.h265_fixqp_params.intra_period;
            break;
        case MC_AV_RC_MODE_H265AVBR:
            cfg_period = context->video_enc_params.rc_params.h265_avbr_params.intra_period;
            break;
        }
        if (cfg_period > 0) {
            mc->intra_period = (int)cfg_period;
        }
        mc->in_buf_size = (size_t)mc->width * (size_t)mc->height * 3u / 2u;
        mc->out_buf_size = 4096u;
    } else {
        const uint32_t bs = context->video_dec_params.bitstream_buf_size;
        if (bs == 0u || (bs & 0x3ffu) != 0u) {
            fprintf(stderr, "mock-hobot-sdk: invalid decoder bitstream_buf_size=%u\n", bs);
            abort();
        }
        pthread_mutex_lock(&g_mock_lock);
        g_last_dec_params = context->video_dec_params;
        pthread_mutex_unlock(&g_mock_lock);
        mc->width = g_cfg.sbs_width;
        mc->height = g_cfg.height;
        mc->in_buf_size = bs;
        mc->out_buf_size = (size_t)mc->width * (size_t)mc->height * 3u / 2u;
    }
    mc->in_buf = calloc(1, mc->in_buf_size > 0 ? mc->in_buf_size : 64u);
    mc->out_buf = calloc(1, mc->out_buf_size > 0 ? mc->out_buf_size : 64u);
    if (mc->in_buf == NULL || mc->out_buf == NULL) {
        return -ENOMEM;
    }
    pthread_mutex_lock(&mc->lock);
    mc->state = MOCK_CODEC_CONFIGURED;
    pthread_mutex_unlock(&mc->lock);
    atomic_fetch_add(&g_codec_configure_count, 1ULL);
    mock_write_stats_file();
    return 0;
}

hb_s32 hb_mm_mc_start(media_codec_context_t *context, const mc_av_codec_startup_params_t *params)
{
    (void)params;
    mock_ensure_env_loaded();
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_CONFIGURED) {
        mock_fail_invalid_transition("hb_mm_mc_start", cur_state);
    }
    pthread_mutex_lock(&g_mock_lock);
    g_start_call_seq += 1;
    const int should_fail =
        (g_cfg.fail_start_on_call > 0 && g_start_call_seq == g_cfg.fail_start_on_call);
    pthread_mutex_unlock(&g_mock_lock);
    if (should_fail) {
        return -EIO;
    }
    pthread_mutex_lock(&mc->lock);
    mc->state = MOCK_CODEC_STARTED;
    mc->stopped = 0;
    pthread_mutex_unlock(&mc->lock);
    atomic_fetch_add(&g_codec_start_count, 1ULL);
    atomic_fetch_add(&g_codec_started_active_count, 1ULL);
    mock_write_stats_file();
    return 0;
}

hb_s32 hb_mm_mc_pause(media_codec_context_t *context)
{
    mock_ensure_env_loaded();
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL) {
        return -EINVAL;
    }
    uint32_t queued = 0u;
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    if (cur_state != MOCK_CODEC_STARTED) {
        pthread_mutex_unlock(&mc->lock);
        mock_fail_invalid_transition("hb_mm_mc_pause", cur_state);
    }
    queued = mc->queued_inputs;
    mc->state = MOCK_CODEC_PAUSED;
    mc->stopped = 1;
    pthread_cond_broadcast(&mc->ready);
    pthread_mutex_unlock(&mc->lock);
    atomic_fetch_add(&g_codec_pause_count, 1ULL);
    if (queued == 0u) {
        atomic_fetch_add(&g_zero_frame_pause_count, 1ULL);
        mock_write_stats_file();
        if (g_cfg.reject_zero_frame_pause) {
            fprintf(stderr, "mock-hobot-sdk: hb_mm_mc_pause called on 0-frame codec\n");
            abort();
        }
    }
    return 0;
}

hb_s32 hb_mm_mc_stop(media_codec_context_t *context)
{
    mock_ensure_env_loaded();
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    if (cur_state != MOCK_CODEC_STARTED && cur_state != MOCK_CODEC_PAUSED) {
        pthread_mutex_unlock(&mc->lock);
        mock_fail_invalid_transition("hb_mm_mc_stop", cur_state);
    }
    pthread_mutex_unlock(&mc->lock);
    if (g_cfg.stop_delay_ms > 0) {
        mock_sleep_ms(g_cfg.stop_delay_ms);
    }
    pthread_mutex_lock(&mc->lock);
    mc->state = MOCK_CODEC_STOPPED;
    mc->stopped = 1;
    pthread_cond_broadcast(&mc->ready);
    pthread_mutex_unlock(&mc->lock);
    atomic_fetch_add(&g_codec_stop_count, 1ULL);
    atomic_fetch_sub(&g_codec_started_active_count, 1ULL);
    mock_write_stats_file();
    return 0;
}

hb_s32 hb_mm_mc_release(media_codec_context_t *context)
{
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc != NULL) {
        pthread_mutex_lock(&mc->lock);
        mock_codec_state_t cur_state = mc->state;
        pthread_mutex_unlock(&mc->lock);
        if (cur_state != MOCK_CODEC_INITIALIZED &&
            cur_state != MOCK_CODEC_CONFIGURED &&
            cur_state != MOCK_CODEC_STOPPED) {
            mock_fail_invalid_transition("hb_mm_mc_release", cur_state);
        }
        if (cur_state != MOCK_CODEC_STOPPED) {
            atomic_fetch_add(&g_codec_unstarted_release_count, 1ULL);
        }
        if (!mc->is_encoder) {
            sigset_t cur_mask;
            if (pthread_sigmask(SIG_SETMASK, NULL, &cur_mask) == 0 &&
                sigismember(&cur_mask, SIGINT) == 1 &&
                sigismember(&cur_mask, SIGTERM) == 1) {
                atomic_store(&g_jpu_release_stop_signals_masked, 1);
            }
        }
        atomic_fetch_add(&g_codec_release_count, 1ULL);
        atomic_fetch_sub(&g_codec_active_count, 1ULL);
        pthread_mutex_destroy(&mc->lock);
        pthread_cond_destroy(&mc->ready);
        free(mc->in_buf);
        free(mc->out_buf);
        free(mc);
        context->instance_handle = NULL;
        mock_write_stats_file();
    }
    return 0;
}

hb_s32 hb_mm_mc_dequeue_input_buffer(media_codec_context_t *context,
                                     media_codec_buffer_t *buffer, int timeout_ms)
{
    (void)timeout_ms;
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL || buffer == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_STARTED) {
        mock_fail_invalid_transition("hb_mm_mc_dequeue_input_buffer", cur_state);
    }
    pthread_mutex_lock(&g_mock_lock);
    if (g_cfg.permanent_input_timeout) {
        pthread_mutex_unlock(&g_mock_lock);
        return HB_MEDIA_ERR_WAIT_TIME;
    }
    if (!mc->is_encoder && g_jpu_timeouts_left > 0) {
        g_jpu_timeouts_left -= 1;
        pthread_mutex_unlock(&g_mock_lock);
        atomic_fetch_add(&g_jpu_timeouts_injected, 1ULL);
        return (g_jpu_timeouts_left & 1) ? HB_MEDIA_ERR_WAIT_TIME : -ETIMEDOUT;
    }
    if (mc->is_encoder && g_vpu_timeouts_left > 0) {
        g_vpu_timeouts_left -= 1;
        pthread_mutex_unlock(&g_mock_lock);
        atomic_fetch_add(&g_vpu_timeouts_injected, 1ULL);
        return (g_vpu_timeouts_left & 1) ? HB_MEDIA_ERR_WAIT_TIME : -ETIMEDOUT;
    }
    pthread_mutex_unlock(&g_mock_lock);
    if (!mc->is_encoder) {
        buffer->type = MC_VIDEO_STREAM_BUFFER;
        buffer->vstream_buf.vir_ptr = mc->in_buf;
        buffer->vstream_buf.size = g_cfg.force_decoder_capacity > 0
                                       ? (uint32_t)g_cfg.force_decoder_capacity
                                       : (uint32_t)mc->in_buf_size;
        void (*hook)(void *) = NULL;
        void *hook_user = NULL;
        pthread_mutex_lock(&g_mock_lock);
        g_decoder_dequeue_input_seq += 1;
        if (g_cfg.on_decoder_dequeue_input != NULL &&
            g_decoder_dequeue_input_seq == g_cfg.on_decoder_dequeue_input_call) {
            hook = g_cfg.on_decoder_dequeue_input;
            hook_user = g_cfg.on_decoder_dequeue_input_user;
        }
        pthread_mutex_unlock(&g_mock_lock);
        if (hook != NULL) {
            hook(hook_user);
        }
    } else {
        const size_t y_size = (size_t)mc->width * (size_t)mc->height;
        buffer->type = MC_VIDEO_FRAME_BUFFER;
        buffer->vframe_buf.vir_ptr[0] = mc->in_buf;
        buffer->vframe_buf.vir_ptr[1] = mc->in_buf + y_size;
        buffer->vframe_buf.width = mc->width;
        buffer->vframe_buf.height = mc->height;
        buffer->vframe_buf.stride = mc->width;
        buffer->vframe_buf.pix_fmt = MC_PIXEL_FORMAT_NV12;
        buffer->vframe_buf.size = (uint32_t)mc->in_buf_size;
    }
    return 0;
}

hb_s32 hb_mm_mc_queue_input_buffer(media_codec_context_t *context,
                                   media_codec_buffer_t *buffer, int timeout_ms)
{
    (void)timeout_ms;
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL || buffer == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_STARTED) {
        mock_fail_invalid_transition("hb_mm_mc_queue_input_buffer", cur_state);
    }
    uint32_t sz = mc->is_encoder ? buffer->vframe_buf.size : buffer->vstream_buf.size;
    if (!mc->is_encoder && (size_t)sz > mc->in_buf_size) {
        fprintf(stderr, "mock-hobot-sdk: decoder input buffer overflow (%u > %zu)\n",
                sz, mc->in_buf_size);
        abort();
    }
    if (sz > 0) {
        pthread_mutex_lock(&mc->lock);
        mc->queued_inputs += 1u;
        mc->pending += 1u;
        pthread_cond_signal(&mc->ready);
        pthread_mutex_unlock(&mc->lock);
    }
    return 0;
}

hb_s32 hb_mm_mc_dequeue_output_buffer(media_codec_context_t *context,
                                      media_codec_buffer_t *buffer,
                                      media_codec_output_buffer_info_t *info,
                                      int timeout_ms)
{
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL || buffer == NULL || info == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_STARTED) {
        mock_fail_invalid_transition("hb_mm_mc_dequeue_output_buffer", cur_state);
    }
    pthread_mutex_lock(&g_mock_lock);
    const int forced_err = mc->is_encoder ? g_cfg.force_encoder_output_error
                                          : g_cfg.force_decoder_output_error;
    pthread_mutex_unlock(&g_mock_lock);
    if (forced_err != 0) {
        return forced_err;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    const int wait_ms = timeout_ms > 0 ? (timeout_ms < 25 ? timeout_ms : 25) : 10;
    ts.tv_nsec += (long)wait_ms * 1000000L;
    while (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&mc->lock);
    while (mc->pending == 0u && !mc->stopped) {
        int rc = pthread_cond_timedwait(&mc->ready, &mc->lock, &ts);
        if (rc == ETIMEDOUT) {
            break;
        }
    }
    if (mc->pending == 0u) {
        pthread_mutex_unlock(&mc->lock);
        return -ETIMEDOUT;
    }
    mc->pending -= 1u;
    const uint32_t seq = mc->produced++;
    pthread_mutex_unlock(&mc->lock);

    if (!mc->is_encoder) {
        const size_t y_size = (size_t)mc->width * (size_t)mc->height;
        memset(mc->out_buf, (int)(0x20u + (seq & 0x3fu)), mc->out_buf_size);
        buffer->type = MC_VIDEO_FRAME_BUFFER;
        buffer->vframe_buf.vir_ptr[0] = mc->out_buf;
        buffer->vframe_buf.vir_ptr[1] = mc->out_buf + y_size;
        buffer->vframe_buf.width = mc->width;
        buffer->vframe_buf.height = mc->height;
        buffer->vframe_buf.stride = mc->width;
        buffer->vframe_buf.pix_fmt = MC_PIXEL_FORMAT_NV12;
        buffer->vframe_buf.size = (uint32_t)mc->out_buf_size;
        info->video_frame_info.decode_result = g_cfg.force_bad_decode_result ? 0 : 1;
    } else {
        const int is_idr = (!g_cfg.force_missing_idr) &&
                           (mc->intra_period > 0 && (seq % (uint32_t)mc->intra_period) == 0u);
        uint8_t *p = mc->out_buf;
        size_t len = 0;
        if (mc->codec_id == MEDIA_CODEC_ID_H265) {
            if (is_idr && seq == 0u) {
                if (g_cfg.force_missing_ps) {
                    /* Omit VPS on packet 0 so PS is incomplete on first IDR */
                    static const uint8_t sps_pps_only[] = {
                        0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78,
                        0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73,
                    };
                    memcpy(p, sps_pps_only, sizeof(sps_pps_only));
                    len = sizeof(sps_pps_only);
                } else {
                    /* Minimal Annex-B VPS(32) + SPS(33) + PPS(34) */
                    static const uint8_t vps_sps_pps[] = {
                        0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0,
                        0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78,
                        0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73,
                    };
                    memcpy(p, vps_sps_pps, sizeof(vps_sps_pps));
                    len = sizeof(vps_sps_pps);
                }
            } else if (g_cfg.force_missing_ps && seq == 1u) {
                /* Late VPS on packet 1 exercises concurrent eye->ps mutation window */
                static const uint8_t late_vps[] = {
                    0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0,
                };
                memcpy(p, late_vps, sizeof(late_vps));
                len = sizeof(late_vps);
            }
            /* Annex B H.265: type 19 (IDR_W_RADL) => byte3 = (19 << 1) = 0x26, byte4 = 0x01
             *                type 1  (TRAIL_R)    => byte3 = (1 << 1)  = 0x02, byte4 = 0x01 */
            p[len++] = 0; p[len++] = 0; p[len++] = 0; p[len++] = 1;
            p[len++] = is_idr ? 0x26u : 0x02u;
            p[len++] = 0x01u;
            p[len++] = (uint8_t)(seq & 0xffu);
            p[len++] = 0x5au;
            memset(p + len, (int)(seq & 0xffu), 56u);
            len += 56u;
        } else {
            if (is_idr && seq == 0u) {
                if (g_cfg.force_missing_ps) {
                    /* Omit PPS on packet 0 so PS is incomplete on first IDR */
                    static const uint8_t sps_only[] = {
                        0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xac, 0xd9, 0x40,
                    };
                    memcpy(p, sps_only, sizeof(sps_only));
                    len = sizeof(sps_only);
                } else {
                    static const uint8_t sps_pps[] = {
                        0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xac, 0xd9, 0x40,
                        0, 0, 0, 1, 0x68, 0xce, 0x38, 0x80,
                    };
                    memcpy(p, sps_pps, sizeof(sps_pps));
                    len = sizeof(sps_pps);
                }
            } else if (g_cfg.force_missing_ps && seq == 1u) {
                /* Late PPS on packet 1 exercises concurrent eye->ps mutation window */
                static const uint8_t late_pps[] = {
                    0, 0, 0, 1, 0x68, 0xce, 0x38, 0x80,
                };
                memcpy(p, late_pps, sizeof(late_pps));
                len = sizeof(late_pps);
            }
            /* Annex B H.264: IDR (0x65) or non-IDR slice (0x41) */
            p[len++] = 0; p[len++] = 0; p[len++] = 0; p[len++] = 1;
            p[len++] = is_idr ? 0x65u : 0x41u;
            p[len++] = (uint8_t)(seq & 0xffu);
            memset(p + len, (int)(seq & 0xffu), 58u);
            len += 58u;
        }
        buffer->type = MC_VIDEO_STREAM_BUFFER;
        buffer->vstream_buf.vir_ptr = p;
        buffer->vstream_buf.size = (uint32_t)len;
        buffer->vstream_buf.stream_end = 0;
    }
    return 0;
}

hb_s32 hb_mm_mc_queue_output_buffer(media_codec_context_t *context,
                                    media_codec_buffer_t *buffer, int timeout_ms)
{
    (void)buffer;
    mock_codec_t *mc = (mock_codec_t *)context->instance_handle;
    if (mc == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&mc->lock);
    mock_codec_state_t cur_state = mc->state;
    pthread_mutex_unlock(&mc->lock);
    if (cur_state != MOCK_CODEC_STARTED) {
        mock_fail_invalid_transition("hb_mm_mc_queue_output_buffer", cur_state);
    }
    if (!mc->is_encoder) {
        atomic_store(&g_last_decoder_output_queue_timeout_ms, timeout_ms);
        pthread_mutex_lock(&g_mock_lock);
        const int forced_err = g_cfg.force_decoder_output_queue_error;
        pthread_mutex_unlock(&g_mock_lock);
        if (forced_err != 0) {
            return forced_err;
        }
    }
    return 0;
}

int32_t hb_mem_invalidate_buf_with_vaddr(uint64_t virt_addr, uint64_t size)
{
    return (virt_addr == 0ULL || size == 0ULL) ? -EINVAL : 0;
}

int32_t hb_mem_flush_buf_with_vaddr(uint64_t virt_addr, uint64_t size)
{
    return (virt_addr == 0ULL || size == 0ULL) ? -EINVAL : 0;
}
