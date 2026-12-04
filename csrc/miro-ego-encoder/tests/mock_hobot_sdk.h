/* Configurable host mock for Hobot hb_mm_mc / hb_mm_mx APIs. */

#ifndef MIRO_EGO_MOCK_HOBOT_SDK_H
#define MIRO_EGO_MOCK_HOBOT_SDK_H

#include "hb_media_codec.h"

typedef struct {
    int sbs_width;
    int height;
    int intra_period;
    int force_missing_idr;
    int force_missing_ps;
    int force_decoder_capacity;
    int force_bad_decode_result;
    int emit_stdout_noise;
    int fail_empty_mux_stop;
    int transient_jpu_input_timeouts;
    int transient_vpu_input_timeouts;
    int permanent_input_timeout;
    int force_decoder_output_error;
    int force_decoder_output_queue_error;
    int force_encoder_output_error;
    int stop_delay_ms;
    int init_delay_ms;
    int max_active_codecs;
    int reject_zero_frame_pause;
    int fail_start_on_call;
    int on_decoder_dequeue_input_call;
    void (*on_decoder_dequeue_input)(void *user);
    void *on_decoder_dequeue_input_user;
} mock_hobot_config_t;

void mock_hobot_set_permanent_input_timeout(int enabled);

void mock_hobot_reset(const mock_hobot_config_t *cfg);
void mock_hobot_last_dec_params(mc_video_codec_dec_params_t *out);
void mock_hobot_last_enc_params(int eye, mc_video_codec_enc_params_t *out);
unsigned long long mock_hobot_jpu_timeout_injections(void);
unsigned long long mock_hobot_vpu_timeout_injections(void);
unsigned long long mock_hobot_codec_init_count(void);
unsigned long long mock_hobot_codec_configure_count(void);
unsigned long long mock_hobot_codec_start_count(void);
unsigned long long mock_hobot_codec_started_active_count(void);
unsigned long long mock_hobot_codec_pause_count(void);
unsigned long long mock_hobot_codec_stop_count(void);
unsigned long long mock_hobot_codec_release_count(void);
unsigned long long mock_hobot_codec_unstarted_release_count(void);
unsigned long long mock_hobot_codec_active_count(void);
unsigned long long mock_hobot_codec_peak_count(void);
unsigned long long mock_hobot_zero_frame_pause_count(void);
unsigned long long mock_hobot_invalid_transition_count(void);
int mock_hobot_last_decoder_output_queue_timeout_ms(void);
int mock_hobot_jpu_init_stop_signals_masked(void);
int mock_hobot_jpu_release_stop_signals_masked(void);

#endif /* MIRO_EGO_MOCK_HOBOT_SDK_H */
