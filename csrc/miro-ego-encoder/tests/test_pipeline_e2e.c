#define _GNU_SOURCE
#include "miro_ego_sha256.h"
#include "miro_ego_shm_ring.h"
#include "miro_ego_stereo_pipeline.h"
#include "mock_hobot_sdk.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int index;
    unsigned long long start_frame;
    unsigned long long end_frame;
    unsigned long long duration_ticks;
    unsigned long long frag_offset;
    unsigned long long frag_bytes;
} recorded_frag_t;

typedef struct {
    recorded_frag_t frags[16];
    int frag_count;
    int sealed_count;
    char sealed_path[256];
    unsigned long long sealed_bytes;
    char sealed_sha256[MIRO_EGO_SHA256_HEX_LEN];
    unsigned long long sealed_frames;
    unsigned long long sealed_ticks;
    unsigned long long sealed_moof_count;
    int sealed_has_audio;
    int sealed_single_sbs;
    char sealed_imu_path[256];
    unsigned long long sealed_imu_bytes;
    char sealed_imu_sha256[MIRO_EGO_SHA256_HEX_LEN];
} frag_collector_t;

static void collect_fragment(void *user, int index,
                             unsigned long long start_frame, unsigned long long end_frame,
                             unsigned long long duration_ticks,
                             unsigned long long frag_offset, unsigned long long frag_bytes)
{
    frag_collector_t *col = (frag_collector_t *)user;
    assert(col->frag_count < 16);
    recorded_frag_t *f = &col->frags[col->frag_count++];
    f->index = index;
    f->start_frame = start_frame;
    f->end_frame = end_frame;
    f->duration_ticks = duration_ticks;
    f->frag_offset = frag_offset;
    f->frag_bytes = frag_bytes;
}

static void collect_sealed(void *user, const miro_ego_sealed_info_t *info)
{
    frag_collector_t *col = (frag_collector_t *)user;
    assert(info != NULL);
    col->sealed_count += 1;
    snprintf(col->sealed_path, sizeof(col->sealed_path), "%s",
             info->artifact_path != NULL ? info->artifact_path : "");
    col->sealed_bytes = info->bytes;
    snprintf(col->sealed_sha256, sizeof(col->sealed_sha256), "%s",
             info->sha256_hex != NULL ? info->sha256_hex : "");
    col->sealed_frames = info->total_frames;
    col->sealed_ticks = info->total_ticks;
    col->sealed_moof_count = info->moof_count;
    col->sealed_has_audio = info->has_audio;
    col->sealed_single_sbs = info->single_sbs;
    snprintf(col->sealed_imu_path, sizeof(col->sealed_imu_path), "%s",
             info->imu_sidecar_path != NULL ? info->imu_sidecar_path : "");
    col->sealed_imu_bytes = info->imu_sidecar_bytes;
    snprintf(col->sealed_imu_sha256, sizeof(col->sealed_imu_sha256), "%s",
             info->imu_sidecar_sha256 != NULL ? info->imu_sidecar_sha256 : "");
}

static void verify_file_sha256(const char *abs_path, unsigned long long expected_bytes,
                               const char *expected_sha256)
{
    int fd = open(abs_path, O_RDONLY);
    assert(fd >= 0);
    char actual_sha[MIRO_EGO_SHA256_HEX_LEN] = {0};
    unsigned long long actual_bytes = 0;
    assert(miro_ego_sha256_fd(fd, actual_sha, &actual_bytes) == 0);
    close(fd);

    assert(actual_bytes == expected_bytes);
    assert(strlen(expected_sha256) == 64u);
    assert(strcmp(actual_sha, expected_sha256) == 0);
}

static void cleanup_dir(const char *dir)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    int rc = system(cmd);
    (void)rc;
}

/* Custom split_ops hook test state */
static int g_custom_init_calls = 0;
static int g_custom_split_calls = 0;
static int g_custom_destroy_calls = 0;

static int custom_split_init(void **ctx, int sbs_width, int height,
                             const miro_ego_preview_config_t *preview)
{
    (void)sbs_width;
    (void)height;
    (void)preview;
    g_custom_init_calls += 1;
    *ctx = (void *)(uintptr_t)0x1234;
    return 0;
}

static int custom_split_eye(void *ctx, const miro_ego_nv12_frame_t *src,
                            miro_ego_nv12_frame_t *dst, int eye_width,
                            int height, int x_offset)
{
    assert(ctx == (void *)(uintptr_t)0x1234);
    g_custom_split_calls += 1;
    return miro_ego_split_eye_nv12(src, dst, eye_width, height, x_offset);
}

static void custom_split_destroy(void *ctx)
{
    assert(ctx == (void *)(uintptr_t)0x1234);
    g_custom_destroy_calls += 1;
}

static const miro_ego_split_ops_t CUSTOM_SPLIT_OPS = {
    .name = "mock-vse",
    .init = custom_split_init,
    .split_eye = custom_split_eye,
    .split_stereo = NULL,
    .destroy = custom_split_destroy,
};

static void verify_file_boxes(const char *abs_path, int expect_hevc, int expect_audio)
{
    int fd = open(abs_path, O_RDONLY);
    assert(fd >= 0);
    uint8_t *buf = malloc(1024u * 1024u);
    assert(buf != NULL);
    ssize_t n = read(fd, buf, 1024u * 1024u);
    close(fd);
    assert(n > 100);
    size_t len = (size_t)n;
    assert(memcmp(buf + 4u, "ftyp", 4) == 0);
    assert(memmem(buf, len, "moov", 4) != NULL);
    assert(memmem(buf, len, expect_hevc ? "hvc1" : "avc1", 4) != NULL);
    assert(memmem(buf, len, "mett", 4) != NULL);
    assert((memmem(buf, len, "fLaC", 4) != NULL) == (expect_audio != 0));
    assert(memmem(buf, len, "moof", 4) != NULL);
    assert(memmem(buf, len, "mfra", 4) != NULL);
    free(buf);
}

static void test_pipeline_multi_fragment(int hevc, int has_audio, const miro_ego_split_ops_t *ops)
{
    char dir[] = "/tmp/miro_ego_e2e_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .force_missing_idr = 0,
        .force_decoder_capacity = 0,
        .force_bad_decode_result = 0,
        .emit_stdout_noise = 0,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = hevc,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = has_audio,
        .out_dir = dir,
        .output_file = "session.mp4",
        .split_ops = ops,
        .preview = {0},
    };

    frag_collector_t col = {0};
    miro_ego_pipeline_t *pipeline = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);

    uint8_t fake_jpeg[64];
    memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
    int16_t pcm_buf[1620 * 2];
    for (int s = 0; s < 1620 * 2; s += 1) {
        pcm_buf[s] = (int16_t)((s * 13) & 0x0fff);
    }

    unsigned long long sample_pos = 0ULL;
    for (int i = 0; i < 8; i += 1) {
        fake_jpeg[0] = (uint8_t)i;
        if (has_audio) {
            uint32_t dur = 1590u + (uint32_t)(i * 3u);
            char meta[96];
            snprintf(meta, sizeof(meta), "{\"seq\":%d,\"ticks\":%u}", i, dur);
            miro_ego_sync_bundle_t b = {
                .frame_seq = (uint64_t)i,
                .monotonic_ns = 1000000ULL + (uint64_t)i * 33333000ULL,
                .sample_number = sample_pos,
                .duration_ticks = dur,
                .pcm = (const uint8_t *)pcm_buf,
                .pcm_len = dur * 4u,
                .meta_json = (const uint8_t *)meta,
                .meta_len = (uint32_t)strlen(meta),
            };
            assert(miro_ego_pipeline_submit_bundle(pipeline, fake_jpeg, sizeof(fake_jpeg), &b, 500) == 0);
            sample_pos += dur;
        } else {
            assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
            sample_pos += 1600ULL;
        }
    }

    assert(miro_ego_pipeline_finish(pipeline) == 0);
    assert(!miro_ego_pipeline_failed(pipeline));
    /* CAP-02: Decoder output buffer return uses positive timeout (not 0). */
    assert(mock_hobot_last_decoder_output_queue_timeout_ms() > 0);
    /* Overlapped codec teardown: JPU + Left/Right VPU are already released inside finish(),
     * before pipeline_close() is called, and pipeline_close() never double-stops them. */
    assert(mock_hobot_codec_init_count() == 3ULL);
    assert(mock_hobot_codec_release_count() == 3ULL);

    miro_ego_pipeline_stats_t st;
    miro_ego_pipeline_stats(pipeline, &st);
    assert(st.offered == 8 && st.submitted == 8 && st.decoded == 8);
    assert(st.encoded[0] == 8 && st.encoded[1] == 8 && st.muxed_frames == 8);
    assert(st.fragments_written == 3 && st.total_ticks == sample_pos);
    /* Tail fragment + mfra share a single fdatasync: 2 full frags + 1 merged tail+mfra = 3! */
    assert(st.fdatasync_count == 3ULL);

    miro_ego_pipeline_close(pipeline);
    assert(mock_hobot_codec_release_count() == 3ULL);

    assert(col.frag_count == 3);
    assert(col.sealed_count == 1);
    assert(strcmp(col.sealed_path, "session.mp4") == 0);
    assert(col.sealed_frames == 8ULL && col.sealed_ticks == sample_pos);
    assert(col.sealed_moof_count == 3ULL && col.sealed_has_audio == has_audio);

    const unsigned long long expected_starts[3] = {0, 3, 6};
    const unsigned long long expected_ends[3] = {3, 6, 8};
    unsigned long long sum_frag_dur = 0ULL;
    for (int i = 0; i < 3; i += 1) {
        assert(col.frags[i].index == i);
        assert(col.frags[i].start_frame == expected_starts[i]);
        assert(col.frags[i].end_frame == expected_ends[i]);
        assert(col.frags[i].frag_bytes > 0ULL);
        sum_frag_dur += col.frags[i].duration_ticks;
    }
    assert(sum_frag_dur == sample_pos);

    char abs_mp4[512];
    snprintf(abs_mp4, sizeof(abs_mp4), "%s/session.mp4", dir);
    verify_file_sha256(abs_mp4, col.sealed_bytes, col.sealed_sha256);
    verify_file_boxes(abs_mp4, hevc, has_audio);

    cleanup_dir(dir);
}

static void test_pipeline_failure_modes(void)
{
    char dir[] = "/tmp/miro_ego_fail_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    /* NULL pipeline guards fail closed without crashing */
    miro_ego_pipeline_stats_t null_st;
    memset(&null_st, 0xff, sizeof(null_st));
    miro_ego_pipeline_stats(NULL, &null_st);
    assert(null_st.offered == 0 && null_st.submitted == 0);
    miro_ego_pipeline_stats(NULL, NULL);
    assert(miro_ego_pipeline_submit(NULL, (const unsigned char *)"x", 1, 10) == -1);
    assert(miro_ego_pipeline_failed(NULL) == 1);
    assert(strcmp(miro_ego_pipeline_error(NULL), "") == 0);

    /* Invalid configuration fails cleanly */
    miro_ego_pipeline_config_t bad_cfg = {
        .sbs_width = 3, /* not divisible by 4 */
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .out_dir = dir,
    };
    miro_ego_pipeline_t *pipeline = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&bad_cfg, NULL, NULL, NULL, &pipeline, err, sizeof(err)) == -1);
    assert(pipeline == NULL && strstr(err, "invalid_configuration") != NULL);

    /* Missing IDR fails closed with segment_missing_idr */
    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .force_missing_idr = 1,
        .force_decoder_capacity = 0,
        .force_bad_decode_result = 0,
        .emit_stdout_noise = 0,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .out_dir = dir,
        .output_file = "session.mp4",
    };
    frag_collector_t col = {0};
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    uint8_t fake_jpeg[32] = {1, 2, 3, 4};
    assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    assert(miro_ego_pipeline_finish(pipeline) == -1);
    assert(miro_ego_pipeline_failed(pipeline));
    assert(strstr(miro_ego_pipeline_error(pipeline), "segment_missing_idr") != NULL);
    assert(col.sealed_count == 0);
    miro_ego_pipeline_close(pipeline);

    cleanup_dir(dir);
}

static void extract_json_str(const char *line, const char *key, char *out, size_t out_len)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(line, pat);
    assert(p != NULL);
    p += strlen(pat);
    const char *end = strchr(p, '"');
    assert(end != NULL);
    size_t n = (size_t)(end - p);
    assert(n < out_len);
    memcpy(out, p, n);
    out[n] = '\0';
}

static unsigned long long extract_json_u64(const char *line, const char *key)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(line, pat);
    assert(p != NULL);
    p += strlen(pat);
    return strtoull(p, NULL, 10);
}

static void test_cli_shm_end_to_end(void)
{
    char dir[] = "/tmp/miro_ego_cli_shm_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    /* Inheritable FDs (no CLOEXEC) for child miro-ego-encoder-mock */
    int shm_fd = memfd_create("miro-ego-cli-shm", 0);
    int kick_fd = eventfd(0, EFD_NONBLOCK);
    int done_fd = eventfd(0, EFD_NONBLOCK);
    assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

    miro_ego_shm_ring_t producer;
    char err[128] = {0};
    assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                     8u, 16384u, err, sizeof(err)) == 0);

    int out_pipe[2];
    int err_pipe[2];
    assert(pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[1]);
        close(err_pipe[1]);

        char shm_s[16], kick_s[16], done_s[16];
        snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
        snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
        snprintf(done_s, sizeof(done_s), "%d", done_fd);

        execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
              "--out-dir", dir,
              "--output-file", "session.mp4",
              "--width", "64",
              "--height", "32",
              "--fps", "30",
              "--bitrate-kbps", "4096",
              "--intra-period", "3",
              "--fragment-frames", "3",
              "--timescale", "48000",
              "--audio-tracks", "1",
              "--shm-fd", shm_s,
              "--kick-fd", kick_s,
              "--done-fd", done_s,
              (char *)NULL);
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    FILE *out_fp = fdopen(out_pipe[0], "r");
    assert(out_fp != NULL);

    /* Wait for {"event":"ready"} */
    char line[2048];
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"ready\"") != NULL);

    /* Push 6 sync bundles through MEGO_SHM ring + EOF */
    uint8_t jpeg[128];
    uint8_t pcm[1600 * 4];
    memset(jpeg, 0xaa, sizeof(jpeg));
    memset(pcm, 0x11, sizeof(pcm));
    for (uint64_t seq = 0; seq < 6u; seq += 1) {
        jpeg[0] = (uint8_t)seq;
        const char *meta = "{\"seq\":0}";
        assert(miro_ego_shm_ring_push_bundle(
                   &producer, jpeg, sizeof(jpeg),
                   pcm, (uint32_t)sizeof(pcm),
                   (const uint8_t *)meta, (uint32_t)strlen(meta),
                   seq, seq * 33333000ULL, seq * 1600ULL, 1600u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    int fragments_seen = 0;
    int sealed_seen = 0;
    int done_seen = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        /* Vendor SDK stdout noise must NEVER leak into NDJSON pipe! */
        assert(strstr(line, "mock-hobot-sdk") == NULL);
        if (strstr(line, "\"event\":\"fragment\"") != NULL) {
            unsigned long long idx = extract_json_u64(line, "index");
            assert(idx == (unsigned long long)fragments_seen);
            fragments_seen += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char rel[256], sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "path", rel, sizeof(rel));
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            assert(strcmp(rel, "session.mp4") == 0);
            assert(extract_json_u64(line, "frames") == 6ULL);
            assert(extract_json_u64(line, "duration_ticks") == 9600ULL);
            assert(extract_json_u64(line, "moof_count") == 2ULL);
            char abs_mp4[512];
            snprintf(abs_mp4, sizeof(abs_mp4), "%s/session.mp4", dir);
            verify_file_sha256(abs_mp4, bytes, sha);
            sealed_seen += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "submitted") == 6ULL);
            assert(extract_json_u64(line, "decoded") == 6ULL);
            assert(extract_json_u64(line, "left_frames") == 6ULL);
            assert(extract_json_u64(line, "right_frames") == 6ULL);
            assert(extract_json_u64(line, "muxed_frames") == 6ULL);
            assert(extract_json_u64(line, "fragments_written") == 2ULL);
            done_seen += 1;
        }
    }
    fclose(out_fp);

    /* Confirm vendor library stdout noise was redirected to stderr */
    char err_buf[4096] = {0};
    ssize_t err_n = read(err_pipe[0], err_buf, sizeof(err_buf) - 1u);
    close(err_pipe[0]);
    assert(err_n > 0);
    assert(strstr(err_buf, "mock-hobot-sdk") != NULL);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(fragments_seen == 2);
    assert(sealed_seen == 1);
    assert(done_seen == 1);

    miro_ego_shm_ring_detach(&producer);
    close(shm_fd);
    close(kick_fd);
    close(done_fd);
    cleanup_dir(dir);
}

static void test_cli_stdin_fallback(void)
{
    char dir[] = "/tmp/miro_ego_cli_stdin_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    int in_pipe[2], out_pipe[2];
    assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);

        execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
              "--out-dir", dir,
              "--output-file", "session.mp4",
              "--stdin",
              "--width", "64",
              "--height", "32",
              "--fps", "30",
              "--intra-period", "3",
              "--fragment-frames", "3",
              (char *)NULL);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);

    /* Write 3 MGOF frames + 0-length EOS */
    uint8_t payload[32] = {0xfe};
    for (int i = 0; i < 3; i += 1) {
        uint32_t hdr[2] = {0x464f474du, (uint32_t)sizeof(payload)};
        assert(write(in_pipe[1], hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
        assert(write(in_pipe[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    }
    uint32_t eos[2] = {0x464f474du, 0u};
    assert(write(in_pipe[1], eos, sizeof(eos)) == (ssize_t)sizeof(eos));
    close(in_pipe[1]);

    FILE *out_fp = fdopen(out_pipe[0], "r");
    assert(out_fp != NULL);
    char line[2048];
    int ready_seen = 0, frag_seen = 0, sealed_seen = 0, done_seen = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"ready\"") != NULL) ready_seen += 1;
        else if (strstr(line, "\"event\":\"fragment\"") != NULL) frag_seen += 1;
        else if (strstr(line, "\"event\":\"sealed\"") != NULL) sealed_seen += 1;
        else if (strstr(line, "\"event\":\"done\"") != NULL) done_seen += 1;
    }
    fclose(out_fp);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(ready_seen == 1 && frag_seen == 1 && sealed_seen == 1 && done_seen == 1);

    cleanup_dir(dir);
}

static void test_pipeline_exact_boundary_and_zero_frame_lazy_open(void)
{
    char dir[] = "/tmp/miro_ego_lazy_exact_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .force_missing_idr = 0,
        .force_decoder_capacity = 0,
        .force_bad_decode_result = 0,
        .emit_stdout_noise = 0,
        .fail_empty_mux_stop = 1,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = 0,
        .out_dir = dir,
        .output_file = "session.mp4",
    };

    frag_collector_t col = {0};
    miro_ego_pipeline_t *pipeline = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);

    uint8_t fake_jpeg[64];
    memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
    for (int i = 0; i < 6; i += 1) {
        fake_jpeg[0] = (uint8_t)i;
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    assert(!miro_ego_pipeline_failed(pipeline));
    miro_ego_pipeline_stats_t exact_st;
    miro_ego_pipeline_stats(pipeline, &exact_st);
    assert(exact_st.fragments_written == 2ULL);
    /* Exact boundary: 2 full fragments synced by writer_thread + 1 mfra sync = 3. */
    assert(exact_st.fdatasync_count == 3ULL);
    miro_ego_pipeline_close(pipeline);

    assert(col.frag_count == 2 && col.sealed_count == 1);
    cleanup_dir(dir);

    /* Single-frame session: only tail fragment + mfra -> merged into ONE single fdatasync! */
    char one_dir[] = "/tmp/miro_ego_one_frame_XXXXXX";
    assert(mkdtemp(one_dir) != NULL);
    mock_hobot_reset(&mock);
    cfg.out_dir = one_dir;
    memset(&col, 0, sizeof(col));
    pipeline = NULL;
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    assert(!miro_ego_pipeline_failed(pipeline));
    miro_ego_pipeline_stats_t one_st;
    miro_ego_pipeline_stats(pipeline, &one_st);
    assert(one_st.muxed_frames == 1ULL && one_st.fragments_written == 1ULL);
    assert(one_st.fdatasync_count == 1ULL);
    miro_ego_pipeline_close(pipeline);
    assert(col.frag_count == 1 && col.sealed_count == 1);
    char one_mp4[512];
    snprintf(one_mp4, sizeof(one_mp4), "%s/session.mp4", one_dir);
    verify_file_sha256(one_mp4, col.sealed_bytes, col.sealed_sha256);
    verify_file_boxes(one_mp4, 0, 0);
    cleanup_dir(one_dir);

    /* Zero-frame session must finish cleanly without creating session.mp4. */
    char zero_dir[] = "/tmp/miro_ego_lazy_zero_XXXXXX";
    assert(mkdtemp(zero_dir) != NULL);
    mock_hobot_reset(&mock);
    cfg.out_dir = zero_dir;
    memset(&col, 0, sizeof(col));
    pipeline = NULL;
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    assert(!miro_ego_pipeline_failed(pipeline));
    miro_ego_pipeline_close(pipeline);
    assert(col.frag_count == 0 && col.sealed_count == 0);
    char orphan[512];
    snprintf(orphan, sizeof(orphan), "%s/session.mp4", zero_dir);
    assert(access(orphan, F_OK) != 0);
    cleanup_dir(zero_dir);
}

static void test_pipeline_vbr_config_and_transient_backpressure(void)
{
    for (int hevc = 0; hevc <= 1; hevc += 1) {
        char dir[] = "/tmp/miro_ego_vbr_bp_XXXXXX";
        assert(mkdtemp(dir) != NULL);

        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .transient_jpu_input_timeouts = 5,
            .transient_vpu_input_timeouts = 7,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 12288,
            .hevc = hevc,
            .rate_control = 1, /* VBR */
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 36,
            .intra_qp = 21,
            .initial_qp = 24,
            .vbv_ms = 2500,
            .fragment_frames = 3,
            .out_dir = dir,
            .output_file = "session.mp4",
        };

        frag_collector_t col = {0};
        miro_ego_pipeline_t *pipeline = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                      &pipeline, err, sizeof(err)) == 0);

        for (int eye = 0; eye < 2; eye += 1) {
            mc_video_codec_enc_params_t enc_p;
            mock_hobot_last_enc_params(eye, &enc_p);
            if (!hevc) {
                assert(enc_p.rc_params.mode == MC_AV_RC_MODE_H264VBR);
                const mc_rate_control_vbr_t *v = &enc_p.rc_params.h264_vbr_params;
                assert(v->frame_rate == 30u);
                assert(v->intra_period == 3u);
                assert(v->intra_qp == 21u);
                assert(v->qp_map_enable == 0);
            } else {
                assert(enc_p.rc_params.mode == MC_AV_RC_MODE_H265VBR);
                const mc_rate_control_vbr_t *v = &enc_p.rc_params.h265_vbr_params;
                assert(v->frame_rate == 30u);
                assert(v->intra_period == 3u);
                assert(v->intra_qp == 21u);
                assert(v->qp_map_enable == 0);
            }
        }

        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
        for (int i = 0; i < 6; i += 1) {
            fake_jpeg[0] = (uint8_t)i;
            assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 50) == 0);
        }
        assert(miro_ego_pipeline_finish(pipeline) == 0);
        assert(!miro_ego_pipeline_failed(pipeline));
        assert(mock_hobot_jpu_timeout_injections() == 5ULL);
        assert(mock_hobot_vpu_timeout_injections() == 7ULL);

        miro_ego_pipeline_stats_t st;
        miro_ego_pipeline_stats(pipeline, &st);
        assert(st.submitted == 6ULL && st.decoded == 6ULL);
        assert(st.encoded[0] == 6ULL && st.encoded[1] == 6ULL);
        assert(st.drop_decoder_input == 0ULL && st.drop_encoder_input == 0ULL);
        miro_ego_pipeline_close(pipeline);

        assert(col.frag_count == 2 && col.sealed_count == 1);
        char abs_mp4[512];
        snprintf(abs_mp4, sizeof(abs_mp4), "%s/session.mp4", dir);
        verify_file_sha256(abs_mp4, col.sealed_bytes, col.sealed_sha256);
        cleanup_dir(dir);
    }

    /* 2. Continuous stall exceeding input_stall_timeout_ms fails cleanly without hanging. */
    char stall_dir[] = "/tmp/miro_ego_stall_ceil_XXXXXX";
    assert(mkdtemp(stall_dir) != NULL);
    mock_hobot_config_t perm_mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .permanent_input_timeout = 1,
    };
    mock_hobot_reset(&perm_mock);

    miro_ego_pipeline_config_t stall_cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 1,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .out_dir = stall_dir,
        .output_file = "session.mp4",
        .input_stall_timeout_ms = 25,
    };
    miro_ego_pipeline_t *stall_pipe = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&stall_cfg, NULL, NULL, NULL, &stall_pipe, err, sizeof(err)) == 0);
    uint8_t fake_jpeg[32] = {0xff, 0xd8, 0xff, 0xd9};
    assert(miro_ego_pipeline_submit(stall_pipe, fake_jpeg, sizeof(fake_jpeg), 10) == -1);
    assert(miro_ego_pipeline_failed(stall_pipe));
    assert(strstr(miro_ego_pipeline_error(stall_pipe), "decoder_input_dequeue_failed") != NULL);
    miro_ego_pipeline_close(stall_pipe);
    cleanup_dir(stall_dir);

    /* 3. Non-transient output dequeue errors fail immediately without busy-spinning. */
    const int err_cases[2] = {0, 1};
    for (int i = 0; i < 2; i += 1) {
        char err_dir[] = "/tmp/miro_ego_deq_err_XXXXXX";
        assert(mkdtemp(err_dir) != NULL);
        mock_hobot_config_t err_mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .force_decoder_output_error = err_cases[i] == 0 ? -EIO : 0,
            .force_encoder_output_error = err_cases[i] == 1 ? -EIO : 0,
        };
        mock_hobot_reset(&err_mock);
        stall_cfg.out_dir = err_dir;
        stall_cfg.input_stall_timeout_ms = 500;
        miro_ego_pipeline_t *err_pipe = NULL;
        assert(miro_ego_pipeline_open(&stall_cfg, NULL, NULL, NULL, &err_pipe, err, sizeof(err)) == 0);
        (void)miro_ego_pipeline_submit(err_pipe, fake_jpeg, sizeof(fake_jpeg), 50);
        assert(miro_ego_pipeline_finish(err_pipe) == -1);
        assert(miro_ego_pipeline_failed(err_pipe));
        const char *expected = err_cases[i] == 0 ? "decoder_output_dequeue_failed"
                                                 : "encoder_output_dequeue_failed";
        assert(strstr(miro_ego_pipeline_error(err_pipe), expected) != NULL);
        miro_ego_pipeline_close(err_pipe);
        cleanup_dir(err_dir);
    }
}

static void assert_no_open_fds_under(pid_t pid, const char *dir_prefix)
{
    char fd_dir_path[128];
    snprintf(fd_dir_path, sizeof(fd_dir_path), "/proc/%d/fd", (int)pid);
    DIR *dir = opendir(fd_dir_path);
    assert(dir != NULL);
    const size_t prefix_len = strlen(dir_prefix);
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char link_path[512];
        char target[512];
        snprintf(link_path, sizeof(link_path), "%s/%s", fd_dir_path, ent->d_name);
        ssize_t n = readlink(link_path, target, sizeof(target) - 1u);
        if (n > 0) {
            target[n] = '\0';
            assert(strncmp(target, dir_prefix, prefix_len) != 0);
        }
    }
    closedir(dir);
}

static void test_warm_codecs_handoff_and_mismatch_reconfig(void)
{
    char dir1[] = "/tmp/miro_ego_warm1_XXXXXX";
    char dir2[] = "/tmp/miro_ego_warm2_XXXXXX";
    assert(mkdtemp(dir1) != NULL && mkdtemp(dir2) != NULL);

    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .emit_stdout_noise = 0,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t base_cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = 0,
        .out_dir = NULL, /* SafeSwap: warm codec creation requires no /data path */
        .output_file = "session.mp4",
    };

    miro_ego_warm_codecs_t *warm = NULL;
    char err[256] = {0};
    assert(miro_ego_warm_codecs_create(&base_cfg, &warm, err, sizeof(err)) == 0);
    assert(warm != NULL);
    assert(mock_hobot_codec_init_count() == 3ULL);
    assert(mock_hobot_codec_configure_count() == 3ULL);
    assert(mock_hobot_codec_start_count() == 0ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    assert(mock_hobot_codec_release_count() == 0ULL);

    /* Matching config adopts warm codecs with ZERO additional codec inits, and starts them now. */
    miro_ego_pipeline_config_t match_cfg = base_cfg;
    match_cfg.out_dir = dir1;
    match_cfg.audio_tracks = 1; /* audio change does NOT invalidate warm video codecs */
    frag_collector_t col = {0};
    miro_ego_pipeline_t *pipeline = NULL;
    int warm_hit = 0;
    assert(miro_ego_pipeline_open_with_warm(&match_cfg, &warm, &warm_hit,
                                            collect_fragment, collect_sealed, &col,
                                            &pipeline, err, sizeof(err)) == 0);
    assert(warm == NULL && warm_hit == 1);
    assert(mock_hobot_codec_init_count() == 3ULL);
    assert(mock_hobot_codec_start_count() == 3ULL);
    assert(mock_hobot_codec_started_active_count() == 3ULL);
    uint8_t fake_jpeg[64];
    memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
    for (int i = 0; i < 4; i += 1) {
        fake_jpeg[0] = (uint8_t)i;
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    assert(mock_hobot_codec_release_count() == 3ULL);
    assert(mock_hobot_codec_stop_count() == 3ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    miro_ego_pipeline_close(pipeline);
    assert(mock_hobot_codec_release_count() == 3ULL);
    assert(col.sealed_count == 1);

    /* Mismatched config (HEVC + bitrate change) destroys unstarted warm codecs via release-only
     * (NO stop/pause!) and initializes+starts fresh HEVC codecs. */
    assert(miro_ego_warm_codecs_create(&base_cfg, &warm, err, sizeof(err)) == 0);
    assert(mock_hobot_codec_init_count() == 6ULL);
    assert(mock_hobot_codec_start_count() == 3ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    miro_ego_pipeline_config_t hevc_cfg = base_cfg;
    hevc_cfg.out_dir = dir2;
    hevc_cfg.hevc = 1;
    hevc_cfg.bitrate_kbps = 8192;
    memset(&col, 0, sizeof(col));
    pipeline = NULL;
    warm_hit = 1;
    assert(miro_ego_pipeline_open_with_warm(&hevc_cfg, &warm, &warm_hit,
                                            collect_fragment, collect_sealed, &col,
                                            &pipeline, err, sizeof(err)) == 0);
    assert(warm == NULL && warm_hit == 0);
    assert(mock_hobot_codec_release_count() == 6ULL);
    assert(mock_hobot_codec_unstarted_release_count() == 3ULL);
    assert(mock_hobot_codec_stop_count() == 3ULL);
    assert(mock_hobot_codec_init_count() == 9ULL);
    assert(mock_hobot_codec_start_count() == 6ULL);
    assert(mock_hobot_codec_started_active_count() == 3ULL);
    for (int i = 0; i < 3; i += 1) {
        fake_jpeg[0] = (uint8_t)i;
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    miro_ego_pipeline_close(pipeline);
    assert(mock_hobot_codec_release_count() == 9ULL);
    assert(mock_hobot_codec_stop_count() == 6ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    assert(mock_hobot_invalid_transition_count() == 0ULL);
    assert(col.sealed_count == 1);
    char mp4_2[512];
    snprintf(mp4_2, sizeof(mp4_2), "%s/session.mp4", dir2);
    verify_file_sha256(mp4_2, col.sealed_bytes, col.sealed_sha256);
    verify_file_boxes(mp4_2, 1, 0);

    cleanup_dir(dir1);
    cleanup_dir(dir2);
}

static void write_ctrl_line(int fd, const char *line)
{
    size_t len = strlen(line);
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, line + off, len - off);
        assert(n > 0);
        off += (size_t)n;
    }
}

static void test_cli_persistent_multisession_param_change_and_abort(void)
{
    char root_dir[] = "/tmp/miro_ego_persist_XXXXXX";
    assert(mkdtemp(root_dir) != NULL);
    char dir1[512], dir2[512], dir3[512], dir4[512], dir5[512];
    snprintf(dir1, sizeof(dir1), "%s/s1", root_dir);
    snprintf(dir2, sizeof(dir2), "%s/s2", root_dir);
    snprintf(dir3, sizeof(dir3), "%s/s3", root_dir);
    snprintf(dir4, sizeof(dir4), "%s/s4", root_dir);
    snprintf(dir5, sizeof(dir5), "%s/s5", root_dir);

    int shm_fd = memfd_create("miro-ego-persist-shm", 0);
    int kick_fd = eventfd(0, EFD_NONBLOCK);
    int done_fd = eventfd(0, EFD_NONBLOCK);
    assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

    miro_ego_shm_ring_t producer;
    char err[128] = {0};
    assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                     8u, 16384u, err, sizeof(err)) == 0);

    int in_pipe[2], out_pipe[2], err_pipe[2];
    assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);

        char shm_s[16], kick_s[16], done_s[16];
        snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
        snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
        snprintf(done_s, sizeof(done_s), "%d", done_fd);

        execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
              "--persistent",
              "--width", "64",
              "--height", "32",
              "--fps", "30",
              "--bitrate-kbps", "4096",
              "--codec", "h264",
              "--rc-mode", "cbr",
              "--intra-period", "3",
              "--fragment-frames", "3",
              "--timescale", "48000",
              "--audio-tracks", "1",
              "--shm-fd", shm_s,
              "--kick-fd", kick_s,
              "--done-fd", done_s,
              (char *)NULL);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);

    FILE *out_fp = fdopen(out_pipe[0], "r");
    assert(out_fp != NULL);
    char line[2048];

    /* 0. Boot ready with ZERO handles under root_dir */
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"ready\"") != NULL);
    assert_no_open_fds_under(pid, root_dir);

    uint8_t jpeg[128];
    uint8_t pcm[1600 * 4];
    memset(jpeg, 0xaa, sizeof(jpeg));
    memset(pcm, 0x22, sizeof(pcm));

    /* 1. Session 1: matching default H.264 params -> warm_hit=true, 5 frames (1 full + 1 tail) */
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"audio_tracks\":1,\"fragment_frames\":3}\n",
             dir1);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    for (uint64_t seq = 0; seq < 5u; seq += 1u) {
        jpeg[0] = (uint8_t)seq;
        const char *meta = "{\"seq\":0}";
        assert(miro_ego_shm_ring_push_bundle(
                   &producer, jpeg, sizeof(jpeg),
                   pcm, (uint32_t)sizeof(pcm),
                   (const uint8_t *)meta, (uint32_t)strlen(meta),
                   seq, seq * 33333000ULL, seq * 1600ULL, 1600u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    int frags = 0, sealed = 0, done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        assert(strstr(line, "mock-hobot-sdk") == NULL);
        if (strstr(line, "\"event\":\"fragment\"") != NULL) {
            frags += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            assert(extract_json_u64(line, "frames") == 5ULL);
            char mp4[600];
            snprintf(mp4, sizeof(mp4), "%s/session.mp4", dir1);
            verify_file_sha256(mp4, bytes, sha);
            verify_file_boxes(mp4, 0, 1);
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "muxed_frames") == 5ULL);
            assert(extract_json_u64(line, "fragments_written") == 2ULL);
            assert(extract_json_u64(line, "fdatasync_count") == 2ULL);
            done += 1;
            break;
        }
    }
    assert(frags == 2 && sealed == 1 && done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 2. Session 2: immediate back-to-back start with matching video params (audio_tracks=0)
     *    waits for background re-warm -> warm_hit=true and clean IDR on frame 0! */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"audio_tracks\":0,\"fragment_frames\":3}\n",
             dir2);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    for (uint64_t seq = 0; seq < 4u; seq += 1u) {
        jpeg[0] = (uint8_t)(seq + 10u);
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    frags = sealed = done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"fragment\"") != NULL) {
            frags += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            assert(extract_json_u64(line, "frames") == 4ULL);
            char mp4[600];
            snprintf(mp4, sizeof(mp4), "%s/session.mp4", dir2);
            verify_file_sha256(mp4, bytes, sha);
            verify_file_boxes(mp4, 0, 0);
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "muxed_frames") == 4ULL);
            done += 1;
            break;
        }
    }
    assert(frags == 2 && sealed == 1 && done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 3. Session 3: param change (HEVC + VBR + bitrate 8192 + intra_period 6) -> warm_hit=false */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"codec\":\"hevc\",\"rc_mode\":\"vbr\",\"bitrate_kbps\":8192,"
             "\"intra_period\":6,\"fragment_frames\":6,\"audio_tracks\":0}\n",
             dir3);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":false") != NULL);

    for (uint64_t seq = 0; seq < 6u; seq += 1u) {
        jpeg[0] = (uint8_t)(seq + 20u);
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    frags = sealed = done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"fragment\"") != NULL) {
            frags += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            assert(extract_json_u64(line, "frames") == 6ULL);
            char mp4[600];
            snprintf(mp4, sizeof(mp4), "%s/session.mp4", dir3);
            verify_file_sha256(mp4, bytes, sha);
            verify_file_boxes(mp4, 1, 0);
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "muxed_frames") == 6ULL);
            done += 1;
            break;
        }
    }
    assert(frags == 1 && sealed == 1 && done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 4. Session 4: mid-session abort_session (matching HEVC -> warm_hit=true), no sealed event,
     *    zero /data FDs left open, worker stays alive and background re-warms! */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"codec\":\"hevc\",\"rc_mode\":\"vbr\",\"bitrate_kbps\":8192,"
             "\"intra_period\":6,\"fragment_frames\":6,\"audio_tracks\":0}\n",
             dir4);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    for (uint64_t seq = 0; seq < 2u; seq += 1u) {
        jpeg[0] = (uint8_t)(seq + 30u);
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    write_ctrl_line(in_pipe[1], "{\"cmd\":\"abort_session\"}\n");

    int saw_abort_err = 0;
    sealed = done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"error\"") != NULL &&
            strstr(line, "\"session_aborted\"") != NULL) {
            saw_abort_err += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            done += 1;
            break;
        }
    }
    assert(saw_abort_err == 1 && sealed == 0 && done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 5. Session 5: recovery after mid-session abort seals cleanly on the SAME persistent worker! */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"codec\":\"hevc\",\"rc_mode\":\"vbr\",\"bitrate_kbps\":8192,"
             "\"intra_period\":6,\"fragment_frames\":6,\"audio_tracks\":0}\n",
             dir5);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    for (uint64_t seq = 0; seq < 3u; seq += 1u) {
        jpeg[0] = (uint8_t)(seq + 40u);
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    frags = sealed = done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"fragment\"") != NULL) {
            frags += 1;
        } else if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            assert(extract_json_u64(line, "frames") == 3ULL);
            char mp4[600];
            snprintf(mp4, sizeof(mp4), "%s/session.mp4", dir5);
            verify_file_sha256(mp4, bytes, sha);
            verify_file_boxes(mp4, 1, 0);
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "muxed_frames") == 3ULL);
            done += 1;
            break;
        }
    }
    assert(frags == 1 && sealed == 1 && done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 6. Graceful shutdown -> exit 0, zero leaks under ASan/LSan */
    write_ctrl_line(in_pipe[1], "{\"cmd\":\"shutdown\"}\n");
    close(in_pipe[1]);
    fclose(out_fp);
    close(err_pipe[0]);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    miro_ego_shm_ring_detach(&producer);
    close(shm_fd);
    close(kick_fd);
    close(done_fd);
    cleanup_dir(root_dir);
}

static unsigned long long test_monotonic_ms(void)
{
    struct timespec ts = {0};
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)(ts.tv_nsec / 1000000L);
}

typedef struct {
    unsigned long long init;
    unsigned long long configure;
    unsigned long long start;
    unsigned long long started_active;
    unsigned long long stop;
    unsigned long long release;
    unsigned long long unstarted_release;
    unsigned long long active;
    unsigned long long peak;
    unsigned long long zero_frame_pause;
    unsigned long long invalid_transition;
} mock_stats_snapshot_t;

static void read_mock_stats_file(const char *path, mock_stats_snapshot_t *out)
{
    memset(out, 0, sizeof(*out));
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);
    int matched = fscanf(
        fp,
        "init=%llu configure=%llu start=%llu started_active=%llu stop=%llu "
        "release=%llu unstarted_release=%llu active=%llu peak=%llu "
        "zero_frame_pause=%llu invalid_transition=%llu",
        &out->init, &out->configure, &out->start, &out->started_active, &out->stop,
        &out->release, &out->unstarted_release, &out->active, &out->peak,
        &out->zero_frame_pause, &out->invalid_transition);
    fclose(fp);
    assert(matched == 11);
}

static void test_zero_frame_teardown_and_detached_codec_finish(void)
{
    char dir1[] = "/tmp/miro_ego_zframe1_XXXXXX";
    char dir2[] = "/tmp/miro_ego_zframe2_XXXXXX";
    assert(mkdtemp(dir1) != NULL && mkdtemp(dir2) != NULL);

    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .emit_stdout_noise = 0,
        .max_active_codecs = 3,
        .reject_zero_frame_pause = 1,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = 0,
        .out_dir = NULL,
        .output_file = "session.mp4",
    };

    /* 1. Idle 0-frame warm codec create -> destroy never starts, pauses, or stops codecs. */
    miro_ego_warm_codecs_t *warm = NULL;
    char err[256] = {0};
    assert(miro_ego_warm_codecs_create(&cfg, &warm, err, sizeof(err)) == 0);
    assert(mock_hobot_codec_active_count() == 3ULL);
    assert(mock_hobot_codec_peak_count() == 3ULL);
    assert(mock_hobot_codec_start_count() == 0ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    miro_ego_warm_codecs_destroy(warm);
    warm = NULL;
    assert(mock_hobot_codec_active_count() == 0ULL);
    assert(mock_hobot_codec_release_count() == 3ULL);
    assert(mock_hobot_codec_unstarted_release_count() == 3ULL);
    assert(mock_hobot_codec_stop_count() == 0ULL);
    assert(mock_hobot_codec_pause_count() == 0ULL);
    assert(mock_hobot_zero_frame_pause_count() == 0ULL);
    assert(mock_hobot_invalid_transition_count() == 0ULL);

    /* 2. 0-frame open_with_warm -> abort -> finish_detach_codecs -> close -> destroy. */
    assert(miro_ego_warm_codecs_create(&cfg, &warm, err, sizeof(err)) == 0);
    cfg.out_dir = dir1;
    miro_ego_pipeline_t *pipeline = NULL;
    int warm_hit = 0;
    assert(miro_ego_pipeline_open_with_warm(&cfg, &warm, &warm_hit,
                                            NULL, NULL, NULL,
                                            &pipeline, err, sizeof(err)) == 0);
    assert(warm == NULL && warm_hit == 1);
    miro_ego_pipeline_abort(pipeline, "abort_before_frame_0");
    miro_ego_warm_codecs_t *spent = NULL;
    assert(miro_ego_pipeline_finish_detach_codecs(pipeline, &spent) == -1);
    assert(spent != NULL);
    /* Codecs were detached, NOT synchronously stopped yet; zero FDs open under dir1. */
    assert(mock_hobot_codec_active_count() == 3ULL);
    assert(mock_hobot_codec_release_count() == 3ULL);
    assert_no_open_fds_under(getpid(), dir1);
    miro_ego_pipeline_close(pipeline);
    assert(mock_hobot_codec_active_count() == 3ULL);
    miro_ego_warm_codecs_destroy(spent);
    spent = NULL;
    assert(mock_hobot_codec_active_count() == 0ULL);
    assert(mock_hobot_codec_release_count() == 6ULL);
    assert(mock_hobot_zero_frame_pause_count() == 0ULL);

    /* 3. Active 3-frame session with finish_detach_codecs: sealed & 0 FDs before codec_stop. */
    cfg.out_dir = dir2;
    frag_collector_t col = {0};
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    uint8_t fake_jpeg[64];
    memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
    for (int i = 0; i < 3; i += 1) {
        fake_jpeg[0] = (uint8_t)i;
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish_detach_codecs(pipeline, &spent) == 0);
    assert(spent != NULL);
    assert(col.sealed_count == 1);
    assert_no_open_fds_under(getpid(), dir2);
    assert(mock_hobot_codec_active_count() == 3ULL);
    assert(mock_hobot_codec_release_count() == 6ULL);
    miro_ego_pipeline_close(pipeline);
    assert(mock_hobot_codec_active_count() == 3ULL);
    miro_ego_warm_codecs_destroy(spent);
    assert(mock_hobot_codec_active_count() == 0ULL);
    assert(mock_hobot_codec_release_count() == 9ULL);
    assert(mock_hobot_codec_peak_count() == 3ULL);
    assert(mock_hobot_zero_frame_pause_count() == 0ULL);

    cleanup_dir(dir1);
    cleanup_dir(dir2);
}

static void test_cli_persistent_deferred_teardown_zero_frame_and_1x_peak(void)
{
    char root_dir[] = "/tmp/miro_ego_persist_defer_XXXXXX";
    assert(mkdtemp(root_dir) != NULL);

    /* Sub-test A: idle boot -> immediate 0-frame shutdown */
    {
        char stats_idle[512];
        snprintf(stats_idle, sizeof(stats_idle), "%s/idle_stats.txt", root_dir);

        int shm_fd = memfd_create("miro-ego-idle-shm", 0);
        int kick_fd = eventfd(0, EFD_NONBLOCK);
        int done_fd = eventfd(0, EFD_NONBLOCK);
        assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

        miro_ego_shm_ring_t producer;
        char err[128] = {0};
        assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                         4u, 16384u, err, sizeof(err)) == 0);

        int in_pipe[2], out_pipe[2], err_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            close(err_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(in_pipe[0]);
            close(out_pipe[1]);
            close(err_pipe[1]);

            setenv("MIRO_EGO_MOCK_MAX_ACTIVE_CODECS", "3", 1);
            setenv("MIRO_EGO_MOCK_REJECT_ZERO_FRAME_PAUSE", "1", 1);
            setenv("MIRO_EGO_MOCK_STATS_PATH", stats_idle, 1);

            char shm_s[16], kick_s[16], done_s[16];
            snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
            snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
            snprintf(done_s, sizeof(done_s), "%d", done_fd);

            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--persistent",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--bitrate-kbps", "4096",
                  "--codec", "h264",
                  "--rc-mode", "cbr",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  "--shm-fd", shm_s,
                  "--kick-fd", kick_s,
                  "--done-fd", done_s,
                  (char *)NULL);
            _exit(127);
        }

        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);
        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[1024];
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"ready\"") != NULL);
        assert_no_open_fds_under(pid, root_dir);

        /* Warm standby at idle: all 3 codecs initialized+configured, ZERO started! */
        mock_stats_snapshot_t idle_st;
        read_mock_stats_file(stats_idle, &idle_st);
        assert(idle_st.init == 3ULL && idle_st.configure == 3ULL);
        assert(idle_st.start == 0ULL && idle_st.started_active == 0ULL);
        assert(idle_st.active == 3ULL && idle_st.invalid_transition == 0ULL);

        write_ctrl_line(in_pipe[1], "{\"cmd\":\"shutdown\"}\n");
        close(in_pipe[1]);
        fclose(out_fp);
        close(err_pipe[0]);

        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

        mock_stats_snapshot_t st;
        read_mock_stats_file(stats_idle, &st);
        assert(st.init == 3ULL && st.configure == 3ULL);
        assert(st.start == 0ULL && st.started_active == 0ULL && st.stop == 0ULL);
        assert(st.release == 3ULL && st.unstarted_release == 3ULL);
        assert(st.active == 0ULL && st.peak == 3ULL);
        assert(st.zero_frame_pause == 0ULL && st.invalid_transition == 0ULL);

        miro_ego_shm_ring_detach(&producer);
        close(shm_fd);
        close(kick_fd);
        close(done_fd);
    }

    /* Sub-test B: slow codec_stop (3 * 80ms = 240ms) + slow init (3 * 30ms = 90ms) verifies:
     *   (a) 0-frame start->abort and 0-frame start->shutdown clean teardown
     *   (b) `done` emitted BEFORE background codec_stop() + rewarm completes (< 200ms vs 330ms)
     *   (c) strict 1x peak codec instances (old destroyed BEFORE new created, max_active=3)
     *   (d) /proc/<pid>/fd has zero /data handles right at `done` */
    char dir1[512], dir2[512], dir3[512], dir4[512], stats_path[512];
    snprintf(dir1, sizeof(dir1), "%s/s1_zero_abort", root_dir);
    snprintf(dir2, sizeof(dir2), "%s/s2_deferred", root_dir);
    snprintf(dir3, sizeof(dir3), "%s/s3_hevc_back2back", root_dir);
    snprintf(dir4, sizeof(dir4), "%s/s4_zero_shutdown", root_dir);
    snprintf(stats_path, sizeof(stats_path), "%s/defer_stats.txt", root_dir);

    int shm_fd = memfd_create("miro-ego-defer-shm", 0);
    int kick_fd = eventfd(0, EFD_NONBLOCK);
    int done_fd = eventfd(0, EFD_NONBLOCK);
    assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

    miro_ego_shm_ring_t producer;
    char err[128] = {0};
    assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                     8u, 16384u, err, sizeof(err)) == 0);

    int in_pipe[2], out_pipe[2], err_pipe[2];
    assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(err_pipe[0]);
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);

        setenv("MIRO_EGO_MOCK_STOP_DELAY_MS", "80", 1);
        setenv("MIRO_EGO_MOCK_INIT_DELAY_MS", "30", 1);
        setenv("MIRO_EGO_MOCK_MAX_ACTIVE_CODECS", "3", 1);
        setenv("MIRO_EGO_MOCK_REJECT_ZERO_FRAME_PAUSE", "1", 1);
        setenv("MIRO_EGO_MOCK_STATS_PATH", stats_path, 1);

        char shm_s[16], kick_s[16], done_s[16];
        snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
        snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
        snprintf(done_s, sizeof(done_s), "%d", done_fd);

        execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
              "--persistent",
              "--width", "64",
              "--height", "32",
              "--fps", "30",
              "--bitrate-kbps", "4096",
              "--codec", "h264",
              "--rc-mode", "cbr",
              "--intra-period", "3",
              "--fragment-frames", "3",
              "--timescale", "48000",
              "--audio-tracks", "0",
              "--shm-fd", shm_s,
              "--kick-fd", kick_s,
              "--done-fd", done_s,
              (char *)NULL);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);

    FILE *out_fp = fdopen(out_pipe[0], "r");
    assert(out_fp != NULL);
    char line[2048];
    char cmd[1024];

    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"ready\"") != NULL);
    assert_no_open_fds_under(pid, root_dir);

    /* 1. 0-frame start_session -> immediate abort_session (simulates early abort or
     *    audio_tracks 1->0 re-acquire): done arrives before 240ms codec_stop completes! */
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"audio_tracks\":1,\"fragment_frames\":3}\n",
             dir1);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    unsigned long long t0 = test_monotonic_ms();
    write_ctrl_line(in_pipe[1], "{\"cmd\":\"abort_session\"}\n");
    int saw_err = 0, saw_done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"error\"") != NULL) {
            saw_err += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            saw_done += 1;
            break;
        }
    }
    unsigned long long abort_elapsed_ms = test_monotonic_ms() - t0;
    assert(saw_err == 1 && saw_done == 1);
    assert(abort_elapsed_ms < 200ULL);
    assert_no_open_fds_under(pid, root_dir);

    /* 2. Normal 3-frame session (audio_tracks=0 re-acquire): `done` MUST arrive BEFORE the
     *    3 * 80ms = 240ms codec_stop() teardown finishes, with zero /data FDs at `done`! */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"audio_tracks\":0,\"fragment_frames\":3}\n",
             dir2);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    uint8_t jpeg[128];
    memset(jpeg, 0xaa, sizeof(jpeg));
    for (uint64_t seq = 0; seq < 3u; seq += 1u) {
        jpeg[0] = (uint8_t)seq;
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    t0 = test_monotonic_ms();
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    int sealed = 0;
    saw_done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            char sha[MIRO_EGO_SHA256_HEX_LEN];
            extract_json_str(line, "sha256", sha, sizeof(sha));
            unsigned long long bytes = extract_json_u64(line, "bytes");
            char mp4[600];
            snprintf(mp4, sizeof(mp4), "%s/session.mp4", dir2);
            verify_file_sha256(mp4, bytes, sha);
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "muxed_frames") == 3ULL);
            saw_done += 1;
            break;
        }
    }
    unsigned long long stop_elapsed_ms = test_monotonic_ms() - t0;
    assert(sealed == 1 && saw_done == 1);
    assert(stop_elapsed_ms < 200ULL);
    assert_no_open_fds_under(pid, root_dir);

    /* 3. Immediately trigger a back-to-back HEVC session while Session 2's H.264 codecs are
     *    still tearing down in background: warm_pool cancels wasted H.264 create, finishes
     *    destroying old codecs FIRST (strict 1x peak <= 3), then creates HEVC codecs. */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"codec\":\"hevc\",\"bitrate_kbps\":8192,\"intra_period\":3,"
             "\"fragment_frames\":3,\"audio_tracks\":0}\n",
             dir3);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":false") != NULL);

    for (uint64_t seq = 0; seq < 3u; seq += 1u) {
        jpeg[0] = (uint8_t)(seq + 10u);
        assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                      seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);
    sealed = saw_done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            sealed += 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            saw_done += 1;
            break;
        }
    }
    assert(sealed == 1 && saw_done == 1);
    assert_no_open_fds_under(pid, root_dir);

    /* 4. 0-frame start_session -> immediate shutdown: clean exit 0, zero leaks, 1x peak. */
    assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
    snprintf(cmd, sizeof(cmd),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"codec\":\"hevc\",\"bitrate_kbps\":8192,\"intra_period\":3,"
             "\"fragment_frames\":3,\"audio_tracks\":0}\n",
             dir4);
    write_ctrl_line(in_pipe[1], cmd);
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    write_ctrl_line(in_pipe[1], "{\"cmd\":\"shutdown\"}\n");
    saw_done = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"done\"") != NULL) {
            saw_done += 1;
        }
    }
    assert(saw_done == 1);
    close(in_pipe[1]);
    fclose(out_fp);
    close(err_pipe[0]);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    mock_stats_snapshot_t st;
    read_mock_stats_file(stats_path, &st);
    assert(st.peak == 3ULL);
    assert(st.active == 0ULL);
    assert(st.started_active == 0ULL);
    assert(st.init == st.release);
    assert(st.init >= 12ULL);
    assert(st.start == st.stop);
    assert(st.zero_frame_pause == 0ULL);
    assert(st.invalid_transition == 0ULL);

    miro_ego_shm_ring_detach(&producer);
    close(shm_fd);
    close(kick_fd);
    close(done_fd);
    cleanup_dir(root_dir);
}

static void test_warm_standby_unstarted_lifecycle_and_partial_start_failure(void)
{
    char dir[] = "/tmp/miro_ego_partial_start_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    /* Inject hb_mm_mc_start() failure on 3rd call (right VPU encoder) after decoder + left VPU
     * already started: decoder & left must stop+release (0-frame, no pause), unstarted right must
     * release directly without stop/pause, and zero invalid transitions occur. */
    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .emit_stdout_noise = 0,
        .max_active_codecs = 3,
        .reject_zero_frame_pause = 1,
        .fail_start_on_call = 3,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 1,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = 0,
        .out_dir = NULL,
        .output_file = "session.mp4",
    };

    miro_ego_warm_codecs_t *warm = NULL;
    char err[256] = {0};
    assert(miro_ego_warm_codecs_create(&cfg, &warm, err, sizeof(err)) == 0);
    assert(warm != NULL);
    assert(miro_ego_warm_codecs_matches(warm, &cfg) == 1);
    assert(mock_hobot_codec_init_count() == 3ULL);
    assert(mock_hobot_codec_configure_count() == 3ULL);
    assert(mock_hobot_codec_start_count() == 0ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);

    cfg.out_dir = dir;
    miro_ego_pipeline_t *pipeline = NULL;
    int warm_hit = 1;
    assert(miro_ego_pipeline_open_with_warm(&cfg, &warm, &warm_hit,
                                            NULL, NULL, NULL,
                                            &pipeline, err, sizeof(err)) == -1);
    assert(pipeline == NULL);
    assert(warm == NULL);
    assert(warm_hit == 0);
    assert(strstr(err, "vpu_unavailable: right video encoder start failed") != NULL);
    assert(mock_hobot_codec_init_count() == 3ULL);
    assert(mock_hobot_codec_start_count() == 2ULL);
    assert(mock_hobot_codec_stop_count() == 2ULL);
    assert(mock_hobot_codec_pause_count() == 0ULL);
    assert(mock_hobot_codec_release_count() == 3ULL);
    assert(mock_hobot_codec_unstarted_release_count() == 1ULL);
    assert(mock_hobot_codec_active_count() == 0ULL);
    assert(mock_hobot_codec_started_active_count() == 0ULL);
    assert(mock_hobot_invalid_transition_count() == 0ULL);

    cleanup_dir(dir);
}

static void test_bitstream_buffer_right_sizing_and_oversized_frame_guard(void)
{
    struct {
        int sbs_width;
        int height;
        uint32_t expect_jpu_bs;
        uint32_t expect_vpu_bs;
    } cases[] = {
        {64, 32, 2u * 1024u * 1024u, 1u * 1024u * 1024u},
        {3840, 1080, 2u * 1024u * 1024u, 1u * 1024u * 1024u},
        {5120, 1440, 3686400u, 1843200u},
        {7680, 2160, 4u * 1024u * 1024u, 4149248u},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i += 1) {
        mock_hobot_config_t mock = {
            .sbs_width = cases[i].sbs_width,
            .height = cases[i].height,
            .intra_period = 30,
            .emit_stdout_noise = 0,
            .max_active_codecs = 3,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = cases[i].sbs_width,
            .height = cases[i].height,
            .fps = 30,
            .bitrate_kbps = 8192,
            .hevc = 1,
            .rate_control = 0,
            .intra_period = 30,
            .min_qp = 20,
            .max_qp = 51,
            .intra_qp = 22,
            .initial_qp = 24,
            .vbv_ms = 3000,
            .out_dir = NULL,
        };
        miro_ego_warm_codecs_t *warm = NULL;
        char err[256] = {0};
        assert(miro_ego_warm_codecs_create(&cfg, &warm, err, sizeof(err)) == 0);
        assert(mock_hobot_codec_start_count() == 0ULL);

        mc_video_codec_dec_params_t dec_p;
        mock_hobot_last_dec_params(&dec_p);
        assert(dec_p.bitstream_buf_size == cases[i].expect_jpu_bs);
        assert((dec_p.bitstream_buf_size & 0xfffu) == 0u);

        for (int eye = 0; eye < 2; eye += 1) {
            mc_video_codec_enc_params_t enc_p;
            mock_hobot_last_enc_params(eye, &enc_p);
            assert(enc_p.bitstream_buf_size == cases[i].expect_vpu_bs);
            assert((enc_p.bitstream_buf_size & 0xfffu) == 0u);
        }

        miro_ego_warm_codecs_destroy(warm);
        assert(mock_hobot_codec_unstarted_release_count() == 3ULL);
        assert(mock_hobot_invalid_transition_count() == 0ULL);
    }

    /* High-bitrate / low-fps CBR and low-QP FixQP scale VPU bitstream buffer above 1 MiB. */
    {
        mock_hobot_config_t mock_hi = {
            .sbs_width = 3840,
            .height = 1080,
            .intra_period = 10,
            .emit_stdout_noise = 0,
            .max_active_codecs = 3,
        };
        mock_hobot_reset(&mock_hi);
        miro_ego_pipeline_config_t cfg_hi = {
            .sbs_width = 3840,
            .height = 1080,
            .fps = 10,
            .bitrate_kbps = 100000,
            .hevc = 1,
            .rate_control = 0,
            .intra_period = 10,
            .min_qp = 16,
            .max_qp = 51,
            .intra_qp = 20,
            .initial_qp = 22,
            .vbv_ms = 3000,
            .out_dir = NULL,
        };
        miro_ego_warm_codecs_t *warm_hi = NULL;
        char err_hi[256] = {0};
        assert(miro_ego_warm_codecs_create(&cfg_hi, &warm_hi, err_hi, sizeof(err_hi)) == 0);
        mc_video_codec_enc_params_t enc_hi;
        mock_hobot_last_enc_params(0, &enc_hi);
        assert(enc_hi.bitstream_buf_size >= 7u * 1024u * 1024u);
        assert(enc_hi.bitstream_buf_size <= 8u * 1024u * 1024u);
        miro_ego_warm_codecs_destroy(warm_hi);

        mock_hobot_reset(&mock_hi);
        miro_ego_pipeline_config_t cfg_fixqp = cfg_hi;
        cfg_fixqp.fps = 30;
        cfg_fixqp.bitrate_kbps = 8192;
        cfg_fixqp.rate_control = 2;
        cfg_fixqp.intra_qp = 18;
        miro_ego_warm_codecs_t *warm_fixqp = NULL;
        assert(miro_ego_warm_codecs_create(&cfg_fixqp, &warm_fixqp, err_hi, sizeof(err_hi)) == 0);
        mc_video_codec_enc_params_t enc_fixqp;
        mock_hobot_last_enc_params(0, &enc_fixqp);
        assert(enc_fixqp.bitstream_buf_size >= 2u * 1024u * 1024u);
        miro_ego_warm_codecs_destroy(warm_fixqp);
    }

    /* Oversized MJPEG frame (> configured 2 MiB JPU bitstream buffer) fails cleanly without overflow. */
    char dir[] = "/tmp/miro_ego_oversize_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .emit_stdout_noise = 0,
    };
    mock_hobot_reset(&mock);

    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 1,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 20,
        .max_qp = 51,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 3000,
        .fragment_frames = 3,
        .out_dir = dir,
        .output_file = "session.mp4",
    };
    miro_ego_pipeline_t *pipeline = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&cfg, NULL, NULL, NULL, &pipeline, err, sizeof(err)) == 0);

    const size_t huge_len = (2u * 1024u * 1024u) + 1u;
    uint8_t *huge_jpeg = calloc(1, huge_len);
    assert(huge_jpeg != NULL);
    huge_jpeg[0] = 0xffu;
    huge_jpeg[1] = 0xd8u;
    assert(miro_ego_pipeline_submit(pipeline, huge_jpeg, huge_len, 200) == -1);
    assert(miro_ego_pipeline_failed(pipeline));
    assert(strstr(miro_ego_pipeline_error(pipeline), "decoder_input_capacity") != NULL);
    miro_ego_pipeline_stats_t st;
    miro_ego_pipeline_stats(pipeline, &st);
    assert(st.drop_decoder_input == 1ULL && st.submitted == 0ULL);
    assert(miro_ego_pipeline_finish(pipeline) == -1);
    miro_ego_pipeline_close(pipeline);
    free(huge_jpeg);

    /* Smaller SDK-reported buffer capacity (force_decoder_capacity=64) also fails cleanly. */
    mock.force_decoder_capacity = 64;
    mock_hobot_reset(&mock);
    pipeline = NULL;
    assert(miro_ego_pipeline_open(&cfg, NULL, NULL, NULL, &pipeline, err, sizeof(err)) == 0);
    uint8_t medium_jpeg[128];
    memset(medium_jpeg, 0xab, sizeof(medium_jpeg));
    assert(miro_ego_pipeline_submit(pipeline, medium_jpeg, sizeof(medium_jpeg), 200) == -1);
    assert(miro_ego_pipeline_failed(pipeline));
    assert(strstr(miro_ego_pipeline_error(pipeline), "decoder_input_capacity: bytes=128 capacity=64") != NULL);
    miro_ego_pipeline_stats(pipeline, &st);
    assert(st.drop_decoder_input == 1ULL && st.submitted == 0ULL);
    assert(miro_ego_pipeline_finish(pipeline) == -1);
    miro_ego_pipeline_close(pipeline);

    cleanup_dir(dir);
}

static void test_sync_dir_option_pipeline_and_cli(void)
{
    char root[] = "/tmp/miro_ego_syncdir_XXXXXX";
    assert(mkdtemp(root) != NULL);

    char real_dir[512];
    char link_dir[512];
    snprintf(real_dir, sizeof(real_dir), "%s/real", root);
    snprintf(link_dir, sizeof(link_dir), "%s/link", root);
    assert(mkdir(real_dir, 0750) == 0);
    assert(symlink(real_dir, link_dir) == 0);

    mock_hobot_config_t mock = {
        .sbs_width = 64,
        .height = 32,
        .intra_period = 3,
        .emit_stdout_noise = 0,
    };
    uint8_t fake_jpeg[64];
    memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));

    /* 1. Default (skip_dir_sync == 0) calls durable_sync_dir(out_dir):
     *    - real_dir succeeds with dir_sync_count == 1 and fdatasync_count >= 1
     *    - symlink link_dir fails with ELOOP ("sync directory") proving dir sync ran! */
    mock_hobot_reset(&mock);
    miro_ego_pipeline_config_t cfg = {
        .sbs_width = 64,
        .height = 32,
        .fps = 30,
        .bitrate_kbps = 4096,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 3,
        .min_qp = 18,
        .max_qp = 40,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 2000,
        .fragment_frames = 3,
        .timescale = 48000,
        .audio_tracks = 0,
        .out_dir = real_dir,
        .output_file = "default.mp4",
    };
    frag_collector_t col = {0};
    miro_ego_pipeline_t *pipeline = NULL;
    char err[256] = {0};
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    for (int i = 0; i < 3; i += 1) {
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    miro_ego_pipeline_stats_t st;
    miro_ego_pipeline_stats(pipeline, &st);
    assert(st.fdatasync_count >= 1ULL && st.dir_sync_count == 1ULL);
    miro_ego_pipeline_close(pipeline);
    assert(col.sealed_count == 1);

    mock_hobot_reset(&mock);
    cfg.out_dir = link_dir;
    cfg.output_file = "eloop.mp4";
    memset(&col, 0, sizeof(col));
    pipeline = NULL;
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    for (int i = 0; i < 3; i += 1) {
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == -1);
    assert(strstr(miro_ego_pipeline_error(pipeline), "sync directory") != NULL);
    miro_ego_pipeline_close(pipeline);

    /* 2. skip_dir_sync == 1 skips durable_sync_dir(link_dir) (no ELOOP!) while STILL
     *    fdatasyncing session.mp4 data+size and sealing SHA-256 cleanly! */
    mock_hobot_reset(&mock);
    cfg.out_dir = link_dir;
    cfg.output_file = "nodirsync.mp4";
    cfg.skip_dir_sync = 1;
    memset(&col, 0, sizeof(col));
    pipeline = NULL;
    assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                  &pipeline, err, sizeof(err)) == 0);
    for (int i = 0; i < 3; i += 1) {
        assert(miro_ego_pipeline_submit(pipeline, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
    }
    assert(miro_ego_pipeline_finish(pipeline) == 0);
    miro_ego_pipeline_stats(pipeline, &st);
    assert(st.fdatasync_count >= 1ULL && st.dir_sync_count == 0ULL);
    miro_ego_pipeline_close(pipeline);
    assert(col.sealed_count == 1);
    char abs_mp4[600];
    snprintf(abs_mp4, sizeof(abs_mp4), "%s/nodirsync.mp4", real_dir);
    verify_file_sha256(abs_mp4, col.sealed_bytes, col.sealed_sha256);

    /* 3. CLI one-shot --no-dir-sync against symlink out_dir succeeds with dir_sync_count == 0. */
    {
        int in_pipe[2], out_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            close(in_pipe[0]);
            close(out_pipe[1]);
            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--out-dir", link_dir,
                  "--output-file", "cli_nodirsync.mp4",
                  "--stdin",
                  "--no-dir-sync",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  (char *)NULL);
            _exit(127);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);
        uint8_t payload[32] = {0xfe};
        for (int i = 0; i < 3; i += 1) {
            uint32_t hdr[2] = {0x464f474du, (uint32_t)sizeof(payload)};
            assert(write(in_pipe[1], hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
            assert(write(in_pipe[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
        }
        uint32_t eos[2] = {0x464f474du, 0u};
        assert(write(in_pipe[1], eos, sizeof(eos)) == (ssize_t)sizeof(eos));
        close(in_pipe[1]);

        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[2048];
        int sealed_seen = 0, done_seen = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                sealed_seen += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "fdatasync_count") >= 1ULL);
                assert(extract_json_u64(line, "dir_sync_count") == 0ULL);
                done_seen += 1;
            }
        }
        fclose(out_fp);
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(sealed_seen == 1 && done_seen == 1);
    }

    /* 4. CLI persistent start_session "sync_dir": false / omitted (default true) / invalid type. */
    {
        int shm_fd = memfd_create("miro-ego-syncdir-shm", 0);
        int kick_fd = eventfd(0, EFD_NONBLOCK);
        int done_fd = eventfd(0, EFD_NONBLOCK);
        assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

        miro_ego_shm_ring_t producer;
        char shm_err[128] = {0};
        assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                         4u, 16384u, shm_err, sizeof(shm_err)) == 0);

        int in_pipe[2], out_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            close(in_pipe[0]);
            close(out_pipe[1]);
            char shm_s[16], kick_s[16], done_s[16];
            snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
            snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
            snprintf(done_s, sizeof(done_s), "%d", done_fd);
            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--persistent",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--bitrate-kbps", "4096",
                  "--codec", "h264",
                  "--rc-mode", "cbr",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  "--shm-fd", shm_s,
                  "--kick-fd", kick_s,
                  "--done-fd", done_s,
                  (char *)NULL);
            _exit(127);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);
        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[2048];
        char cmd[1024];
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"ready\"") != NULL);

        /* Session A: "sync_dir": false against symlink dir -> succeeds, warm_hit=true, dir_sync_count=0 */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"p_nosync.mp4\","
                 "\"fragment_frames\":3,\"sync_dir\":false}\n",
                 link_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
        assert(strstr(line, "\"warm_hit\":true") != NULL);
        for (uint64_t seq = 0; seq < 3u; seq += 1u) {
            assert(miro_ego_shm_ring_push(&producer, fake_jpeg, sizeof(fake_jpeg),
                                          seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
        }
        assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);
        int saw_sealed = 0, saw_done = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                saw_sealed += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "fdatasync_count") >= 1ULL);
                assert(extract_json_u64(line, "dir_sync_count") == 0ULL);
                saw_done += 1;
                break;
            }
        }
        assert(saw_sealed == 1 && saw_done == 1);

        /* Session B: omitted sync_dir defaults to true -> warm_hit=true, dir_sync_count=1 */
        assert(miro_ego_shm_ring_reset(&producer) == MIRO_EGO_SHM_OK);
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"p_default.mp4\","
                 "\"fragment_frames\":3}\n",
                 real_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
        assert(strstr(line, "\"warm_hit\":true") != NULL);
        for (uint64_t seq = 0; seq < 3u; seq += 1u) {
            assert(miro_ego_shm_ring_push(&producer, fake_jpeg, sizeof(fake_jpeg),
                                          seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
        }
        assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);
        saw_sealed = saw_done = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                saw_sealed += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "fdatasync_count") >= 1ULL);
                assert(extract_json_u64(line, "dir_sync_count") == 1ULL);
                saw_done += 1;
                break;
            }
        }
        assert(saw_sealed == 1 && saw_done == 1);

        /* Session C: invalid non-boolean sync_dir value is rejected cleanly without killing worker */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"sync_dir\":\"no\"}\n",
                 real_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"error\"") != NULL);
        assert(strstr(line, "\"invalid_configuration\"") != NULL);
        assert(strstr(line, "invalid sync_dir value") != NULL);

        write_ctrl_line(in_pipe[1], "{\"cmd\":\"shutdown\"}\n");
        close(in_pipe[1]);
        fclose(out_fp);
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        miro_ego_shm_ring_detach(&producer);
        close(shm_fd);
        close(kick_fd);
        close(done_fd);
    }

    cleanup_dir(root);
}

static void test_audit_regressions_cap02_cap03_cap05_cap09_cap13_cap16(void)
{
    char root[] = "/tmp/miro_ego_audit_cap_XXXXXX";
    assert(mkdtemp(root) != NULL);

    /* CAP-02: decoder hb_mm_mc_queue_output_buffer failure fails pipeline closed */
    {
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .emit_stdout_noise = 0,
            .force_decoder_output_queue_error = -EAGAIN,
        };
        mock_hobot_reset(&mock);
        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 4096,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 22,
            .initial_qp = 24,
            .vbv_ms = 2000,
            .fragment_frames = 3,
            .out_dir = root,
            .output_file = "cap02.mp4",
        };
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, NULL, NULL, NULL, &p, err, sizeof(err)) == 0);
        uint8_t fake_jpeg[32] = {0xff, 0xd8, 0xff, 0xd9};
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 200) == 0);
        assert(miro_ego_pipeline_finish(p) == -1);
        assert(miro_ego_pipeline_failed(p));
        assert(strstr(miro_ego_pipeline_error(p), "decoder_output_queue_failed") != NULL);
        assert(mock_hobot_last_decoder_output_queue_timeout_ms() > 0);
        miro_ego_pipeline_close(p);
    }

    /* CAP-03 & CAP-05: pipeline open rejects empty out_dir, path traversal output_file,
     * and audio_tracks=1 with timescale != 48000 */
    {
        miro_ego_pipeline_config_t base = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 4096,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 22,
            .initial_qp = 24,
            .vbv_ms = 2000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = root,
            .output_file = "session.mp4",
        };
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};

        miro_ego_pipeline_config_t bad = base;
        bad.out_dir = "";
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);

        bad = base;
        bad.output_file = "/tmp/escape.mp4";
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);

        bad = base;
        bad.output_file = "../escape.mp4";
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);

        bad = base;
        bad.output_file = "sub/escape.mp4";
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);

        bad = base;
        bad.audio_tracks = 1;
        bad.timescale = 90000;
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);

        bad = base;
        bad.fdatasync_every_fragments = 61;
        assert(miro_ego_pipeline_open(&bad, NULL, NULL, NULL, &p, err, sizeof(err)) == -1);
    }

    /* CAP-03: One-shot CLI rejects empty --out-dir "" and traversal --output-file with exit 2 */
    for (int tc = 0; tc < 2; tc += 1) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            if (tc == 0) {
                execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                      "--out-dir", "", "--stdin", (char *)NULL);
            } else {
                execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                      "--out-dir", root, "--output-file", "../escape.mp4", "--stdin",
                      (char *)NULL);
            }
            _exit(127);
        }
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 2);
    }

    /* CAP-16: Configurable fdatasync_every_fragments=3 across 14 frames (4 full frags + 1 tail)
     * syncs at frag index 2 + mandatory seal sync = 2 fdatasyncs total, with valid SHA-256! */
    {
        char cap16_dir[512];
        snprintf(cap16_dir, sizeof(cap16_dir), "%s/cap16", root);
        assert(mkdir(cap16_dir, 0750) == 0);
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .emit_stdout_noise = 0,
        };
        mock_hobot_reset(&mock);
        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 4096,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 22,
            .initial_qp = 24,
            .vbv_ms = 2000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = cap16_dir,
            .output_file = "cadence.mp4",
            .fdatasync_every_fragments = 3,
        };
        frag_collector_t col = {0};
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                      &p, err, sizeof(err)) == 0);
        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
        for (int i = 0; i < 14; i += 1) {
            fake_jpeg[0] = (uint8_t)i;
            assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
        }
        assert(miro_ego_pipeline_finish(p) == 0);
        miro_ego_pipeline_stats_t st;
        miro_ego_pipeline_stats(p, &st);
        assert(st.muxed_frames == 14ULL && st.fragments_written == 5ULL);
        assert(st.fdatasync_count == 2ULL);
        miro_ego_pipeline_close(p);
        assert(col.frag_count == 5 && col.sealed_count == 1);
        char mp4_path[600];
        snprintf(mp4_path, sizeof(mp4_path), "%s/cadence.mp4", cap16_dir);
        verify_file_sha256(mp4_path, col.sealed_bytes, col.sealed_sha256);
        verify_file_boxes(mp4_path, 0, 0);
    }

    /* CAP-03, CAP-05, CAP-09, CAP-13, CAP-16 persistent CLI E2E:
     * - Rejects traversal output_file, non-48kHz audio_tracks, and out-of-range fdatasync cadence.
     * - Unterminated >64 KiB control line mid-session does NOT block frame consumption or EOF!
     * - Idle ppoll wakes promptly on SIGTERM and exits 0 cleanly! */
    {
        char persist_dir[512];
        snprintf(persist_dir, sizeof(persist_dir), "%s/persist_cap", root);
        assert(mkdir(persist_dir, 0750) == 0);

        int shm_fd = memfd_create("miro-ego-cap09-shm", 0);
        int kick_fd = eventfd(0, EFD_NONBLOCK);
        int done_fd = eventfd(0, EFD_NONBLOCK);
        assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

        miro_ego_shm_ring_t producer;
        char shm_err[128] = {0};
        assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                         8u, 16384u, shm_err, sizeof(shm_err)) == 0);

        int in_pipe[2], out_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            close(in_pipe[0]);
            close(out_pipe[1]);
            char shm_s[16], kick_s[16], done_s[16];
            snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
            snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
            snprintf(done_s, sizeof(done_s), "%d", done_fd);
            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--persistent",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--bitrate-kbps", "4096",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  "--shm-fd", shm_s,
                  "--kick-fd", kick_s,
                  "--done-fd", done_s,
                  (char *)NULL);
            _exit(127);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);
        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[2048];
        char cmd[1024];
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"ready\"") != NULL);

        /* Reject traversal output_file */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"../evil.mp4\"}\n",
                 persist_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"invalid_configuration\"") != NULL);
        assert(strstr(line, "invalid output_file value") != NULL);

        /* Reject audio_tracks=1 with non-48kHz timescale */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"audio_tracks\":1,\"timescale\":90000}\n",
                 persist_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"invalid_configuration\"") != NULL);
        assert(strstr(line, "audio_tracks requires timescale 48000") != NULL);

        /* Reject out-of-range fdatasync_every_fragments */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"fdatasync_every_fragments\":61}\n",
                 persist_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"invalid_configuration\"") != NULL);
        assert(strstr(line, "invalid fdatasync_every_fragments value") != NULL);

        /* Start valid session with fdatasync_every_fragments=2 */
        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"cap09.mp4\","
                 "\"fragment_frames\":3,\"fdatasync_every_fragments\":2}\n",
                 persist_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"session_ready\"") != NULL);

        /* CAP-09: Flood >64 KiB (70 KiB) on stdin WITHOUT a newline mid-session; encoder must
         * NOT block in ctrl_reader_read_line and must still consume frames and seal cleanly! */
        size_t flood_len = 70u * 1024u;
        char *flood = malloc(flood_len);
        assert(flood != NULL);
        memset(flood, 'A', flood_len);
        /* Set pipe write end non-blocking so we can fill pipe buffer without deadlocking
         * if OS pipe capacity is 64 KiB, pushing frames concurrently. */
        int fl = fcntl(in_pipe[1], F_GETFL, 0);
        assert(fl >= 0 && fcntl(in_pipe[1], F_SETFL, fl | O_NONBLOCK) == 0);
        size_t flood_off = 0u;
        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
        for (uint64_t seq = 0; seq < 6u; seq += 1u) {
            while (flood_off < flood_len) {
                ssize_t wn = write(in_pipe[1], flood + flood_off, flood_len - flood_off);
                if (wn > 0) {
                    flood_off += (size_t)wn;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else {
                    assert(0);
                }
            }
            fake_jpeg[0] = (uint8_t)seq;
            assert(miro_ego_shm_ring_push(&producer, fake_jpeg, sizeof(fake_jpeg),
                                          seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
        }
        assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

        int saw_sealed = 0, saw_done = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                saw_sealed += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "muxed_frames") == 6ULL);
                /* 2 full frags with cadence=2 -> 1 writer fdatasync + 1 seal fdatasync = 2 */
                assert(extract_json_u64(line, "fdatasync_count") == 2ULL);
                saw_done += 1;
                break;
            }
        }
        assert(saw_sealed == 1 && saw_done == 1);
        /* Finish flushing any remainder of the overlong line + newline while idle, verifying
         * the encoder reports invalid_configuration and stays alive for SIGTERM test! */
        assert(fcntl(in_pipe[1], F_SETFL, fl) == 0);
        while (flood_off < flood_len) {
            ssize_t wn = write(in_pipe[1], flood + flood_off, flood_len - flood_off);
            assert(wn > 0);
            flood_off += (size_t)wn;
        }
        free(flood);
        write_ctrl_line(in_pipe[1], "\n");
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "control command line too long") != NULL);

        /* CAP-13: Send SIGTERM while parked in infinite-timeout idle ppoll; must exit 0 promptly. */
        unsigned long long t0 = test_monotonic_ms();
        assert(kill(pid, SIGTERM) == 0);
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        unsigned long long term_ms = test_monotonic_ms() - t0;
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(term_ms < 500ULL);

        close(in_pipe[1]);
        fclose(out_fp);
        miro_ego_shm_ring_detach(&producer);
        close(shm_fd);
        close(kick_fd);
        close(done_fd);
    }

    cleanup_dir(root);
}

typedef struct {
    miro_ego_pipeline_t *pipeline;
    int fired;
} r2_cap02_hook_ctx_t;

static void r2_cap02_mid_submit_stop_hook(void *user)
{
    r2_cap02_hook_ctx_t *ctx = (r2_cap02_hook_ctx_t *)user;
    ctx->fired += 1;
    /* Simulate SIGTERM arriving right after dequeue_input_with_retry() returns
     * and BEFORE submit_bundle() increments `submitted` and queues into JPU.
     * Sleep 60 ms (> DECODER_OUTPUT_TIMEOUT_MS = 35 ms) so split_thread_main
     * wakes up while decoded == submitted == 2 and checks `pipeline->stopping`. */
    miro_ego_pipeline_request_stop(ctx->pipeline);
    struct timespec req = { .tv_sec = 0, .tv_nsec = 60L * 1000000L };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

typedef struct {
    miro_ego_pipeline_t *pipeline;
} r2_cap02_stopper_arg_t;

static void *r2_cap02_delayed_request_stop_thread(void *arg)
{
    r2_cap02_stopper_arg_t *a = (r2_cap02_stopper_arg_t *)arg;
    struct timespec req = { .tv_sec = 0, .tv_nsec = 40L * 1000000L };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
    miro_ego_pipeline_request_stop(a->pipeline);
    return NULL;
}

static void test_r2_cap02_request_stop_mid_submit_preserves_last_frame(void)
{
    char dir[] = "/tmp/miro_ego_r2_cap02_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    /* Case 1: SIGTERM/request_stop arrives inside submit_bundle() between
     * dequeue_input_with_retry() returning and `submitted` being incremented.
     * split_thread_main must NOT exit early; frame #3 must decode and seal! */
    {
        r2_cap02_hook_ctx_t hook_ctx = { .pipeline = NULL, .fired = 0 };
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .on_decoder_dequeue_input_call = 3,
            .on_decoder_dequeue_input = r2_cap02_mid_submit_stop_hook,
            .on_decoder_dequeue_input_user = &hook_ctx,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 2000,
            .hevc = 0,
            .rate_control = 0,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 28,
            .initial_qp = 28,
            .vbv_ms = 1000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = dir,
            .output_file = "mid_submit.mp4",
            .skip_dir_sync = 1,
        };
        frag_collector_t col;
        memset(&col, 0, sizeof(col));
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed,
                                      &col, &p, err, sizeof(err)) == 0);
        hook_ctx.pipeline = p;

        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xab, sizeof(fake_jpeg));
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
        /* Wait briefly so frames 1 & 2 decode (decoded == submitted == 2) before frame 3! */
        for (int i = 0; i < 100; i += 1) {
            miro_ego_pipeline_stats_t s;
            miro_ego_pipeline_stats(p, &s);
            if (s.decoded >= 2ULL) {
                break;
            }
            struct timespec req = { .tv_sec = 0, .tv_nsec = 5L * 1000000L };
            nanosleep(&req, NULL);
        }
        /* Frame 3 triggers request_stop() inside the 2505..2546 window! */
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
        assert(hook_ctx.fired == 1);
        /* Any subsequent submit after request_stop() is rejected immediately. */
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == -1);
        assert(!miro_ego_pipeline_failed(p));

        assert(miro_ego_pipeline_finish(p) == 0);
        assert(!miro_ego_pipeline_failed(p));
        miro_ego_pipeline_stats_t st;
        miro_ego_pipeline_stats(p, &st);
        assert(st.submitted == 3ULL);
        assert(st.decoded == 3ULL);
        assert(st.encoded[0] == 3ULL && st.encoded[1] == 3ULL);
        assert(st.muxed_frames == 3ULL);
        assert(col.sealed_count == 1 && col.sealed_frames == 3ULL);
        miro_ego_pipeline_close(p);
    }

    /* Case 2: request_stop() during JPU input backpressure unblocks dequeue_input_with_retry()
     * promptly WITHOUT marking the pipeline failed, so previously submitted frames seal cleanly! */
    {
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 2000,
            .hevc = 0,
            .rate_control = 0,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 28,
            .initial_qp = 28,
            .vbv_ms = 1000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = dir,
            .output_file = "bp_stop.mp4",
            .input_stall_timeout_ms = 5000,
            .skip_dir_sync = 1,
        };
        frag_collector_t col;
        memset(&col, 0, sizeof(col));
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed,
                                      &col, &p, err, sizeof(err)) == 0);

        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xcd, sizeof(fake_jpeg));
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500) == 0);
        mock_hobot_set_permanent_input_timeout(1);

        r2_cap02_stopper_arg_t stopper_arg = { .pipeline = p };
        pthread_t stopper_tid;
        assert(pthread_create(&stopper_tid, NULL, r2_cap02_delayed_request_stop_thread,
                              &stopper_arg) == 0);
        unsigned long long t0 = test_monotonic_ms();
        assert(miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 50) == -1);
        unsigned long long elapsed_ms = test_monotonic_ms() - t0;
        pthread_join(stopper_tid, NULL);
        mock_hobot_set_permanent_input_timeout(0);

        assert(elapsed_ms < 500ULL);
        assert(!miro_ego_pipeline_failed(p));
        assert(miro_ego_pipeline_finish(p) == 0);
        miro_ego_pipeline_stats_t st;
        miro_ego_pipeline_stats(p, &st);
        assert(st.submitted == 1ULL && st.decoded == 1ULL && st.muxed_frames == 1ULL);
        assert(col.sealed_count == 1 && col.sealed_frames == 1ULL);
        miro_ego_pipeline_close(p);
    }

    cleanup_dir(dir);
}

static void test_v34_cap01_missing_ps_fails_closed_without_race(void)
{
    char dir[] = "/tmp/miro_ego_v34_cap01_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    for (int hevc = 0; hevc <= 1; hevc += 1) {
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .force_missing_ps = 1,
        };
        mock_hobot_reset(&mock);

        char fname[64];
        snprintf(fname, sizeof(fname), "missing_ps_%s.mp4", hevc ? "hevc" : "h264");
        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 2000,
            .hevc = hevc,
            .rate_control = 0,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 28,
            .initial_qp = 28,
            .vbv_ms = 1000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = dir,
            .output_file = fname,
            .skip_dir_sync = 1,
        };
        frag_collector_t col;
        memset(&col, 0, sizeof(col));
        miro_ego_pipeline_t *p = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed,
                                      &col, &p, err, sizeof(err)) == 0);

        /* Submit multiple frames so packet 1 triggers late PS update concurrently with packet 0 */
        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0x55, sizeof(fake_jpeg));
        for (int i = 0; i < 6; i += 1) {
            fake_jpeg[0] = (uint8_t)i;
            (void)miro_ego_pipeline_submit(p, fake_jpeg, sizeof(fake_jpeg), 500);
        }

        assert(miro_ego_pipeline_finish(p) == -1);
        assert(miro_ego_pipeline_failed(p) != 0);
        assert(strstr(miro_ego_pipeline_error(p), "video_missing_parameter_sets") != NULL);
        assert(col.sealed_count == 0);

        char full_path[512];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir, fname);
        struct stat st;
        assert(stat(full_path, &st) == -1 && errno == ENOENT);
        miro_ego_pipeline_close(p);
    }

    cleanup_dir(dir);
}

static void test_v34_cap08_mid_session_ctrl_jpu_sigmask_and_stdin_sigterm(void)
{
    char root_dir[] = "/tmp/miro_ego_v34_cap08_XXXXXX";
    assert(mkdtemp(root_dir) != NULL);

    /* Sub-test A: jpu_thread in warm_codecs_create/destroy masks SIGINT/SIGTERM */
    {
        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 2000,
            .hevc = 0,
            .rate_control = 0,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 28,
            .initial_qp = 28,
            .vbv_ms = 1000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = 0,
            .out_dir = root_dir,
            .output_file = "sigmask.mp4",
            .skip_dir_sync = 1,
        };
        miro_ego_warm_codecs_t *warm = NULL;
        char err[256] = {0};
        assert(miro_ego_warm_codecs_create(&cfg, &warm, err, sizeof(err)) == 0);
        assert(mock_hobot_jpu_init_stop_signals_masked() == 1);
        miro_ego_warm_codecs_destroy(warm);
        assert(mock_hobot_jpu_release_stop_signals_masked() == 1);
    }

    /* Sub-test B: persistent mid-session malformed & unexpected commands emit error events */
    {
        char sess_dir[512];
        snprintf(sess_dir, sizeof(sess_dir), "%s/persistent_ctrl", root_dir);

        int shm_fd = memfd_create("miro-ego-cap08-shm", 0);
        int kick_fd = eventfd(0, EFD_NONBLOCK);
        int done_fd = eventfd(0, EFD_NONBLOCK);
        assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

        miro_ego_shm_ring_t producer;
        char err[128] = {0};
        assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                         4u, 16384u, err, sizeof(err)) == 0);

        int in_pipe[2], out_pipe[2], err_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            close(err_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(in_pipe[0]);
            close(out_pipe[1]);
            close(err_pipe[1]);

            char shm_s[16], kick_s[16], done_s[16];
            snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
            snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
            snprintf(done_s, sizeof(done_s), "%d", done_fd);

            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--persistent",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--bitrate-kbps", "2000",
                  "--codec", "h264",
                  "--rc-mode", "cbr",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  "--shm-fd", shm_s,
                  "--kick-fd", kick_s,
                  "--done-fd", done_s,
                  (char *)NULL);
            _exit(127);
        }

        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);
        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[2048];
        char cmd[1024];

        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"ready\"") != NULL);

        snprintf(cmd, sizeof(cmd),
                 "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
                 "\"audio_tracks\":0,\"fragment_frames\":3}\n",
                 sess_dir);
        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"session_ready\"") != NULL);

        /* Send malformed JSON and unexpected pipelined start_session mid-session */
        write_ctrl_line(in_pipe[1], "not-valid-json\n");
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"error\"") != NULL);
        assert(strstr(line, "\"code\":\"invalid_configuration\"") != NULL);

        write_ctrl_line(in_pipe[1], cmd);
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"error\"") != NULL);
        assert(strstr(line, "\"code\":\"invalid_configuration\"") != NULL);
        assert(strstr(line, "unexpected command while session is active") != NULL);

        /* Active session still completes and seals cleanly */
        uint8_t jpeg[64];
        memset(jpeg, 0xaa, sizeof(jpeg));
        for (uint64_t seq = 0; seq < 3u; seq += 1u) {
            jpeg[0] = (uint8_t)seq;
            assert(miro_ego_shm_ring_push(&producer, jpeg, sizeof(jpeg),
                                          seq, seq * 33333000ULL, 0u, 5000) == MIRO_EGO_SHM_OK);
        }
        assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

        int saw_sealed = 0, saw_done = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                saw_sealed += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "muxed_frames") == 3ULL);
                saw_done += 1;
                break;
            }
        }
        assert(saw_sealed == 1 && saw_done == 1);

        write_ctrl_line(in_pipe[1], "{\"cmd\":\"shutdown\"}\n");
        close(in_pipe[1]);
        fclose(out_fp);
        close(err_pipe[0]);
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

        miro_ego_shm_ring_detach(&producer);
        close(shm_fd);
        close(kick_fd);
        close(done_fd);
    }

    /* Sub-test C: --stdin read_exact wakes promptly on SIGTERM and seals cleanly */
    {
        char stdin_dir[512];
        snprintf(stdin_dir, sizeof(stdin_dir), "%s/stdin_sigterm", root_dir);

        int in_pipe[2], out_pipe[2], err_pipe[2];
        assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            close(err_pipe[0]);
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(in_pipe[0]);
            close(out_pipe[1]);
            close(err_pipe[1]);

            execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
                  "--stdin",
                  "--out-dir", stdin_dir,
                  "--output-file", "stdin_sigterm.mp4",
                  "--width", "64",
                  "--height", "32",
                  "--fps", "30",
                  "--bitrate-kbps", "2000",
                  "--codec", "h264",
                  "--rc-mode", "cbr",
                  "--intra-period", "3",
                  "--fragment-frames", "3",
                  "--no-dir-sync",
                  (char *)NULL);
            _exit(127);
        }

        close(in_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[1]);
        FILE *out_fp = fdopen(out_pipe[0], "r");
        assert(out_fp != NULL);
        char line[2048];
        assert(fgets(line, sizeof(line), out_fp) != NULL);
        assert(strstr(line, "\"event\":\"ready\"") != NULL);

        uint8_t payload[64];
        memset(payload, 0xbb, sizeof(payload));
        uint32_t hdr[2] = {0x464f474du, (uint32_t)sizeof(payload)};
        for (int i = 0; i < 3; i += 1) {
            payload[0] = (uint8_t)i;
            assert(write(in_pipe[1], hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
            assert(write(in_pipe[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
        }

        /* Wait until the 3-frame fragment event arrives so we know child is blocked in read_exact */
        int saw_fragment = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"fragment\"") != NULL) {
                saw_fragment = 1;
                break;
            }
        }
        assert(saw_fragment == 1);

        /* Keep in_pipe[1] OPEN so child is blocked in read_exact(), then send SIGTERM */
        unsigned long long t0 = test_monotonic_ms();
        assert(kill(pid, SIGTERM) == 0);

        int saw_sealed = 0, saw_done = 0, saw_err = 0;
        while (fgets(line, sizeof(line), out_fp) != NULL) {
            if (strstr(line, "\"event\":\"sealed\"") != NULL) {
                saw_sealed += 1;
            } else if (strstr(line, "\"event\":\"error\"") != NULL) {
                saw_err += 1;
            } else if (strstr(line, "\"event\":\"done\"") != NULL) {
                assert(extract_json_u64(line, "muxed_frames") == 3ULL);
                saw_done += 1;
                break;
            }
        }
        unsigned long long elapsed_ms = test_monotonic_ms() - t0;
        assert(elapsed_ms < 2000ULL);
        assert(saw_err == 0 && saw_sealed == 1 && saw_done == 1);

        close(in_pipe[1]);
        fclose(out_fp);
        close(err_pipe[0]);
        int status = 0;
        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }

    cleanup_dir(root_dir);
}

static void test_v36_single_sbs_and_streaming_imu_sidecar(void)
{
    for (int has_audio = 0; has_audio <= 1; has_audio += 1) {
        char dir[] = "/tmp/miro_ego_v36_sbs_XXXXXX";
        assert(mkdtemp(dir) != NULL);

        mock_hobot_config_t mock = {
            .sbs_width = 64,
            .height = 32,
            .intra_period = 3,
            .emit_stdout_noise = 0,
        };
        mock_hobot_reset(&mock);

        miro_ego_pipeline_config_t cfg = {
            .sbs_width = 64,
            .height = 32,
            .fps = 30,
            .bitrate_kbps = 24576,
            .hevc = 1,
            .rate_control = 0,
            .intra_period = 3,
            .min_qp = 18,
            .max_qp = 40,
            .intra_qp = 22,
            .initial_qp = 24,
            .vbv_ms = 2000,
            .fragment_frames = 3,
            .timescale = 48000,
            .audio_tracks = has_audio,
            .single_sbs = 1,
            .out_dir = dir,
            .output_file = "session.mp4",
            .imu_sidecar_file = "imu.json",
        };

        frag_collector_t col = {0};
        miro_ego_pipeline_t *pipeline = NULL;
        char err[256] = {0};
        assert(miro_ego_pipeline_open(&cfg, collect_fragment, collect_sealed, &col,
                                      &pipeline, err, sizeof(err)) == 0);

        /* Only 1 JPU + 1 VPU codec instance (total 2, not 3), configured at full sbs_width 64. */
        assert(mock_hobot_codec_init_count() == 2ULL);
        mc_video_codec_enc_params_t enc0;
        mock_hobot_last_enc_params(0, &enc0);
        assert(enc0.width == 64 && enc0.height == 32);

        uint8_t fake_jpeg[64];
        memset(fake_jpeg, 0xd8, sizeof(fake_jpeg));
        int16_t pcm_buf[1620 * 2];
        memset(pcm_buf, 0, sizeof(pcm_buf));

        unsigned long long sample_pos = 0ULL;
        unsigned long long expected_imu = 0ULL;
        for (int i = 0; i < 8; i += 1) {
            uint32_t dur = 1595u + (uint32_t)(i * 2u);
            char meta[256];
            if (i % 2 == 0) {
                snprintf(meta, sizeof(meta),
                         "{\"seq\":%d,\"dur\":%u,\"imu\":[[%d,1,2,3,4,5,6],[%d,7,8,9,10,11,12]]}",
                         i, dur, i * 1000, i * 1000 + 500);
                expected_imu += 2ULL;
            } else {
                snprintf(meta, sizeof(meta), "{\"seq\":%d,\"dur\":%u,\"imu\":[]}", i, dur);
            }
            miro_ego_sync_bundle_t b = {
                .frame_seq = (uint64_t)i,
                .monotonic_ns = 1000000ULL + (uint64_t)i * 33333000ULL,
                .sample_number = sample_pos,
                .duration_ticks = dur,
                .pcm = has_audio ? (const uint8_t *)pcm_buf : NULL,
                .pcm_len = has_audio ? (dur * 4u) : 0u,
                .meta_json = (const uint8_t *)meta,
                .meta_len = (uint32_t)strlen(meta),
            };
            assert(miro_ego_pipeline_submit_bundle(pipeline, fake_jpeg, sizeof(fake_jpeg), &b, 500) == 0);
            sample_pos += dur;
        }

        assert(miro_ego_pipeline_finish(pipeline) == 0);
        assert(!miro_ego_pipeline_failed(pipeline));
        assert(mock_hobot_codec_release_count() == 2ULL);

        miro_ego_pipeline_stats_t st;
        miro_ego_pipeline_stats(pipeline, &st);
        assert(st.encoded[0] == 8ULL && st.encoded[1] == 0ULL);
        assert(st.muxed_frames == 8ULL && st.total_ticks == sample_pos);
        miro_ego_pipeline_close(pipeline);

        assert(col.sealed_count == 1);
        assert(col.sealed_single_sbs == 1);
        assert(col.sealed_has_audio == has_audio);
        assert(strcmp(col.sealed_imu_path, "imu.json") == 0);
        assert(col.sealed_imu_bytes > 100ULL);
        assert(strlen(col.sealed_imu_sha256) == 64u);

        char abs_mp4[512], abs_imu[512];
        snprintf(abs_mp4, sizeof(abs_mp4), "%s/session.mp4", dir);
        snprintf(abs_imu, sizeof(abs_imu), "%s/imu.json", dir);
        verify_file_sha256(abs_mp4, col.sealed_bytes, col.sealed_sha256);
        verify_file_sha256(abs_imu, col.sealed_imu_bytes, col.sealed_imu_sha256);
        verify_file_boxes(abs_mp4, 1, has_audio);

        int imu_fd = open(abs_imu, O_RDONLY);
        assert(imu_fd >= 0);
        char *imu_text = calloc(1u, (size_t)col.sealed_imu_bytes + 1u);
        assert(imu_text != NULL);
        assert(read(imu_fd, imu_text, (size_t)col.sealed_imu_bytes) == (ssize_t)col.sealed_imu_bytes);
        close(imu_fd);

        assert(strstr(imu_text, "\"schema\":\"miro-ego.imu-sync.v1\"") != NULL);
        assert(strstr(imu_text, "\"timescale\":48000") != NULL);
        assert(strstr(imu_text, "\"pts_ticks\":0,\"seq\":0") != NULL);
        assert(strstr(imu_text, "\"pts_ticks\":1595,\"seq\":1") != NULL);
        assert(strstr(imu_text, "\"frame_count\":8") != NULL);
        char expect_dur[64], expect_imu_s[64], expect_sha[128];
        snprintf(expect_dur, sizeof(expect_dur), "\"duration_ticks\":%llu", sample_pos);
        snprintf(expect_imu_s, sizeof(expect_imu_s), "\"imu_sample_count\":%llu", expected_imu);
        snprintf(expect_sha, sizeof(expect_sha), "\"media_sha256\":\"%s\"", col.sealed_sha256);
        assert(strstr(imu_text, expect_dur) != NULL);
        assert(strstr(imu_text, expect_imu_s) != NULL);
        assert(strstr(imu_text, "\"media_file\":\"session.mp4\"") != NULL);
        assert(strstr(imu_text, expect_sha) != NULL);

        free(imu_text);
        cleanup_dir(dir);
    }

    /* Persistent mode switching between side-by-side+imu.json and split-eyes+null */
    char root_dir[] = "/tmp/miro_ego_v36_persist_XXXXXX";
    assert(mkdtemp(root_dir) != NULL);
    char s1_dir[512], s2_dir[512];
    snprintf(s1_dir, sizeof(s1_dir), "%s/s1", root_dir);
    snprintf(s2_dir, sizeof(s2_dir), "%s/s2", root_dir);

    int shm_fd = memfd_create("miro-ego-v36-shm", 0);
    int kick_fd = eventfd(0, EFD_NONBLOCK);
    int done_fd = eventfd(0, EFD_NONBLOCK);
    assert(shm_fd >= 0 && kick_fd >= 0 && done_fd >= 0);

    miro_ego_shm_ring_t producer;
    char err[128] = {0};
    assert(miro_ego_shm_ring_init_fd(&producer, shm_fd, kick_fd, done_fd,
                                     8u, 16384u, err, sizeof(err)) == 0);

    int in_pipe[2], out_pipe[2];
    assert(pipe(in_pipe) == 0 && pipe(out_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);

        char shm_s[16], kick_s[16], done_s[16];
        snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
        snprintf(kick_s, sizeof(kick_s), "%d", kick_fd);
        snprintf(done_s, sizeof(done_s), "%d", done_fd);

        execl("./tests/build/miro-ego-encoder-mock", "miro-ego-encoder-mock",
              "--persistent",
              "--width", "64",
              "--height", "32",
              "--fps", "30",
              "--codec", "hevc",
              "--video-layout", "side-by-side",
              "--imu-sidecar", "imu.json",
              "--bitrate-kbps", "24576",
              "--intra-period", "3",
              "--fragment-frames", "3",
              "--timescale", "48000",
              "--audio-tracks", "1",
              "--shm-fd", shm_s,
              "--kick-fd", kick_s,
              "--done-fd", done_s,
              (char *)NULL);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    FILE *out_fp = fdopen(out_pipe[0], "r");
    assert(out_fp != NULL);

    char line[2048];
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"ready\"") != NULL);

    /* Session 1: matches initial side-by-side + imu.json -> warm_hit=true! */
    char cmd1[1024];
    snprintf(cmd1, sizeof(cmd1),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"video_layout\":\"side-by-side\",\"imu_sidecar\":\"imu.json\","
             "\"codec\":\"hevc\",\"bitrate_kbps\":24576,\"audio_tracks\":1}\n",
             s1_dir);
    assert(write(in_pipe[1], cmd1, strlen(cmd1)) == (ssize_t)strlen(cmd1));
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":true") != NULL);

    uint8_t jpeg[64];
    uint8_t pcm[1600 * 4];
    memset(jpeg, 0xaa, sizeof(jpeg));
    memset(pcm, 0x00, sizeof(pcm));
    for (uint64_t seq = 0; seq < 3u; seq += 1) {
        const char *meta = "{\"seq\":0,\"imu\":[[1,2,3,4,5,6,7]]}";
        assert(miro_ego_shm_ring_push_bundle(
                   &producer, jpeg, sizeof(jpeg), pcm, (uint32_t)sizeof(pcm),
                   (const uint8_t *)meta, (uint32_t)strlen(meta),
                   seq, seq * 33333000ULL, seq * 1600ULL, 1600u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    int s1_sealed = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            assert(strstr(line, "\"video_layout\":\"side-by-side\"") != NULL);
            assert(strstr(line, "\"imu_sidecar_path\":\"imu.json\"") != NULL);
            s1_sealed = 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "left_frames") == 3ULL);
            assert(extract_json_u64(line, "right_frames") == 0ULL);
            break;
        }
    }
    assert(s1_sealed == 1);

    /* Session 2: switch to split-eyes + imu_sidecar=null -> warm_hit=false! */
    char cmd2[1024];
    snprintf(cmd2, sizeof(cmd2),
             "{\"cmd\":\"start_session\",\"out_dir\":\"%s\",\"output_file\":\"session.mp4\","
             "\"video_layout\":\"split-eyes\",\"imu_sidecar\":null,"
             "\"codec\":\"hevc\",\"bitrate_kbps\":12288,\"audio_tracks\":1}\n",
             s2_dir);
    assert(write(in_pipe[1], cmd2, strlen(cmd2)) == (ssize_t)strlen(cmd2));
    assert(fgets(line, sizeof(line), out_fp) != NULL);
    assert(strstr(line, "\"event\":\"session_ready\"") != NULL);
    assert(strstr(line, "\"warm_hit\":false") != NULL);

    for (uint64_t seq = 0; seq < 3u; seq += 1) {
        const char *meta = "{\"seq\":0,\"imu\":[]}";
        assert(miro_ego_shm_ring_push_bundle(
                   &producer, jpeg, sizeof(jpeg), pcm, (uint32_t)sizeof(pcm),
                   (const uint8_t *)meta, (uint32_t)strlen(meta),
                   seq, seq * 33333000ULL, seq * 1600ULL, 1600u, 5000) == MIRO_EGO_SHM_OK);
    }
    assert(miro_ego_shm_ring_set_eof(&producer) == MIRO_EGO_SHM_OK);

    int s2_sealed = 0;
    while (fgets(line, sizeof(line), out_fp) != NULL) {
        if (strstr(line, "\"event\":\"sealed\"") != NULL) {
            assert(strstr(line, "\"video_layout\":\"split-eyes\"") != NULL);
            assert(strstr(line, "imu_sidecar_path") == NULL);
            s2_sealed = 1;
        } else if (strstr(line, "\"event\":\"done\"") != NULL) {
            assert(extract_json_u64(line, "left_frames") == 3ULL);
            assert(extract_json_u64(line, "right_frames") == 3ULL);
            break;
        }
    }
    assert(s2_sealed == 1);
    char s2_imu[600];
    snprintf(s2_imu, sizeof(s2_imu), "%s/imu.json", s2_dir);
    assert(access(s2_imu, F_OK) != 0);

    const char *shutdown_cmd = "{\"cmd\":\"shutdown\"}\n";
    assert(write(in_pipe[1], shutdown_cmd, strlen(shutdown_cmd)) == (ssize_t)strlen(shutdown_cmd));
    close(in_pipe[1]);
    fclose(out_fp);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    miro_ego_shm_ring_detach(&producer);
    close(shm_fd);
    close(kick_fd);
    close(done_fd);
    cleanup_dir(root_dir);
}

int main(void)
{
    test_pipeline_multi_fragment(0, 0, NULL);
    test_pipeline_multi_fragment(0, 1, NULL);
    test_pipeline_multi_fragment(1, 0, NULL);
    test_pipeline_multi_fragment(1, 1, NULL);

    g_custom_init_calls = 0;
    g_custom_split_calls = 0;
    g_custom_destroy_calls = 0;
    test_pipeline_multi_fragment(0, 0, &CUSTOM_SPLIT_OPS);
    assert(g_custom_init_calls == 1);
    assert(g_custom_split_calls == 16); /* 8 frames * 2 eyes */
    assert(g_custom_destroy_calls == 1);

    test_pipeline_exact_boundary_and_zero_frame_lazy_open();
    test_pipeline_vbr_config_and_transient_backpressure();
    test_pipeline_failure_modes();
    test_warm_codecs_handoff_and_mismatch_reconfig();
    test_warm_standby_unstarted_lifecycle_and_partial_start_failure();
    test_bitstream_buffer_right_sizing_and_oversized_frame_guard();
    test_sync_dir_option_pipeline_and_cli();
    test_zero_frame_teardown_and_detached_codec_finish();
    test_cli_shm_end_to_end();
    test_cli_stdin_fallback();
    test_cli_persistent_multisession_param_change_and_abort();
    test_cli_persistent_deferred_teardown_zero_frame_and_1x_peak();
    test_audit_regressions_cap02_cap03_cap05_cap09_cap13_cap16();
    test_r2_cap02_request_stop_mid_submit_preserves_last_frame();
    test_v34_cap01_missing_ps_fails_closed_without_race();
    test_v34_cap08_mid_session_ctrl_jpu_sigmask_and_stdin_sigterm();
    test_v36_single_sbs_and_streaming_imu_sidecar();
    printf("test_pipeline_e2e: PASS (fMP4 H.264/HEVC 3/4-track + tail+mfra merge + deferred codec teardown + 0-frame safety + 1x peak + CLI SHM/stdin/persistent E2E + CAP regressions)\n");
    return 0;
}
