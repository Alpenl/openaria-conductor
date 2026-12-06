/*
 * miro-ego-encoder: live dual-eye hardware H.264/H.265 encoder process.
 *
 * Keeps Hobot JPU/VPU hardware codecs isolated in a dedicated process so a
 * wedged codec fails the active recording instead of taking the Miro-Ego daemon
 * down with it.
 *
 * Primary IPC (zero-copy):
 *   --shm-fd <fd> --kick-fd <fd> --done-fd <fd>  (MEGO_SHM v1 memfd + eventfd ring)
 *
 * Debug/fallback stdin IPC:
 *   --stdin   framing: "MGOF" | u32 little-endian payload length | payload
 *             (zero-length payload or clean boundary EOF signals end of stream)
 *
 * stdout: one newline-delimited JSON object per line (isolated from vendor logs):
 *   {"event":"ready"}
 *   {"event":"segment","index":0,"start_frame":0,"end_frame":90,
 *    "left_path":"...","left_bytes":123,"left_sha256":"<64-hex>",
 *    "right_path":"...","right_bytes":456,"right_sha256":"<64-hex>"}
 *   {"event":"stats",...}
 *   {"event":"done",...}
 *   {"event":"error","code":"...","message":"..."}
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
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
#include <unistd.h>

#include "miro_ego_cli_common.h"
#include "miro_ego_shm_ring.h"
#include "miro_ego_stereo_pipeline.h"

#define STDIN_FRAME_MAGIC 0x464f474du /* "MGOF" little-endian */
#define MAX_FRAME_BYTES (32u * 1024u * 1024u)
#define SHM_POLL_INTERVAL_MS 50
#define CTRL_LINE_MAX_BYTES 65536u
#define CTRL_HOT_FALLBACK_POLL_INTERVAL 8u

static FILE *event_stream = NULL;
static volatile sig_atomic_t g_stop_requested = 0;
static _Atomic(miro_ego_pipeline_t *) g_active_pipeline = NULL;

static void handle_stop_signal(int signum)
{
    (void)signum;
    g_stop_requested = 1;
    miro_ego_pipeline_t *active = atomic_load_explicit(&g_active_pipeline, memory_order_acquire);
    if (active != NULL) {
        miro_ego_pipeline_request_stop(active);
    }
}

static void disarm_stop_signals(void)
{
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset(&sa_dfl.sa_mask);
    (void)sigaction(SIGINT, &sa_dfl, NULL);
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    atomic_store_explicit(&g_active_pipeline, NULL, memory_order_release);
}

static FILE *event_output(void)
{
    return event_stream == NULL ? stdout : event_stream;
}

static int set_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    if ((flags & FD_CLOEXEC) != 0) {
        return 0;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static int isolate_event_stream(void)
{
    /* Vendor multimedia libraries may write logs to stdout; keep NDJSON on a private pipe. */
    fflush(stdout);
    int event_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (event_fd < 0) {
        return -1;
    }
    FILE *stream = fdopen(event_fd, "w");
    if (stream == NULL) {
        close(event_fd);
        return -1;
    }
    setvbuf(stream, NULL, _IOLBF, 0);
    event_stream = stream;

    if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        int null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null_fd < 0) {
            return -1;
        }
        int redirected = dup2(null_fd, STDOUT_FILENO);
        close(null_fd);
        if (redirected < 0) {
            return -1;
        }
    }
    return 0;
}

static void emit(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void emit(const char *format, ...)
{
    FILE *stream = event_output();
    va_list arguments;
    flockfile(stream);
    va_start(arguments, format);
    vfprintf(stream, format, arguments);
    va_end(arguments);
    fputc('\n', stream);
    fflush(stream);
    funlockfile(stream);
}

static void emit_error_event(const char *code, const char *message)
{
    FILE *stream = event_output();
    flockfile(stream);
    fputs("{\"event\":\"error\",\"code\":", stream);
    miro_ego_write_json_string(stream, code);
    fputs(",\"message\":", stream);
    miro_ego_write_json_string(stream, message);
    fputs("}\n", stream);
    fflush(stream);
    funlockfile(stream);
}

static void emit_stats(const char *event, const miro_ego_pipeline_stats_t *stats,
                       unsigned long long shm_dropped_frames)
{
    emit("{\"event\":\"%s\",\"offered\":%llu,\"submitted\":%llu,\"decoded\":%llu,"
         "\"left_frames\":%llu,\"right_frames\":%llu,\"left_bytes\":%llu,\"right_bytes\":%llu,"
         "\"drop_decoder_input\":%llu,\"drop_encoder_input\":%llu,\"drop_decoder_output\":%llu,"
         "\"left_write_queue_peak_bytes\":%llu,\"right_write_queue_peak_bytes\":%llu,"
         "\"left_write_queue_peak_frames\":%llu,\"right_write_queue_peak_frames\":%llu,"
         "\"left_write_queue_rejected\":%llu,\"right_write_queue_rejected\":%llu,"
         "\"left_max_write_ns\":%llu,\"right_max_write_ns\":%llu,\"max_seal_ns\":%llu,"
         "\"muxed_frames\":%llu,\"fragments_written\":%llu,\"total_ticks\":%llu,"
         "\"fdatasync_count\":%llu,\"max_fdatasync_ns\":%llu,"
         "\"dir_sync_count\":%llu,\"shm_dropped_frames\":%llu}",
         event, stats->offered, stats->submitted, stats->decoded,
         stats->encoded[0], stats->encoded[1], stats->bytes[0], stats->bytes[1],
         stats->drop_decoder_input, stats->drop_encoder_input, stats->drop_decoder_output,
         stats->write_queue_peak_bytes[0], stats->write_queue_peak_bytes[1],
         stats->write_queue_peak_frames[0], stats->write_queue_peak_frames[1],
         stats->write_queue_rejected[0], stats->write_queue_rejected[1],
         stats->max_write_ns[0], stats->max_write_ns[1], stats->max_seal_ns,
         stats->muxed_frames, stats->fragments_written, stats->total_ticks,
         stats->fdatasync_count, stats->max_fdatasync_ns,
         stats->dir_sync_count, shm_dropped_frames);
}

typedef struct {
    atomic_int stats_pending;
} encoder_callback_ctx_t;

static void on_fragment(void *user, int index,
                        unsigned long long start_frame, unsigned long long end_frame,
                        unsigned long long duration_ticks,
                        unsigned long long frag_offset, unsigned long long frag_bytes)
{
    FILE *stream = event_output();
    flockfile(stream);
    fprintf(stream,
            "{\"event\":\"fragment\",\"index\":%d,\"start_frame\":%llu,\"end_frame\":%llu,"
            "\"duration_ticks\":%llu,\"frag_offset\":%llu,\"frag_bytes\":%llu}\n",
            index, start_frame, end_frame, duration_ticks, frag_offset, frag_bytes);
    fflush(stream);
    funlockfile(stream);
    if (user != NULL) {
        atomic_store(&((encoder_callback_ctx_t *)user)->stats_pending, 1);
    }
}

static void on_sealed(void *user, const miro_ego_sealed_info_t *info)
{
    (void)user;
    if (info == NULL) {
        return;
    }
    FILE *stream = event_output();
    flockfile(stream);
    fputs("{\"event\":\"sealed\",\"path\":", stream);
    miro_ego_write_json_string(stream, info->artifact_path);
    fprintf(stream, ",\"bytes\":%llu,\"sha256\":", info->bytes);
    miro_ego_write_json_string(stream, info->sha256_hex);
    fprintf(stream, ",\"frames\":%llu,\"duration_ticks\":%llu,"
                    "\"moof_count\":%llu,\"has_audio\":%s,\"video_layout\":",
            info->total_frames, info->total_ticks, info->moof_count,
            info->has_audio ? "true" : "false");
    miro_ego_write_json_string(stream, info->single_sbs ? "side-by-side" : "split-eyes");
    if (info->imu_sidecar_path != NULL && info->imu_sidecar_path[0] != '\0' &&
        info->imu_sidecar_sha256 != NULL && info->imu_sidecar_sha256[0] != '\0') {
        fputs(",\"imu_sidecar_path\":", stream);
        miro_ego_write_json_string(stream, info->imu_sidecar_path);
        fprintf(stream, ",\"imu_sidecar_bytes\":%llu,\"imu_sidecar_sha256\":",
                info->imu_sidecar_bytes);
        miro_ego_write_json_string(stream, info->imu_sidecar_sha256);
    }
    fputs("}\n", stream);
    fflush(stream);
    funlockfile(stream);
}

typedef enum {
    INPUT_COMPLETE,
    INPUT_EOF,
    INPUT_STOPPED,
    INPUT_TRUNCATED,
    INPUT_ERROR
} input_result_t;

static input_result_t read_exact(void *destination, size_t length)
{
    unsigned char *cursor = (unsigned char *)destination;
    const size_t requested = length;
    while (length > 0) {
        if (g_stop_requested) {
            return length == requested ? INPUT_STOPPED : INPUT_TRUNCATED;
        }
        ssize_t chunk = read(STDIN_FILENO, cursor, length);
        if (chunk == 0) {
            return length == requested ? INPUT_EOF : INPUT_TRUNCATED;
        }
        if (chunk < 0) {
            if (errno == EINTR) {
                if (g_stop_requested) {
                    return length == requested ? INPUT_STOPPED : INPUT_TRUNCATED;
                }
                continue;
            }
            return INPUT_ERROR;
        }
        cursor += (size_t)chunk;
        length -= (size_t)chunk;
    }
    return INPUT_COMPLETE;
}

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s [--persistent] [--out-dir DIR] [--output-file session.mp4]\n"
            "          [--imu-sidecar imu.json] [--video-layout side-by-side|split-eyes]\n"
            "          [--shm-fd FD --kick-fd FD --done-fd FD | --stdin]\n"
            "          [--width 3840] [--height 1080] [--fps 30]\n"
            "          [--bitrate-kbps 8192] [--fragment-frames 30] [--timescale 48000]\n"
            "          [--audio-tracks 1] [--min-qp 20] [--intra-qp 22]\n"
            "          [--initial-qp 24] [--max-qp 51] [--intra-period 0] [--vbv-ms 3000]\n"
            "          [--codec h264|hevc] [--rc-mode cbr|vbr|fixqp|avbr] [--no-dir-sync]\n"
            "          [--fdatasync-every-fragments 1]\n",
            program);
}

/* --------------------- persistent warm-standby control & codec pool --- */

typedef struct {
    int fd;
    char buf[CTRL_LINE_MAX_BYTES];
    size_t pos;
    size_t len;
    int eof;
    int discarding;
} ctrl_reader_t;

static void ctrl_reader_init(ctrl_reader_t *r, int fd)
{
    memset(r, 0, sizeof(*r));
    r->fd = fd;
}

static int ctrl_reader_has_buffered(const ctrl_reader_t *r)
{
    return r->pos < r->len;
}

/* Returns:
 *   1 = line read into `out` (NUL-terminated, trailing \r\n stripped)
 *   0 = no complete line yet (only when blocking == 0 or g_stop_requested)
 *  -1 = clean EOF / I/O error
 *  -2 = line exceeded CTRL_LINE_MAX_BYTES
 */
static int ctrl_reader_read_line(ctrl_reader_t *r, char *out, size_t out_cap, int blocking)
{
    if (out == NULL || out_cap == 0u) {
        return -1;
    }
    for (;;) {
        if (r->discarding) {
            /* Drain an overlong line incrementally through the normal poll/read path so
             * non-blocking mid-session checks and SIGINT/SIGTERM never stall. */
            if (r->pos < r->len) {
                char *nl = memchr(r->buf + r->pos, '\n', r->len - r->pos);
                if (nl != NULL) {
                    r->pos = (size_t)(nl - r->buf) + 1u;
                    if (r->pos == r->len) {
                        r->pos = 0u;
                        r->len = 0u;
                    }
                    r->discarding = 0;
                    return -2;
                }
                r->pos = 0u;
                r->len = 0u;
            }
            if (r->eof) {
                r->discarding = 0;
                return -2;
            }
        } else {
            for (size_t i = r->pos; i < r->len; i += 1u) {
                if (r->buf[i] == '\n') {
                    size_t line_len = i - r->pos;
                    if (line_len > 0u && r->buf[r->pos + line_len - 1u] == '\r') {
                        line_len -= 1u;
                    }
                    int overflow = line_len >= out_cap;
                    if (!overflow) {
                        memcpy(out, r->buf + r->pos, line_len);
                        out[line_len] = '\0';
                    }
                    r->pos = i + 1u;
                    if (r->pos == r->len) {
                        r->pos = 0u;
                        r->len = 0u;
                    }
                    return overflow ? -2 : 1;
                }
            }
            if (r->eof) {
                if (r->pos < r->len) {
                    size_t line_len = r->len - r->pos;
                    if (line_len > 0u && r->buf[r->pos + line_len - 1u] == '\r') {
                        line_len -= 1u;
                    }
                    int overflow = line_len >= out_cap;
                    if (!overflow) {
                        memcpy(out, r->buf + r->pos, line_len);
                        out[line_len] = '\0';
                    }
                    r->pos = 0u;
                    r->len = 0u;
                    return overflow ? -2 : 1;
                }
                return -1;
            }
            if (r->pos > 0u) {
                size_t rem = r->len - r->pos;
                if (rem > 0u) {
                    memmove(r->buf, r->buf + r->pos, rem);
                }
                r->pos = 0u;
                r->len = rem;
            }
            if (r->len >= sizeof(r->buf)) {
                r->pos = 0u;
                r->len = 0u;
                r->discarding = 1;
                continue;
            }
        }

        struct pollfd pfd;
        pfd.fd = r->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc;
        if (blocking) {
            /* Block SIGINT/SIGTERM while checking g_stop_requested, then atomically
             * unmask during infinite-timeout ppoll() for 0 Hz idle wakeups without races. */
            sigset_t block_mask, orig_mask;
            sigemptyset(&block_mask);
            sigaddset(&block_mask, SIGINT);
            sigaddset(&block_mask, SIGTERM);
            const int masked = (pthread_sigmask(SIG_BLOCK, &block_mask, &orig_mask) == 0);
            if (g_stop_requested) {
                if (masked) {
                    (void)pthread_sigmask(SIG_SETMASK, &orig_mask, NULL);
                }
                return 0;
            }
            prc = ppoll(&pfd, 1, NULL, masked ? &orig_mask : NULL);
            int saved_errno = errno;
            if (masked) {
                (void)pthread_sigmask(SIG_SETMASK, &orig_mask, NULL);
            }
            errno = saved_errno;
        } else {
            prc = poll(&pfd, 1, 0);
        }
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_stop_requested) {
                    return 0;
                }
                continue;
            }
            r->eof = 1;
            return -1;
        }
        if (prc == 0) {
            if (!blocking || g_stop_requested) {
                return 0;
            }
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            r->eof = 1;
            return -1;
        }
        if ((pfd.revents & (POLLIN | POLLHUP)) != 0) {
            ssize_t got;
            do {
                got = read(r->fd, r->buf + r->len, sizeof(r->buf) - r->len);
            } while (got < 0 && errno == EINTR && !g_stop_requested);
            if (got < 0) {
                if (errno == EINTR && g_stop_requested) {
                    return 0;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (!blocking) {
                        return 0;
                    }
                    continue;
                }
                r->eof = 1;
                return -1;
            }
            if (got == 0) {
                r->eof = 1;
                continue;
            }
            r->len += (size_t)got;
        }
    }
}

static void skip_json_ws(const char **p)
{
    while (**p != '\0' && isspace((unsigned char)**p)) {
        *p += 1;
    }
}

static int parse_json_string(const char **p, char *out, size_t out_cap)
{
    if (**p != '"') {
        return -1;
    }
    *p += 1;
    size_t len = 0u;
    while (**p != '\0' && **p != '"') {
        unsigned char ch = (unsigned char)**p;
        *p += 1;
        if (ch < 0x20u) {
            return -1;
        }
        if (ch == '\\') {
            char esc = **p;
            if (esc == '\0') {
                return -1;
            }
            *p += 1;
            switch (esc) {
            case '"':  ch = '"';  break;
            case '\\': ch = '\\'; break;
            case '/':  ch = '/';  break;
            case 'b':  ch = '\b'; break;
            case 'f':  ch = '\f'; break;
            case 'n':  ch = '\n'; break;
            case 'r':  ch = '\r'; break;
            case 't':  ch = '\t'; break;
            case 'u': {
                unsigned int code = 0u;
                for (int i = 0; i < 4; i += 1) {
                    char h = (*p)[i];
                    unsigned int nib;
                    if (h >= '0' && h <= '9') nib = (unsigned int)(h - '0');
                    else if (h >= 'a' && h <= 'f') nib = (unsigned int)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') nib = (unsigned int)(h - 'A' + 10);
                    else return -1;
                    code = (code << 4) | nib;
                }
                *p += 4;
                if (code == 0u || code > 0x7fu) {
                    return -1;
                }
                ch = (unsigned char)code;
                break;
            }
            default:
                return -1;
            }
        }
        if (out != NULL && out_cap > 0u) {
            if (len + 1u >= out_cap) {
                return -1;
            }
            out[len++] = (char)ch;
        }
    }
    if (**p != '"') {
        return -1;
    }
    *p += 1;
    if (out != NULL && out_cap > 0u) {
        out[len] = '\0';
    }
    return 0;
}

static int parse_json_int(const char **p, int min_val, int max_val, int *out)
{
    const char *start = *p;
    if (*start == '-') {
        start += 1;
    }
    if (!isdigit((unsigned char)*start)) {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long val = strtol(*p, &end, 10);
    if (errno != 0 || end == *p || val < (long)min_val || val > (long)max_val) {
        return -1;
    }
    if (*end == '.' || *end == 'e' || *end == 'E') {
        return -1;
    }
    *p = end;
    *out = (int)val;
    return 0;
}

static int parse_json_bool(const char **p, int *out)
{
    if (strncmp(*p, "true", 4) == 0 && !isalnum((unsigned char)(*p)[4]) && (*p)[4] != '_') {
        *p += 4;
        *out = 1;
        return 0;
    }
    if (strncmp(*p, "false", 5) == 0 && !isalnum((unsigned char)(*p)[5]) && (*p)[5] != '_') {
        *p += 5;
        *out = 0;
        return 0;
    }
    return -1;
}

static int skip_json_value(const char **p)
{
    skip_json_ws(p);
    if (**p == '"') {
        return parse_json_string(p, NULL, 0u);
    }
    if (strncmp(*p, "true", 4) == 0) {
        *p += 4;
        return 0;
    }
    if (strncmp(*p, "false", 5) == 0) {
        *p += 5;
        return 0;
    }
    if (strncmp(*p, "null", 4) == 0) {
        *p += 4;
        return 0;
    }
    if (**p == '-' || isdigit((unsigned char)**p)) {
        char *end = NULL;
        (void)strtod(*p, &end);
        if (end == *p) {
            return -1;
        }
        *p = end;
        return 0;
    }
    return -1;
}

typedef enum {
    CTRL_CMD_INVALID = 0,
    CTRL_CMD_START_SESSION,
    CTRL_CMD_ABORT_SESSION,
    CTRL_CMD_SHUTDOWN,
} ctrl_cmd_kind_t;

typedef struct {
    ctrl_cmd_kind_t kind;
    miro_ego_pipeline_config_t cfg;
    char out_dir[4096];
    char output_file[256];
    char path_prefix[256];
    char imu_sidecar_file[256];
} ctrl_command_t;

static int parse_ctrl_command(const char *line, const miro_ego_pipeline_config_t *defaults,
                              ctrl_command_t *out, char *error, size_t error_len)
{
    memset(out, 0, sizeof(*out));
    out->cfg = *defaults;
    out->cfg.out_dir = NULL;
    snprintf(out->output_file, sizeof(out->output_file), "%s",
             (defaults->output_file != NULL && defaults->output_file[0] != '\0')
                 ? defaults->output_file
                 : "session.mp4");
    snprintf(out->path_prefix, sizeof(out->path_prefix), "%s",
             defaults->path_prefix != NULL ? defaults->path_prefix : "");
    snprintf(out->imu_sidecar_file, sizeof(out->imu_sidecar_file), "%s",
             defaults->imu_sidecar_file != NULL ? defaults->imu_sidecar_file : "");
    out->cfg.output_file = out->output_file;
    out->cfg.path_prefix = out->path_prefix;
    out->cfg.imu_sidecar_file = out->imu_sidecar_file[0] != '\0' ? out->imu_sidecar_file : NULL;

    const char *p = line;
    skip_json_ws(&p);
    if (*p != '{') {
        snprintf(error, error_len, "control command must be a JSON object");
        return -1;
    }
    p += 1;
    skip_json_ws(&p);
    if (*p == '}') {
        snprintf(error, error_len, "control command missing cmd");
        return -1;
    }

    char cmd_str[64] = {0};
    int has_cmd = 0;
    int has_out_dir = 0;
    int saw_fragment_frames = 0;

    for (;;) {
        skip_json_ws(&p);
        char key[64] = {0};
        if (parse_json_string(&p, key, sizeof(key)) != 0) {
            snprintf(error, error_len, "invalid JSON key in control command");
            return -1;
        }
        skip_json_ws(&p);
        if (*p != ':') {
            snprintf(error, error_len, "expected ':' after key %s", key);
            return -1;
        }
        p += 1;
        skip_json_ws(&p);

        if (strcmp(key, "cmd") == 0) {
            if (parse_json_string(&p, cmd_str, sizeof(cmd_str)) != 0) {
                snprintf(error, error_len, "invalid cmd value");
                return -1;
            }
            has_cmd = 1;
        } else if (strcmp(key, "out_dir") == 0) {
            if (parse_json_string(&p, out->out_dir, sizeof(out->out_dir)) != 0 ||
                out->out_dir[0] == '\0') {
                snprintf(error, error_len, "invalid out_dir value");
                return -1;
            }
            out->cfg.out_dir = out->out_dir;
            has_out_dir = 1;
        } else if (strcmp(key, "output_file") == 0) {
            if (parse_json_string(&p, out->output_file, sizeof(out->output_file)) != 0 ||
                !miro_ego_is_valid_output_filename(out->output_file)) {
                snprintf(error, error_len, "invalid output_file value");
                return -1;
            }
        } else if (strcmp(key, "imu_sidecar") == 0) {
            if (strncmp(p, "null", 4) == 0 && !isalnum((unsigned char)p[4]) && p[4] != '_') {
                p += 4;
                out->imu_sidecar_file[0] = '\0';
                out->cfg.imu_sidecar_file = NULL;
            } else {
                if (parse_json_string(&p, out->imu_sidecar_file, sizeof(out->imu_sidecar_file)) != 0) {
                    snprintf(error, error_len, "invalid imu_sidecar value");
                    return -1;
                }
                if (out->imu_sidecar_file[0] == '\0') {
                    out->cfg.imu_sidecar_file = NULL;
                } else if (!miro_ego_is_valid_output_filename(out->imu_sidecar_file)) {
                    snprintf(error, error_len, "invalid imu_sidecar value");
                    return -1;
                } else {
                    out->cfg.imu_sidecar_file = out->imu_sidecar_file;
                }
            }
        } else if (strcmp(key, "video_layout") == 0) {
            char val[32] = {0};
            if (parse_json_string(&p, val, sizeof(val)) != 0 ||
                miro_ego_parse_video_layout(val, &out->cfg.single_sbs) != 0) {
                snprintf(error, error_len, "invalid video_layout value");
                return -1;
            }
        } else if (strcmp(key, "path_prefix") == 0) {
            if (parse_json_string(&p, out->path_prefix, sizeof(out->path_prefix)) != 0) {
                snprintf(error, error_len, "invalid path_prefix value");
                return -1;
            }
        } else if (strcmp(key, "codec") == 0) {
            char val[32] = {0};
            if (parse_json_string(&p, val, sizeof(val)) != 0 ||
                miro_ego_parse_codec(val, &out->cfg.hevc) != 0) {
                snprintf(error, error_len, "invalid codec value");
                return -1;
            }
        } else if (strcmp(key, "rc_mode") == 0) {
            char val[32] = {0};
            if (parse_json_string(&p, val, sizeof(val)) != 0 ||
                miro_ego_parse_rc_mode(val, &out->cfg.rate_control) != 0) {
                snprintf(error, error_len, "invalid rc_mode value");
                return -1;
            }
        } else if (strcmp(key, "width") == 0) {
            if (parse_json_int(&p, 4, 16384, &out->cfg.sbs_width) != 0) {
                snprintf(error, error_len, "invalid width value");
                return -1;
            }
        } else if (strcmp(key, "height") == 0) {
            if (parse_json_int(&p, 2, 16384, &out->cfg.height) != 0) {
                snprintf(error, error_len, "invalid height value");
                return -1;
            }
        } else if (strcmp(key, "fps") == 0) {
            if (parse_json_int(&p, 1, 60, &out->cfg.fps) != 0) {
                snprintf(error, error_len, "invalid fps value");
                return -1;
            }
        } else if (strcmp(key, "bitrate_kbps") == 0) {
            if (parse_json_int(&p, 1, 100000, &out->cfg.bitrate_kbps) != 0) {
                snprintf(error, error_len, "invalid bitrate_kbps value");
                return -1;
            }
        } else if (strcmp(key, "intra_period") == 0) {
            if (parse_json_int(&p, 0, 300, &out->cfg.intra_period) != 0) {
                snprintf(error, error_len, "invalid intra_period value");
                return -1;
            }
        } else if (strcmp(key, "min_qp") == 0) {
            if (parse_json_int(&p, 0, 51, &out->cfg.min_qp) != 0) {
                snprintf(error, error_len, "invalid min_qp value");
                return -1;
            }
        } else if (strcmp(key, "max_qp") == 0) {
            if (parse_json_int(&p, 0, 51, &out->cfg.max_qp) != 0) {
                snprintf(error, error_len, "invalid max_qp value");
                return -1;
            }
        } else if (strcmp(key, "intra_qp") == 0) {
            if (parse_json_int(&p, 0, 51, &out->cfg.intra_qp) != 0) {
                snprintf(error, error_len, "invalid intra_qp value");
                return -1;
            }
        } else if (strcmp(key, "initial_qp") == 0) {
            if (parse_json_int(&p, 0, 51, &out->cfg.initial_qp) != 0) {
                snprintf(error, error_len, "invalid initial_qp value");
                return -1;
            }
        } else if (strcmp(key, "vbv_ms") == 0) {
            if (parse_json_int(&p, 1, 3000, &out->cfg.vbv_ms) != 0) {
                snprintf(error, error_len, "invalid vbv_ms value");
                return -1;
            }
        } else if (strcmp(key, "fragment_frames") == 0) {
            if (parse_json_int(&p, 0, 1000000, &out->cfg.fragment_frames) != 0) {
                snprintf(error, error_len, "invalid fragment_frames value");
                return -1;
            }
            saw_fragment_frames = 1;
        } else if (strcmp(key, "segment_frames") == 0) {
            if (parse_json_int(&p, 0, 1000000, &out->cfg.segment_frames) != 0) {
                snprintf(error, error_len, "invalid segment_frames value");
                return -1;
            }
        } else if (strcmp(key, "timescale") == 0) {
            if (parse_json_int(&p, 0, 1000000, &out->cfg.timescale) != 0) {
                snprintf(error, error_len, "invalid timescale value");
                return -1;
            }
        } else if (strcmp(key, "audio_tracks") == 0) {
            if (parse_json_int(&p, 0, 1, &out->cfg.audio_tracks) != 0) {
                snprintf(error, error_len, "invalid audio_tracks value");
                return -1;
            }
        } else if (strcmp(key, "input_stall_timeout_ms") == 0) {
            if (parse_json_int(&p, 0, 60000, &out->cfg.input_stall_timeout_ms) != 0) {
                snprintf(error, error_len, "invalid input_stall_timeout_ms value");
                return -1;
            }
        } else if (strcmp(key, "sync_dir") == 0) {
            int sync_dir = 1;
            if (parse_json_bool(&p, &sync_dir) != 0) {
                snprintf(error, error_len, "invalid sync_dir value");
                return -1;
            }
            out->cfg.skip_dir_sync = sync_dir ? 0 : 1;
        } else if (strcmp(key, "fdatasync_every_fragments") == 0) {
            if (parse_json_int(&p, 0, 60, &out->cfg.fdatasync_every_fragments) != 0) {
                snprintf(error, error_len, "invalid fdatasync_every_fragments value");
                return -1;
            }
        } else {
            if (skip_json_value(&p) != 0) {
                snprintf(error, error_len, "unsupported value for key %s", key);
                return -1;
            }
        }

        skip_json_ws(&p);
        if (*p == ',') {
            p += 1;
            continue;
        }
        if (*p == '}') {
            p += 1;
            break;
        }
        snprintf(error, error_len, "expected ',' or '}' in control command");
        return -1;
    }

    skip_json_ws(&p);
    if (*p != '\0') {
        snprintf(error, error_len, "trailing characters after JSON command");
        return -1;
    }
    if (!has_cmd) {
        snprintf(error, error_len, "control command missing cmd");
        return -1;
    }
    if (strcmp(cmd_str, "start_session") == 0) {
        if (!has_out_dir) {
            snprintf(error, error_len, "start_session missing out_dir");
            return -1;
        }
        const int eff_timescale = out->cfg.timescale > 0 ? out->cfg.timescale : 48000;
        if (out->cfg.audio_tracks > 0 && eff_timescale != 48000) {
            snprintf(error, error_len, "audio_tracks requires timescale 48000");
            return -1;
        }
        if (out->cfg.imu_sidecar_file != NULL &&
            strcmp(out->cfg.imu_sidecar_file, out->output_file) == 0) {
            snprintf(error, error_len, "imu_sidecar must differ from output_file");
            return -1;
        }
        if (saw_fragment_frames) {
            out->cfg.segment_frames = out->cfg.fragment_frames;
        }
        out->kind = CTRL_CMD_START_SESSION;
        return 0;
    }
    if (strcmp(cmd_str, "abort_session") == 0) {
        out->kind = CTRL_CMD_ABORT_SESSION;
        return 0;
    }
    if (strcmp(cmd_str, "shutdown") == 0) {
        out->kind = CTRL_CMD_SHUTDOWN;
        return 0;
    }
    snprintf(error, error_len, "unknown cmd: %s", cmd_str);
    return -1;
}

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t thread;
    int lock_init;
    int cond_init;
    int thread_started;
    int shutdown;
    int busy;
    int req_pending;
    int cancel_create;
    miro_ego_pipeline_config_t req_cfg;
    miro_ego_pipeline_config_t active_cfg;
    miro_ego_warm_codecs_t *warm;
    miro_ego_warm_codecs_t *retire;
} warm_pool_t;

static void sanitize_codec_cfg(miro_ego_pipeline_config_t *dst,
                               const miro_ego_pipeline_config_t *src)
{
    *dst = *src;
    /* Never keep filesystem paths or per-session seal flags inside standby codec config. */
    dst->out_dir = NULL;
    dst->path_prefix = NULL;
    dst->output_file = NULL;
    dst->imu_sidecar_file = NULL;
    dst->skip_dir_sync = 0;
    dst->fdatasync_every_fragments = 0;
}

static int codec_cfg_matches(const miro_ego_pipeline_config_t *a,
                             const miro_ego_pipeline_config_t *b)
{
    const int a_intra = a->intra_period > 0 ? a->intra_period : a->fps;
    const int b_intra = b->intra_period > 0 ? b->intra_period : b->fps;
    return a->sbs_width == b->sbs_width &&
           a->height == b->height &&
           a->fps == b->fps &&
           a->bitrate_kbps == b->bitrate_kbps &&
           a->hevc == b->hevc &&
           a->single_sbs == b->single_sbs &&
           a->rate_control == b->rate_control &&
           a_intra == b_intra &&
           a->min_qp == b->min_qp &&
           a->max_qp == b->max_qp &&
           a->intra_qp == b->intra_qp &&
           a->initial_qp == b->initial_qp &&
           a->vbv_ms == b->vbv_ms;
}

static void *warm_pool_thread_main(void *arg)
{
#ifdef __linux__
    (void)pthread_setname_np(pthread_self(), "enc-warm");
#endif
    warm_pool_t *pool = (warm_pool_t *)arg;
    for (;;) {
        pthread_mutex_lock(&pool->lock);
        while (!pool->req_pending && pool->retire == NULL && !pool->shutdown) {
            pthread_cond_wait(&pool->cond, &pool->lock);
        }
        if (pool->shutdown) {
            pthread_mutex_unlock(&pool->lock);
            break;
        }
        miro_ego_warm_codecs_t *to_retire = pool->retire;
        pool->retire = NULL;
        miro_ego_warm_codecs_t *old_warm = NULL;
        int do_create = 0;
        miro_ego_pipeline_config_t local_cfg;
        memset(&local_cfg, 0, sizeof(local_cfg));
        if (pool->req_pending) {
            local_cfg = pool->req_cfg;
            pool->active_cfg = local_cfg;
            pool->req_pending = 0;
            pool->cancel_create = 0;
            do_create = 1;
            old_warm = pool->warm;
            pool->warm = NULL;
        }
        pool->busy = 1;
        pthread_mutex_unlock(&pool->lock);

        /* Preserve strict 1x peak ION/CMA footprint: destroy ALL spent/old codecs
         * FIRST and only THEN initialize fresh standby codecs for the next session. */
        if (to_retire != NULL) {
            miro_ego_warm_codecs_destroy(to_retire);
        }
        if (old_warm != NULL) {
            miro_ego_warm_codecs_destroy(old_warm);
        }

        miro_ego_warm_codecs_t *fresh = NULL;
        if (do_create) {
            int skip_create = 0;
            pthread_mutex_lock(&pool->lock);
            if (pool->shutdown || pool->cancel_create) {
                skip_create = 1;
                pool->cancel_create = 0;
            }
            pthread_mutex_unlock(&pool->lock);
            if (!skip_create) {
                char err[256] = {0};
                if (miro_ego_warm_codecs_create(&local_cfg, &fresh, err, sizeof(err)) != 0) {
                    fresh = NULL;
                }
            }
        }

        pthread_mutex_lock(&pool->lock);
        if (pool->shutdown) {
            pool->busy = 0;
            pthread_cond_broadcast(&pool->cond);
            pthread_mutex_unlock(&pool->lock);
            miro_ego_warm_codecs_destroy(fresh);
            break;
        }
        if (fresh != NULL) {
            miro_ego_warm_codecs_t *prev = pool->warm;
            pool->warm = fresh;
            pool->busy = 0;
            pthread_cond_broadcast(&pool->cond);
            pthread_mutex_unlock(&pool->lock);
            if (prev != NULL) {
                miro_ego_warm_codecs_destroy(prev);
            }
            continue;
        }
        pool->busy = 0;
        pthread_cond_broadcast(&pool->cond);
        pthread_mutex_unlock(&pool->lock);
    }
    return NULL;
}

static int warm_pool_init(warm_pool_t *pool, const miro_ego_pipeline_config_t *initial_cfg,
                          char *error, size_t error_len)
{
    memset(pool, 0, sizeof(*pool));
    if (pthread_mutex_init(&pool->lock, NULL) != 0) {
        snprintf(error, error_len, "warm_pool_mutex_init_failed");
        return -1;
    }
    pool->lock_init = 1;
    if (pthread_cond_init(&pool->cond, NULL) != 0) {
        snprintf(error, error_len, "warm_pool_cond_init_failed");
        return -1;
    }
    pool->cond_init = 1;

    miro_ego_pipeline_config_t codec_cfg;
    sanitize_codec_cfg(&codec_cfg, initial_cfg);
    if (miro_ego_warm_codecs_create(&codec_cfg, &pool->warm, error, error_len) != 0) {
        return -1;
    }
    /* Block SIGINT/SIGTERM while spawning the standby re-warm thread so the
     * worker inherits blocked stop signals: handle_stop_signal() can then only
     * run on the main thread (eliminating any g_active_pipeline UAF across
     * miro_ego_pipeline_close and preventing signal interruption of Hobot ioctls). */
    sigset_t block_mask, old_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGINT);
    sigaddset(&block_mask, SIGTERM);
    const int masked = (pthread_sigmask(SIG_BLOCK, &block_mask, &old_mask) == 0);
    const int create_ret = pthread_create(&pool->thread, NULL, warm_pool_thread_main, pool);
    if (masked) {
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    }
    if (create_ret != 0) {
        snprintf(error, error_len, "warm_pool_thread_start_failed");
        miro_ego_warm_codecs_destroy(pool->warm);
        pool->warm = NULL;
        return -1;
    }
    pool->thread_started = 1;
    return 0;
}

static void warm_pool_retire_and_rewarm(warm_pool_t *pool,
                                        miro_ego_warm_codecs_t *spent,
                                        const miro_ego_pipeline_config_t *cfg)
{
    miro_ego_warm_codecs_t *stale_retire = NULL;
    pthread_mutex_lock(&pool->lock);
    if (pool->shutdown) {
        pthread_mutex_unlock(&pool->lock);
        miro_ego_warm_codecs_destroy(spent);
        return;
    }
    stale_retire = pool->retire;
    pool->retire = spent;
    pool->cancel_create = 0;
    if (cfg != NULL) {
        sanitize_codec_cfg(&pool->req_cfg, cfg);
        pool->req_pending = 1;
    }
    pthread_cond_signal(&pool->cond);
    pthread_mutex_unlock(&pool->lock);
    if (stale_retire != NULL) {
        miro_ego_warm_codecs_destroy(stale_retire);
    }
}

static miro_ego_warm_codecs_t *warm_pool_take_for_config(warm_pool_t *pool,
                                                         const miro_ego_pipeline_config_t *want)
{
    pthread_mutex_lock(&pool->lock);
    /* Wait for any in-flight background codec teardown/creation so hb_mm_mc calls
     * never overlap concurrently across threads and peak ION/CMA stays strictly 1x.
     * If a pending or in-flight re-warm targets different params than `want`, cancel
     * creation so the background thread finishes retiring spent codecs immediately. */
    if (pool->req_pending && !pool->busy && !codec_cfg_matches(&pool->req_cfg, want)) {
        pool->req_pending = 0;
    }
    if (pool->busy && !codec_cfg_matches(&pool->active_cfg, want)) {
        pool->cancel_create = 1;
    }
    while (pool->busy || pool->req_pending || pool->retire != NULL) {
        pthread_cond_wait(&pool->cond, &pool->lock);
    }
    miro_ego_warm_codecs_t *warm = pool->warm;
    pool->warm = NULL;
    pthread_mutex_unlock(&pool->lock);
    return warm;
}

static void warm_pool_destroy(warm_pool_t *pool)
{
    if (pool->thread_started) {
        pthread_mutex_lock(&pool->lock);
        pool->req_pending = 0;
        pool->cancel_create = 1;
        pool->shutdown = 1;
        pthread_cond_broadcast(&pool->cond);
        pthread_mutex_unlock(&pool->lock);
        pthread_join(pool->thread, NULL);
        pool->thread_started = 0;
    }
    if (pool->retire != NULL) {
        miro_ego_warm_codecs_destroy(pool->retire);
        pool->retire = NULL;
    }
    if (pool->warm != NULL) {
        miro_ego_warm_codecs_destroy(pool->warm);
        pool->warm = NULL;
    }
    if (pool->cond_init) {
        pthread_cond_destroy(&pool->cond);
        pool->cond_init = 0;
    }
    if (pool->lock_init) {
        pthread_mutex_destroy(&pool->lock);
        pool->lock_init = 0;
    }
}

static int run_persistent_mode(const miro_ego_pipeline_config_t *base_config,
                               miro_ego_shm_ring_t *shm_ring)
{
    char error[256] = {0};
    warm_pool_t warm_pool;
    if (warm_pool_init(&warm_pool, base_config, error, sizeof(error)) != 0) {
        emit_error_event("pipeline_open_failed",
                         error[0] != '\0' ? error : "warm_pool_init_failed");
        warm_pool_destroy(&warm_pool);
        return 3;
    }

    emit("{\"event\":\"ready\"}");

    ctrl_reader_t ctrl;
    ctrl_reader_init(&ctrl, STDIN_FILENO);
    char *line = malloc(CTRL_LINE_MAX_BYTES);
    if (line == NULL) {
        emit_error_event("out_of_memory", "control line buffer");
        warm_pool_destroy(&warm_pool);
        return 4;
    }

    int exit_code = 0;
    for (;;) {
        if (g_stop_requested) {
            break;
        }
        int rrc = ctrl_reader_read_line(&ctrl, line, CTRL_LINE_MAX_BYTES, 1);
        if (rrc == 0) {
            continue;
        }
        if (rrc == -1) {
            break; /* stdin EOF */
        }
        if (rrc == -2) {
            emit_error_event("invalid_configuration", "control command line too long");
            continue;
        }
        const char *trim = line;
        skip_json_ws(&trim);
        if (*trim == '\0') {
            continue;
        }

        ctrl_command_t cmd;
        char parse_err[256] = {0};
        if (parse_ctrl_command(line, base_config, &cmd, parse_err, sizeof(parse_err)) != 0) {
            emit_error_event("invalid_configuration", parse_err);
            continue;
        }
        if (cmd.kind == CTRL_CMD_SHUTDOWN) {
            break;
        }
        if (cmd.kind == CTRL_CMD_ABORT_SESSION) {
            continue; /* already idle */
        }

        /* Start a new recording session on the shared MEGO_SHM ring. */
        if (miro_ego_shm_ring_reset(shm_ring) != MIRO_EGO_SHM_OK) {
            emit_error_event("shm_reset_failed", "failed to reset SHM ring for next session");
            exit_code = 1;
            break;
        }
        mkdir(cmd.cfg.out_dir, 0750);

        miro_ego_warm_codecs_t *warm = warm_pool_take_for_config(&warm_pool, &cmd.cfg);
        encoder_callback_ctx_t callback_ctx = {0};
        miro_ego_pipeline_t *pipeline = NULL;
        int warm_hit = 0;
        memset(error, 0, sizeof(error));
        if (miro_ego_pipeline_open_with_warm(&cmd.cfg, &warm, &warm_hit,
                                             on_fragment, on_sealed, &callback_ctx,
                                             &pipeline, error, sizeof(error)) != 0) {
            if (warm != NULL) {
                /* Config validation failed before codecs were touched; return warm codecs
                 * to the standby pool so the next valid start_session stays warm. */
                pthread_mutex_lock(&warm_pool.lock);
                if (warm_pool.warm == NULL && !warm_pool.shutdown) {
                    warm_pool.warm = warm;
                    warm = NULL;
                }
                pthread_mutex_unlock(&warm_pool.lock);
                miro_ego_warm_codecs_destroy(warm);
            }
            emit_error_event("pipeline_open_failed",
                             error[0] != '\0' ? error : "pipeline_open_failed");
            continue;
        }

        atomic_store_explicit(&g_active_pipeline, pipeline, memory_order_release);
        if (g_stop_requested) {
            miro_ego_pipeline_request_stop(pipeline);
        }
        emit("{\"event\":\"session_ready\",\"warm_hit\":%s}", warm_hit ? "true" : "false");

        const char *failure_code = NULL;
        int input_errno = 0;
        bool aborted_by_ctrl = false;
        bool shutdown_after_session = false;
        int wake_stdin = 0;
        unsigned int hot_frames_since_ctrl_check = 0u;

        for (;;) {
            if (g_stop_requested) {
                shutdown_after_session = true;
                break;
            }
            if (miro_ego_pipeline_failed(pipeline)) {
                failure_code = "pipeline_failed";
                break;
            }

            /* Non-blocking check for mid-session control commands (abort_session/shutdown).
             * In steady-state capture miro_ego_shm_ring_receive_or_fd() already monitors
             * STDIN_FILENO via wake_stdin, avoiding a redundant per-frame poll(STDIN, 0).
             * Under continuous SHM backlog, fall back to a non-blocking poll every 8 frames. */
            int ctrl_ready = wake_stdin || ctrl_reader_has_buffered(&ctrl);
            wake_stdin = 0;
            if (!ctrl_ready && hot_frames_since_ctrl_check >= CTRL_HOT_FALLBACK_POLL_INTERVAL) {
                hot_frames_since_ctrl_check = 0u;
                struct pollfd spfd;
                spfd.fd = STDIN_FILENO;
                spfd.events = POLLIN;
                spfd.revents = 0;
                if (poll(&spfd, 1, 0) > 0 &&
                    (spfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
                    ctrl_ready = 1;
                }
            }
            while (ctrl_ready) {
                int cr = ctrl_reader_read_line(&ctrl, line, CTRL_LINE_MAX_BYTES, 0);
                if (cr == -1) {
                    aborted_by_ctrl = true;
                    shutdown_after_session = true;
                    failure_code = "session_aborted";
                    break;
                }
                if (cr == -2) {
                    emit_error_event("invalid_configuration", "control command line too long");
                } else if (cr == 1) {
                    const char *trim = line;
                    skip_json_ws(&trim);
                    if (*trim != '\0') {
                        ctrl_command_t mid_cmd;
                        char mid_err[256] = {0};
                        if (parse_ctrl_command(line, base_config, &mid_cmd,
                                               mid_err, sizeof(mid_err)) != 0) {
                            emit_error_event(
                                "invalid_configuration",
                                mid_err[0] != '\0' ? mid_err : "invalid mid-session command");
                        } else if (mid_cmd.kind == CTRL_CMD_ABORT_SESSION) {
                            aborted_by_ctrl = true;
                            failure_code = "session_aborted";
                            break;
                        } else if (mid_cmd.kind == CTRL_CMD_SHUTDOWN) {
                            aborted_by_ctrl = true;
                            shutdown_after_session = true;
                            failure_code = "session_aborted";
                            break;
                        } else {
                            emit_error_event("invalid_configuration",
                                             "unexpected command while session is active");
                        }
                    }
                }
                if (cr == 0) {
                    break;
                }
                ctrl_ready = ctrl_reader_has_buffered(&ctrl);
            }
            if (aborted_by_ctrl) {
                break;
            }

            miro_ego_shm_frame_t frame;
            memset(&frame, 0, sizeof(frame));
            miro_ego_shm_status_t status = miro_ego_shm_ring_receive_or_fd(
                shm_ring, &frame, SHM_POLL_INTERVAL_MS, STDIN_FILENO, &wake_stdin);
            if (status == MIRO_EGO_SHM_TIMEOUT) {
                hot_frames_since_ctrl_check = 0u;
                continue;
            }
            if (status == MIRO_EGO_SHM_EOF) {
                break;
            }
            if (status != MIRO_EGO_SHM_OK) {
                input_errno = status == MIRO_EGO_SHM_IO_ERROR ? errno : 0;
                failure_code = status == MIRO_EGO_SHM_CORRUPT ? "shm_ring_corrupt"
                                                              : "shm_read_failed";
                break;
            }
            hot_frames_since_ctrl_check += 1u;

            int submit_ret;
            if ((frame.flags & MIRO_EGO_SHM_SLOT_FLAG_SYNC_BUNDLE) != 0u) {
                miro_ego_sync_bundle_t bundle = {
                    .frame_seq = frame.frame_seq,
                    .monotonic_ns = frame.monotonic_ns,
                    .sample_number = frame.sample_number,
                    .duration_ticks = frame.duration_ticks,
                    .pcm = frame.pcm,
                    .pcm_len = frame.pcm_len,
                    .meta_json = frame.meta,
                    .meta_len = frame.meta_len,
                };
                submit_ret = miro_ego_pipeline_submit_bundle(
                    pipeline, frame.data, (size_t)frame.payload_len, &bundle, 0);
            } else {
                submit_ret = miro_ego_pipeline_submit(
                    pipeline, frame.data, (size_t)frame.payload_len, 0);
            }
            const miro_ego_shm_status_t release_ret = miro_ego_shm_ring_release(shm_ring);

            if (submit_ret != 0) {
                if (g_stop_requested) {
                    break;
                }
                failure_code = "frame_rejected";
                break;
            }
            if (release_ret != MIRO_EGO_SHM_OK) {
                input_errno = errno;
                failure_code = "shm_release_failed";
                break;
            }
            if (atomic_exchange(&callback_ctx.stats_pending, 0) != 0) {
                miro_ego_pipeline_stats_t snapshot;
                miro_ego_pipeline_stats(pipeline, &snapshot);
                emit_stats("stats", &snapshot,
                           (unsigned long long)miro_ego_shm_ring_dropped(shm_ring));
            }
        }

        if (aborted_by_ctrl) {
            miro_ego_pipeline_abort(pipeline,
                                    shutdown_after_session ? "encoder shutting down"
                                                           : "session aborted");
        }

        const bool error_emitted = failure_code != NULL;
        if (error_emitted) {
            char input_reason[256] = {0};
            if (input_errno != 0) {
                snprintf(input_reason, sizeof(input_reason), "%s: %s",
                         failure_code, strerror(input_errno));
            }
            const char *reason = miro_ego_pipeline_error(pipeline);
            emit_error_event(failure_code, reason[0] != '\0' ? reason :
                             input_reason[0] != '\0' ? input_reason : failure_code);
        }

        /* Drain codecs, flush tail+mfra, close out_fd, sync out_dir, and emit on_sealed.
         * Detach spent Hobot codecs instead of stopping them synchronously so `done` is
         * emitted immediately once zero /data FDs remain, moving 3-way codec_stop()
         * teardown + re-warm off the Stop -> Idle critical path. */
        miro_ego_warm_codecs_t *spent_codecs = NULL;
        const int finished = miro_ego_pipeline_finish_detach_codecs(pipeline, &spent_codecs);
        miro_ego_pipeline_stats_t stats;
        miro_ego_pipeline_stats(pipeline, &stats);
        char pipeline_error_copy[256] = {0};
        snprintf(pipeline_error_copy, sizeof(pipeline_error_copy), "%s",
                 miro_ego_pipeline_error(pipeline));
        const unsigned long long dropped = (unsigned long long)miro_ego_shm_ring_dropped(shm_ring);

        atomic_store_explicit(&g_active_pipeline, NULL, memory_order_release);
        miro_ego_pipeline_close(pipeline);

        if (failure_code == NULL && finished != 0) {
            failure_code = "pipeline_failed";
        }
        if (failure_code != NULL && !error_emitted) {
            emit_error_event(failure_code,
                             pipeline_error_copy[0] != '\0' ? pipeline_error_copy : failure_code);
        }

        /* Emit `done` IMMEDIATELY (0 /data FDs open) BEFORE background codec_stop()
         * teardown and fresh codec re-warm. */
        emit_stats("done", &stats, dropped);

        if (shutdown_after_session || g_stop_requested) {
            miro_ego_warm_codecs_destroy(spent_codecs);
            spent_codecs = NULL;
            break;
        }
        /* Hand spent codecs to warm_pool so warm_pool_thread_main destroys old codecs
         * FIRST and THEN creates fresh codecs (strict 1x peak ION/CMA footprint). */
        warm_pool_retire_and_rewarm(&warm_pool, spent_codecs, &cmd.cfg);
        spent_codecs = NULL;
    }

    free(line);
    warm_pool_destroy(&warm_pool);
    return exit_code;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGINT);
    sigaddset(&sa.sa_mask, SIGTERM);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    miro_ego_pipeline_config_t config = {
        .sbs_width = 3840,
        .height = 1080,
        .fps = 30,
        .bitrate_kbps = 8192,
        .hevc = 0,
        .rate_control = 0,
        .intra_period = 0,
        .min_qp = 20,
        .max_qp = 51,
        .intra_qp = 22,
        .initial_qp = 24,
        .vbv_ms = 3000,
        .segment_frames = 0,
        .fragment_frames = 0,
        .timescale = 48000,
        .audio_tracks = 0,
        .single_sbs = 0,
        .out_dir = NULL,
        .path_prefix = "",
        .output_file = "session.mp4",
        .imu_sidecar_file = NULL,
        .split_ops = NULL,
        .preview = {0},
        .input_stall_timeout_ms = 0,
        .skip_dir_sync = 0,
        .fdatasync_every_fragments = 0,
    };

    int shm_fd = -1;
    int kick_fd = -1;
    int done_fd = -1;
    bool explicit_stdin = false;
    bool persistent = false;

    const struct {
        const char *flag;
        int *target;
    } int_options[] = {
        {"--width", &config.sbs_width},
        {"--height", &config.height},
        {"--fps", &config.fps},
        {"--bitrate-kbps", &config.bitrate_kbps},
        {"--segment-frames", &config.segment_frames},
        {"--fragment-frames", &config.fragment_frames},
        {"--timescale", &config.timescale},
        {"--audio-tracks", &config.audio_tracks},
        {"--fdatasync-every-fragments", &config.fdatasync_every_fragments},
        {"--intra-period", &config.intra_period},
        {"--min-qp", &config.min_qp},
        {"--max-qp", &config.max_qp},
        {"--intra-qp", &config.intra_qp},
        {"--initial-qp", &config.initial_qp},
        {"--vbv-ms", &config.vbv_ms},
        {"--shm-fd", &shm_fd},
        {"--kick-fd", &kick_fd},
        {"--done-fd", &done_fd},
    };

    for (int index = 1; index < argc; index += 1) {
        const char *name = argv[index];
        const bool has_value = index + 1 < argc;
        if (strcmp(name, "--stdin") == 0) {
            explicit_stdin = true;
        } else if (strcmp(name, "--persistent") == 0) {
            persistent = true;
        } else if (strcmp(name, "--no-dir-sync") == 0) {
            config.skip_dir_sync = 1;
        } else if (strcmp(name, "--codec") == 0 && has_value) {
            if (miro_ego_parse_codec(argv[++index], &config.hevc) != 0) {
                return 2;
            }
        } else if (strcmp(name, "--rc-mode") == 0 && has_value) {
            if (miro_ego_parse_rc_mode(argv[++index], &config.rate_control) != 0) {
                return 2;
            }
        } else if (strcmp(name, "--video-layout") == 0 && has_value) {
            if (miro_ego_parse_video_layout(argv[++index], &config.single_sbs) != 0) {
                return 2;
            }
        } else if (strcmp(name, "--out-dir") == 0 && has_value) {
            config.out_dir = argv[++index];
        } else if (strcmp(name, "--path-prefix") == 0 && has_value) {
            config.path_prefix = argv[++index];
        } else if (strcmp(name, "--output-file") == 0 && has_value) {
            config.output_file = argv[++index];
        } else if (strcmp(name, "--imu-sidecar") == 0 && has_value) {
            const char *val = argv[++index];
            config.imu_sidecar_file = (val != NULL && val[0] != '\0') ? val : NULL;
        } else if (has_value) {
            bool matched = false;
            for (size_t opt = 0; opt < sizeof(int_options) / sizeof(int_options[0]); opt += 1) {
                if (strcmp(name, int_options[opt].flag) == 0) {
                    *int_options[opt].target = miro_ego_parse_integer(argv[++index]);
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                usage(argv[0]);
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    const int shm_arg_count = (shm_fd >= 0 ? 1 : 0) +
                              (kick_fd >= 0 ? 1 : 0) +
                              (done_fd >= 0 ? 1 : 0);
    if ((!persistent && (config.out_dir == NULL || config.out_dir[0] == '\0')) ||
        !miro_ego_is_valid_output_filename(config.output_file) ||
        (config.imu_sidecar_file != NULL &&
         (!miro_ego_is_valid_output_filename(config.imu_sidecar_file) ||
          strcmp(config.imu_sidecar_file, config.output_file) == 0)) ||
        (persistent && (shm_arg_count != 3 || explicit_stdin)) ||
        (shm_arg_count != 0 && shm_arg_count != 3) ||
        (explicit_stdin && shm_arg_count != 0)) {
        usage(argv[0]);
        return 2;
    }
    const bool use_shm = (shm_arg_count == 3);

    if (!persistent) {
        mkdir(config.out_dir, 0750);
    }
    if (isolate_event_stream() != 0) {
        emit_error_event("event_stream_failed", "failed to isolate stdout event stream");
        return 5;
    }

    char error[256] = {0};
    miro_ego_shm_ring_t shm_ring;
    memset(&shm_ring, 0, sizeof(shm_ring));
    if (use_shm) {
        if (set_cloexec(shm_fd) != 0 ||
            set_cloexec(kick_fd) != 0 ||
            set_cloexec(done_fd) != 0) {
            emit_error_event("shm_attach_failed", "failed to mark shm descriptors FD_CLOEXEC");
            return 3;
        }
        if (miro_ego_shm_ring_attach(&shm_ring, shm_fd, kick_fd, done_fd,
                                     error, sizeof(error)) != 0) {
            emit_error_event("shm_attach_failed", error[0] != '\0' ? error : "shm_attach_failed");
            return 3;
        }
    }

    if (persistent) {
        int rc = run_persistent_mode(&config, &shm_ring);
        disarm_stop_signals();
        miro_ego_shm_ring_detach(&shm_ring);
        if (event_stream != NULL) {
            fclose(event_stream);
            event_stream = NULL;
        }
        return rc;
    }

    encoder_callback_ctx_t callback_ctx = {0};
    miro_ego_pipeline_t *pipeline = NULL;
    if (miro_ego_pipeline_open(&config, on_fragment, on_sealed, &callback_ctx, &pipeline,
                               error, sizeof(error)) != 0) {
        if (use_shm) {
            miro_ego_shm_ring_detach(&shm_ring);
        }
        emit_error_event("pipeline_open_failed", error);
        return 3;
    }
    atomic_store_explicit(&g_active_pipeline, pipeline, memory_order_release);
    if (g_stop_requested) {
        miro_ego_pipeline_request_stop(pipeline);
    }
    emit("{\"event\":\"ready\"}");

    const char *failure_code = NULL;
    int input_errno = 0;
    unsigned char *payload = NULL;

    if (use_shm) {
        for (;;) {
            if (g_stop_requested) {
                break;
            }
            if (miro_ego_pipeline_failed(pipeline)) {
                failure_code = "pipeline_failed";
                break;
            }
            miro_ego_shm_frame_t frame;
            memset(&frame, 0, sizeof(frame));
            miro_ego_shm_status_t status =
                miro_ego_shm_ring_receive(&shm_ring, &frame, SHM_POLL_INTERVAL_MS);
            if (status == MIRO_EGO_SHM_TIMEOUT) {
                continue;
            }
            if (status == MIRO_EGO_SHM_EOF) {
                break;
            }
            if (status != MIRO_EGO_SHM_OK) {
                input_errno = status == MIRO_EGO_SHM_IO_ERROR ? errno : 0;
                failure_code = status == MIRO_EGO_SHM_CORRUPT ? "shm_ring_corrupt"
                                                              : "shm_read_failed";
                break;
            }

            /* Zero-copy submit directly from mapped memfd slot into JPU DMA buffer. */
            int submit_ret;
            if ((frame.flags & MIRO_EGO_SHM_SLOT_FLAG_SYNC_BUNDLE) != 0u) {
                miro_ego_sync_bundle_t bundle = {
                    .frame_seq = frame.frame_seq,
                    .monotonic_ns = frame.monotonic_ns,
                    .sample_number = frame.sample_number,
                    .duration_ticks = frame.duration_ticks,
                    .pcm = frame.pcm,
                    .pcm_len = frame.pcm_len,
                    .meta_json = frame.meta,
                    .meta_len = frame.meta_len,
                };
                submit_ret = miro_ego_pipeline_submit_bundle(
                    pipeline, frame.data, (size_t)frame.payload_len, &bundle, 0);
            } else {
                submit_ret = miro_ego_pipeline_submit(
                    pipeline, frame.data, (size_t)frame.payload_len, 0);
            }
            const miro_ego_shm_status_t release_ret = miro_ego_shm_ring_release(&shm_ring);

            if (submit_ret != 0) {
                if (g_stop_requested) {
                    break;
                }
                failure_code = "frame_rejected";
                break;
            }
            if (release_ret != MIRO_EGO_SHM_OK) {
                input_errno = errno;
                failure_code = "shm_release_failed";
                break;
            }
            if (atomic_exchange(&callback_ctx.stats_pending, 0) != 0) {
                miro_ego_pipeline_stats_t snapshot;
                miro_ego_pipeline_stats(pipeline, &snapshot);
                emit_stats("stats", &snapshot,
                           (unsigned long long)miro_ego_shm_ring_dropped(&shm_ring));
            }
        }
    } else {
        payload = malloc(MAX_FRAME_BYTES);
        if (payload == NULL) {
            emit_error_event("out_of_memory", "frame buffer");
            disarm_stop_signals();
            miro_ego_pipeline_close(pipeline);
            return 4;
        }
        for (;;) {
            if (g_stop_requested) {
                break;
            }
            uint32_t header[2];
            input_result_t input_result = read_exact(header, sizeof(header));
            if (input_result == INPUT_EOF || input_result == INPUT_STOPPED) {
                break;
            }
            if (input_result != INPUT_COMPLETE) {
                if (g_stop_requested) {
                    break;
                }
                input_errno = input_result == INPUT_ERROR ? errno : 0;
                failure_code = input_result == INPUT_ERROR ? "frame_read_failed"
                                                           : "frame_header_truncated";
                break;
            }
            if (header[0] != STDIN_FRAME_MAGIC) {
                failure_code = "frame_framing_lost";
                break;
            }
            const uint32_t length = header[1];
            if (length == 0u) {
                break;
            }
            if (length > MAX_FRAME_BYTES) {
                failure_code = "frame_too_large";
                break;
            }
            input_result = read_exact(payload, length);
            if (input_result != INPUT_COMPLETE) {
                if (g_stop_requested) {
                    break;
                }
                input_errno = input_result == INPUT_ERROR ? errno : 0;
                failure_code = input_result == INPUT_ERROR ? "frame_read_failed"
                                                           : "frame_truncated";
                break;
            }
            if (miro_ego_pipeline_submit(pipeline, payload, length, 0) != 0) {
                if (g_stop_requested) {
                    break;
                }
                /* Fail closed: a frame that cannot enter the codec ends the take. */
                failure_code = "frame_rejected";
                break;
            }
            if (atomic_exchange(&callback_ctx.stats_pending, 0) != 0) {
                miro_ego_pipeline_stats_t snapshot;
                miro_ego_pipeline_stats(pipeline, &snapshot);
                emit_stats("stats", &snapshot, 0ULL);
            }
        }
    }

    /* Preserve the causal error before filesystem drain can take seconds or
     * the owner times out and terminates us. Segment events remain atomic. */
    const bool error_emitted = failure_code != NULL;
    if (error_emitted) {
        char input_reason[256] = {0};
        if (input_errno != 0) {
            snprintf(input_reason, sizeof(input_reason), "%s: %s",
                     failure_code, strerror(input_errno));
        }
        const char *reason = miro_ego_pipeline_error(pipeline);
        emit_error_event(failure_code, reason[0] != '\0' ? reason :
                         input_reason[0] != '\0' ? input_reason : failure_code);
    }

    const int finished = miro_ego_pipeline_finish(pipeline);
    miro_ego_pipeline_stats_t stats;
    miro_ego_pipeline_stats(pipeline, &stats);
    const char *pipeline_error = miro_ego_pipeline_error(pipeline);
    const unsigned long long dropped =
        use_shm ? (unsigned long long)miro_ego_shm_ring_dropped(&shm_ring) : 0ULL;

    if (failure_code == NULL && finished != 0) {
        failure_code = "pipeline_failed";
    }
    if (failure_code != NULL && !error_emitted) {
        emit_error_event(failure_code,
                         pipeline_error[0] != '\0' ? pipeline_error : failure_code);
    }
    emit_stats("done", &stats, dropped);

    free(payload);
    disarm_stop_signals();
    miro_ego_pipeline_close(pipeline);
    if (use_shm) {
        miro_ego_shm_ring_detach(&shm_ring);
    }
    if (event_stream != NULL) {
        fclose(event_stream);
        event_stream = NULL;
    }
    return failure_code == NULL ? 0 : 1;
}
