#define _GNU_SOURCE
#include "miro_ego_shm_ring.h"

#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void set_error(char *error, size_t error_len, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void set_error(char *error, size_t error_len, const char *fmt, ...)
{
    if (error == NULL || error_len == 0) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(error, error_len, fmt, args);
    va_end(args);
}

static int is_valid_slot_count(uint32_t slot_count)
{
    return slot_count >= MIRO_EGO_SHM_MIN_SLOTS &&
           slot_count <= MIRO_EGO_SHM_MAX_SLOTS &&
           (slot_count & (slot_count - 1u)) == 0u;
}

uint64_t miro_ego_shm_required_size(uint32_t slot_count, uint32_t slot_capacity)
{
    if (!is_valid_slot_count(slot_count) ||
        slot_capacity == 0u ||
        slot_capacity > MIRO_EGO_SHM_MAX_SLOT_CAPACITY) {
        return 0u;
    }
    const uint64_t data_offset = miro_ego_shm_data_offset(slot_count);
    const uint64_t data_bytes = (uint64_t)slot_count * (uint64_t)slot_capacity;
    if (data_bytes > UINT64_MAX - data_offset) {
        return 0u;
    }
    return data_offset + data_bytes;
}

static int signal_eventfd(int fd)
{
    const uint64_t one = 1ULL;
    for (;;) {
        ssize_t written = write(fd, &one, sizeof(one));
        if (written == (ssize_t)sizeof(one)) {
            return 0;
        }
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                /* Non-blocking eventfd counter already saturated; peer is woken. */
                return 0;
            }
            return -1;
        }
        errno = EIO;
        return -1;
    }
}

static int drain_eventfd_nonblock(int fd)
{
    if (fd < 0) {
        return 0;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            return 0;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            errno = EIO;
            return -1;
        }
        uint64_t value = 0;
        ssize_t got = read(fd, &value, sizeof(value));
        if (got == (ssize_t)sizeof(value)) {
            return 0;
        }
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                return 0;
            }
            return -1;
        }
        errno = EIO;
        return -1;
    }
}

static int compute_deadline(int timeout_ms, struct timespec *deadline)
{
    if (clock_gettime(CLOCK_MONOTONIC, deadline) != 0) {
        return -1;
    }
    deadline->tv_sec += timeout_ms / 1000;
    deadline->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec += 1;
        deadline->tv_nsec -= 1000000000L;
    }
    return 0;
}

static int remaining_ms_until(const struct timespec *deadline, int *out_ms)
{
    struct timespec now = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    long long rem_ns =
        ((long long)deadline->tv_sec - (long long)now.tv_sec) * 1000000000LL +
        ((long long)deadline->tv_nsec - (long long)now.tv_nsec);
    if (rem_ns <= 0) {
        *out_ms = 0;
        return 0;
    }
    long long rem_ms = (rem_ns + 999999LL) / 1000000LL;
    *out_ms = rem_ms > (long long)INT32_MAX ? INT32_MAX : (int)rem_ms;
    return 0;
}

static int poll_wake_fd_nonblock(int wake_fd, int *wake_fd_ready)
{
    if (wake_fd < 0) {
        return 0;
    }
    struct pollfd pfd;
    pfd.fd = wake_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            if (wake_fd_ready != NULL) {
                *wake_fd_ready = 1;
            }
            return 1;
        }
        return 0;
    }
}

static int wait_eventfd_or_fd_until(int fd, const struct timespec *deadline,
                                    int wake_fd, int *wake_fd_ready)
{
    if (wake_fd_ready != NULL) {
        *wake_fd_ready = 0;
    }
    struct pollfd pfds[2];
    nfds_t nfds = 1;
    pfds[0].fd = fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    if (wake_fd >= 0) {
        pfds[1].fd = wake_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        nfds = 2;
    }

    int ret;
    for (;;) {
        int wait_ms = -1;
        if (deadline != NULL) {
            if (remaining_ms_until(deadline, &wait_ms) != 0) {
                return -1;
            }
            if (wait_ms <= 0) {
                ret = 0;
                break;
            }
        }
        pfds[0].revents = 0;
        if (nfds == 2) {
            pfds[1].revents = 0;
        }
        ret = poll(pfds, nfds, wait_ms);
        if (ret >= 0 || errno != EINTR) {
            break;
        }
    }

    if (ret < 0) {
        return -1;
    }
    if (ret == 0) {
        return 0; /* timeout */
    }
    if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
        if (wake_fd_ready != NULL) {
            *wake_fd_ready = 1;
        }
        return 2; /* control fd ready */
    }
    if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        errno = EIO;
        return -1;
    }

    uint64_t value = 0;
    for (;;) {
        ssize_t got = read(fd, &value, sizeof(value));
        if (got == (ssize_t)sizeof(value)) {
            return 1;
        }
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                /* Already drained on a non-blocking eventfd; re-check indices. */
                return 1;
            }
            return -1;
        }
        errno = EIO;
        return -1;
    }
}

static int wait_eventfd_until(int fd, const struct timespec *deadline)
{
    return wait_eventfd_or_fd_until(fd, deadline, -1, NULL);
}

int miro_ego_shm_ring_attach(miro_ego_shm_ring_t *ring, int shm_fd, int kick_fd,
                             int done_fd, char *error, size_t error_len)
{
    if (ring == NULL || shm_fd < 0 || kick_fd < 0 || done_fd < 0) {
        set_error(error, error_len, "invalid_shm_fd");
        return -1;
    }
    if (shm_fd == kick_fd || shm_fd == done_fd || kick_fd == done_fd) {
        set_error(error, error_len, "duplicate_shm_fd");
        return -1;
    }
    memset(ring, 0, sizeof(*ring));
    ring->shm_fd = -1;
    ring->kick_fd = -1;
    ring->done_fd = -1;

    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(shm_fd, &st) != 0) {
        set_error(error, error_len, "shm_fstat_failed: %s", strerror(errno));
        return -1;
    }
    if (st.st_size < (off_t)MIRO_EGO_SHM_HEADER_SIZE) {
        set_error(error, error_len, "shm_too_small: size=%lld", (long long)st.st_size);
        return -1;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        set_error(error, error_len, "shm_size_overflow");
        return -1;
    }

    const size_t map_size = (size_t)st.st_size;
    void *mapped = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (mapped == MAP_FAILED) {
        set_error(error, error_len, "shm_mmap_failed: %s", strerror(errno));
        return -1;
    }

    miro_ego_shm_header_t *hdr = (miro_ego_shm_header_t *)mapped;
    if (memcmp(hdr->magic, MIRO_EGO_SHM_MAGIC, MIRO_EGO_SHM_MAGIC_LEN) != 0) {
        set_error(error, error_len, "shm_bad_magic");
        munmap(mapped, map_size);
        return -1;
    }
    if (hdr->version != MIRO_EGO_SHM_VERSION) {
        set_error(error, error_len, "shm_unsupported_version: %u", hdr->version);
        munmap(mapped, map_size);
        return -1;
    }

    const uint32_t slot_count = hdr->slot_count;
    const uint32_t slot_capacity = hdr->slot_capacity;
    if (!is_valid_slot_count(slot_count)) {
        set_error(error, error_len, "shm_invalid_slot_count: %u", slot_count);
        munmap(mapped, map_size);
        return -1;
    }
    if (slot_capacity == 0u || slot_capacity > MIRO_EGO_SHM_MAX_SLOT_CAPACITY) {
        set_error(error, error_len, "shm_invalid_slot_capacity: %u", slot_capacity);
        munmap(mapped, map_size);
        return -1;
    }

    const uint64_t required = miro_ego_shm_required_size(slot_count, slot_capacity);
    if (required == 0u || (uint64_t)map_size < required) {
        set_error(error, error_len, "shm_truncated: map_size=%zu required=%llu",
                  map_size, (unsigned long long)required);
        munmap(mapped, map_size);
        return -1;
    }

    const uint64_t read_idx = atomic_load_explicit(&hdr->read_idx, memory_order_acquire);
    const uint64_t write_idx = atomic_load_explicit(&hdr->write_idx, memory_order_acquire);
    if (write_idx < read_idx || (write_idx - read_idx) > (uint64_t)slot_count) {
        set_error(error, error_len, "shm_corrupt_indices: read=%llu write=%llu slots=%u",
                  (unsigned long long)read_idx, (unsigned long long)write_idx, slot_count);
        munmap(mapped, map_size);
        return -1;
    }

    ring->base = (uint8_t *)mapped;
    ring->map_size = map_size;
    ring->header = hdr;
    ring->slots = (miro_ego_shm_slot_t *)(ring->base + MIRO_EGO_SHM_HEADER_SIZE);
    ring->slot_count = slot_count;
    ring->slot_mask = slot_count - 1u;
    ring->slot_capacity = slot_capacity;
    ring->data_offset = miro_ego_shm_data_offset(slot_count);
    ring->shm_fd = shm_fd;
    ring->kick_fd = kick_fd;
    ring->done_fd = done_fd;
    ring->in_flight = 0;
    return 0;
}

void miro_ego_shm_ring_detach(miro_ego_shm_ring_t *ring)
{
    if (ring == NULL) {
        return;
    }
    if (ring->base != NULL && ring->map_size > 0) {
        munmap(ring->base, ring->map_size);
    }
    memset(ring, 0, sizeof(*ring));
    ring->shm_fd = -1;
    ring->kick_fd = -1;
    ring->done_fd = -1;
}

miro_ego_shm_status_t miro_ego_shm_ring_receive_or_fd(miro_ego_shm_ring_t *ring,
                                                      miro_ego_shm_frame_t *frame,
                                                      int timeout_ms,
                                                      int wake_fd,
                                                      int *wake_fd_ready)
{
    if (wake_fd_ready != NULL) {
        *wake_fd_ready = 0;
    }
    if (ring == NULL || ring->header == NULL || frame == NULL || ring->in_flight) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }

    struct timespec deadline = {0};
    const int has_deadline = (timeout_ms > 0);
    if (has_deadline && compute_deadline(timeout_ms, &deadline) != 0) {
        return MIRO_EGO_SHM_IO_ERROR;
    }

    for (;;) {
        const uint64_t read_idx =
            atomic_load_explicit(&ring->header->read_idx, memory_order_relaxed);
        const uint64_t write_idx =
            atomic_load_explicit(&ring->header->write_idx, memory_order_acquire);

        if (write_idx < read_idx || (write_idx - read_idx) > (uint64_t)ring->slot_count) {
            return MIRO_EGO_SHM_CORRUPT;
        }

        if (read_idx < write_idx) {
            const uint64_t slot_idx = read_idx & (uint64_t)ring->slot_mask;
            const miro_ego_shm_slot_t desc = ring->slots[slot_idx];
            const uint64_t expected_offset =
                ring->data_offset + slot_idx * (uint64_t)ring->slot_capacity;

            if (desc.payload_len == 0u ||
                desc.payload_len > ring->slot_capacity ||
                desc.data_offset != expected_offset ||
                expected_offset > (uint64_t)ring->map_size ||
                (uint64_t)desc.payload_len > (uint64_t)ring->map_size - expected_offset) {
                return MIRO_EGO_SHM_CORRUPT;
            }

            if ((desc.flags & MIRO_EGO_SHM_SLOT_FLAG_SYNC_BUNDLE) != 0u) {
                if (desc.pcm_len > 0u) {
                    if (desc.pcm_offset < desc.payload_len ||
                        desc.pcm_offset > ring->slot_capacity ||
                        desc.pcm_len > ring->slot_capacity - desc.pcm_offset ||
                        (desc.pcm_len % 4u) != 0u) {
                        return MIRO_EGO_SHM_CORRUPT;
                    }
                }
                if (desc.meta_len > 0u) {
                    const uint64_t min_meta_off = (desc.pcm_len > 0u)
                                                      ? (uint64_t)desc.pcm_offset + (uint64_t)desc.pcm_len
                                                      : (uint64_t)desc.payload_len;
                    if ((uint64_t)desc.meta_offset < min_meta_off ||
                        desc.meta_offset > ring->slot_capacity ||
                        desc.meta_len > ring->slot_capacity - desc.meta_offset) {
                        return MIRO_EGO_SHM_CORRUPT;
                    }
                }
                frame->sample_number = desc.sample_number;
                frame->duration_ticks = desc.duration_ticks;
                frame->pcm = desc.pcm_len > 0u ? (ring->base + desc.data_offset + desc.pcm_offset) : NULL;
                frame->pcm_len = desc.pcm_len;
                frame->meta = desc.meta_len > 0u ? (ring->base + desc.data_offset + desc.meta_offset) : NULL;
                frame->meta_len = desc.meta_len;
            } else {
                frame->sample_number = 0u;
                frame->duration_ticks = 0u;
                frame->pcm = NULL;
                frame->pcm_len = 0u;
                frame->meta = NULL;
                frame->meta_len = 0u;
            }

            frame->data = ring->base + desc.data_offset;
            frame->payload_len = desc.payload_len;
            frame->flags = desc.flags;
            frame->frame_seq = desc.frame_seq;
            frame->monotonic_ns = desc.monotonic_ns;
            frame->slot_index = slot_idx;
            ring->in_flight = 1;
            return MIRO_EGO_SHM_OK;
        }

        const uint32_t flags =
            atomic_load_explicit(&ring->header->flags, memory_order_acquire);
        if ((flags & MIRO_EGO_SHM_FLAG_EOF) != 0u) {
            /* Re-check write_idx after observing EOF so no trailing frame is missed. */
            const uint64_t final_write =
                atomic_load_explicit(&ring->header->write_idx, memory_order_acquire);
            if (final_write < read_idx ||
                (final_write - read_idx) > (uint64_t)ring->slot_count) {
                return MIRO_EGO_SHM_CORRUPT;
            }
            if (read_idx < final_write) {
                continue;
            }
            return MIRO_EGO_SHM_EOF;
        }

        if (timeout_ms == 0) {
            if (poll_wake_fd_nonblock(wake_fd, wake_fd_ready) < 0) {
                return MIRO_EGO_SHM_IO_ERROR;
            }
            return MIRO_EGO_SHM_TIMEOUT;
        }
        if (has_deadline) {
            int rem_ms = 0;
            if (remaining_ms_until(&deadline, &rem_ms) != 0) {
                return MIRO_EGO_SHM_IO_ERROR;
            }
            if (rem_ms <= 0) {
                return MIRO_EGO_SHM_TIMEOUT;
            }
        }

        /* Publish consumer_waiting with SeqCst before re-checking write_idx/flags so
         * a concurrent producer cannot skip kick_fd signaling (Dekker pair). */
        atomic_store_explicit(&ring->header->consumer_waiting, 1u, memory_order_seq_cst);
        const uint64_t recheck_write =
            atomic_load_explicit(&ring->header->write_idx, memory_order_seq_cst);
        const uint32_t recheck_flags =
            atomic_load_explicit(&ring->header->flags, memory_order_seq_cst);
        if (recheck_write != read_idx || (recheck_flags & MIRO_EGO_SHM_FLAG_EOF) != 0u) {
            atomic_store_explicit(&ring->header->consumer_waiting, 0u, memory_order_relaxed);
            continue;
        }

        int wait_ret = wait_eventfd_or_fd_until(ring->kick_fd,
                                                has_deadline ? &deadline : NULL,
                                                wake_fd, wake_fd_ready);
        atomic_store_explicit(&ring->header->consumer_waiting, 0u, memory_order_relaxed);
        if (wait_ret < 0) {
            return MIRO_EGO_SHM_IO_ERROR;
        }
        if (wait_ret == 2) {
            return MIRO_EGO_SHM_TIMEOUT;
        }
        if (wait_ret == 0) {
            /* Final check before reporting timeout in case producer raced poll(). */
            const uint64_t check_write =
                atomic_load_explicit(&ring->header->write_idx, memory_order_acquire);
            const uint32_t check_flags =
                atomic_load_explicit(&ring->header->flags, memory_order_acquire);
            if (check_write != read_idx || (check_flags & MIRO_EGO_SHM_FLAG_EOF) != 0u) {
                continue;
            }
            return MIRO_EGO_SHM_TIMEOUT;
        }
    }
}

miro_ego_shm_status_t miro_ego_shm_ring_receive(miro_ego_shm_ring_t *ring,
                                                miro_ego_shm_frame_t *frame,
                                                int timeout_ms)
{
    return miro_ego_shm_ring_receive_or_fd(ring, frame, timeout_ms, -1, NULL);
}

miro_ego_shm_status_t miro_ego_shm_ring_release(miro_ego_shm_ring_t *ring)
{
    if (ring == NULL || ring->header == NULL || !ring->in_flight) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }
    const uint64_t read_idx =
        atomic_load_explicit(&ring->header->read_idx, memory_order_relaxed);
    atomic_store_explicit(&ring->header->read_idx, read_idx + 1ULL, memory_order_seq_cst);
    ring->in_flight = 0;

    if (atomic_load_explicit(&ring->header->producer_waiting, memory_order_seq_cst) != 0u) {
        if (signal_eventfd(ring->done_fd) != 0) {
            return MIRO_EGO_SHM_IO_ERROR;
        }
    }
    return MIRO_EGO_SHM_OK;
}

miro_ego_shm_status_t miro_ego_shm_ring_reset(miro_ego_shm_ring_t *ring)
{
    if (ring == NULL || ring->header == NULL || ring->slots == NULL) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }
    if (drain_eventfd_nonblock(ring->kick_fd) != 0 ||
        drain_eventfd_nonblock(ring->done_fd) != 0) {
        return MIRO_EGO_SHM_IO_ERROR;
    }
    for (uint32_t i = 0; i < ring->slot_count; i += 1u) {
        memset(&ring->slots[i], 0, sizeof(ring->slots[i]));
        ring->slots[i].data_offset =
            ring->data_offset + (uint64_t)i * (uint64_t)ring->slot_capacity;
    }
    ring->in_flight = 0;
    atomic_store_explicit(&ring->header->write_idx, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->header->read_idx, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->header->dropped_frames, 0ULL, memory_order_release);
    atomic_store_explicit(&ring->header->consumer_waiting, 0u, memory_order_release);
    atomic_store_explicit(&ring->header->producer_waiting, 0u, memory_order_release);
    atomic_store_explicit(&ring->header->flags, 0u, memory_order_release);
    return MIRO_EGO_SHM_OK;
}

uint64_t miro_ego_shm_ring_dropped(const miro_ego_shm_ring_t *ring)
{
    if (ring == NULL || ring->header == NULL) {
        return 0u;
    }
    return atomic_load_explicit(&ring->header->dropped_frames, memory_order_relaxed);
}

int miro_ego_shm_ring_init_fd(miro_ego_shm_ring_t *ring, int shm_fd, int kick_fd,
                              int done_fd, uint32_t slot_count, uint32_t slot_capacity,
                              char *error, size_t error_len)
{
    if (ring == NULL || shm_fd < 0 || kick_fd < 0 || done_fd < 0) {
        set_error(error, error_len, "invalid_shm_fd");
        return -1;
    }
    const uint64_t total_size = miro_ego_shm_required_size(slot_count, slot_capacity);
    if (total_size == 0u || total_size > (uint64_t)SIZE_MAX) {
        set_error(error, error_len, "invalid_shm_geometry: slots=%u capacity=%u",
                  slot_count, slot_capacity);
        return -1;
    }
    if (ftruncate(shm_fd, (off_t)total_size) != 0) {
        set_error(error, error_len, "shm_ftruncate_failed: %s", strerror(errno));
        return -1;
    }

    void *mapped = mmap(NULL, (size_t)total_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (mapped == MAP_FAILED) {
        set_error(error, error_len, "shm_mmap_failed: %s", strerror(errno));
        return -1;
    }
    memset(mapped, 0, MIRO_EGO_SHM_HEADER_SIZE + (size_t)slot_count * MIRO_EGO_SHM_SLOT_SIZE);

    miro_ego_shm_header_t *hdr = (miro_ego_shm_header_t *)mapped;
    memcpy(hdr->magic, MIRO_EGO_SHM_MAGIC, MIRO_EGO_SHM_MAGIC_LEN);
    hdr->version = MIRO_EGO_SHM_VERSION;
    hdr->slot_count = slot_count;
    hdr->slot_capacity = slot_capacity;
    atomic_init(&hdr->flags, 0u);
    atomic_init(&hdr->write_idx, 0ULL);
    atomic_init(&hdr->read_idx, 0ULL);
    atomic_init(&hdr->dropped_frames, 0ULL);
    atomic_init(&hdr->consumer_waiting, 0u);
    atomic_init(&hdr->producer_waiting, 0u);

    const uint64_t data_offset = miro_ego_shm_data_offset(slot_count);
    miro_ego_shm_slot_t *slots =
        (miro_ego_shm_slot_t *)((uint8_t *)mapped + MIRO_EGO_SHM_HEADER_SIZE);
    for (uint32_t i = 0; i < slot_count; i += 1) {
        slots[i].data_offset = data_offset + (uint64_t)i * (uint64_t)slot_capacity;
    }

    munmap(mapped, (size_t)total_size);
    return miro_ego_shm_ring_attach(ring, shm_fd, kick_fd, done_fd, error, error_len);
}

static miro_ego_shm_status_t push_slot_internal(miro_ego_shm_ring_t *ring,
                                                const uint8_t *payload,
                                                uint32_t payload_len,
                                                const uint8_t *pcm,
                                                uint32_t pcm_len,
                                                const uint8_t *meta,
                                                uint32_t meta_len,
                                                uint64_t frame_seq,
                                                uint64_t monotonic_ns,
                                                uint64_t sample_number,
                                                uint32_t duration_ticks,
                                                uint32_t flags,
                                                int timeout_ms)
{
    if (ring == NULL || ring->header == NULL || payload == NULL || payload_len == 0u) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }
    if ((pcm_len > 0u && pcm == NULL) || (meta_len > 0u && meta == NULL)) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }
    const uint64_t pcm_off = payload_len;
    const uint64_t meta_off = pcm_off + (uint64_t)pcm_len;
    const uint64_t total_len = meta_off + (uint64_t)meta_len;
    if (total_len > (uint64_t)ring->slot_capacity) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }

    struct timespec deadline = {0};
    const int has_deadline = (timeout_ms > 0);
    if (has_deadline && compute_deadline(timeout_ms, &deadline) != 0) {
        return MIRO_EGO_SHM_IO_ERROR;
    }

    for (;;) {
        const uint32_t hdr_flags =
            atomic_load_explicit(&ring->header->flags, memory_order_acquire);
        if ((hdr_flags & MIRO_EGO_SHM_FLAG_EOF) != 0u) {
            return MIRO_EGO_SHM_EOF;
        }
        const uint64_t write_idx =
            atomic_load_explicit(&ring->header->write_idx, memory_order_relaxed);
        const uint64_t read_idx =
            atomic_load_explicit(&ring->header->read_idx, memory_order_acquire);

        if (write_idx < read_idx || (write_idx - read_idx) > (uint64_t)ring->slot_count) {
            return MIRO_EGO_SHM_CORRUPT;
        }
        if ((write_idx - read_idx) < (uint64_t)ring->slot_count) {
            const uint64_t slot_idx = write_idx & (uint64_t)ring->slot_mask;
            const uint64_t offset =
                ring->data_offset + slot_idx * (uint64_t)ring->slot_capacity;
            memcpy(ring->base + offset, payload, payload_len);
            if (pcm_len > 0u) {
                memcpy(ring->base + offset + pcm_off, pcm, pcm_len);
            }
            if (meta_len > 0u) {
                memcpy(ring->base + offset + meta_off, meta, meta_len);
            }

            miro_ego_shm_slot_t *slot = &ring->slots[slot_idx];
            slot->frame_seq = frame_seq;
            slot->monotonic_ns = monotonic_ns;
            slot->payload_len = payload_len;
            slot->flags = flags;
            slot->data_offset = offset;
            slot->sample_number = sample_number;
            slot->duration_ticks = duration_ticks;
            slot->pcm_offset = (uint32_t)pcm_off;
            slot->pcm_len = pcm_len;
            slot->meta_offset = (uint32_t)meta_off;
            slot->meta_len = meta_len;
            slot->reserved = 0u;

            atomic_store_explicit(&ring->header->write_idx, write_idx + 1ULL,
                                  memory_order_seq_cst);
            if (atomic_load_explicit(&ring->header->consumer_waiting, memory_order_seq_cst) != 0u) {
                if (signal_eventfd(ring->kick_fd) != 0) {
                    return MIRO_EGO_SHM_IO_ERROR;
                }
            }
            return MIRO_EGO_SHM_OK;
        }

        if (timeout_ms == 0) {
            atomic_fetch_add_explicit(&ring->header->dropped_frames, 1ULL,
                                      memory_order_relaxed);
            return MIRO_EGO_SHM_FULL;
        }
        if (has_deadline) {
            int rem_ms = 0;
            if (remaining_ms_until(&deadline, &rem_ms) != 0) {
                return MIRO_EGO_SHM_IO_ERROR;
            }
            if (rem_ms <= 0) {
                atomic_fetch_add_explicit(&ring->header->dropped_frames, 1ULL,
                                          memory_order_relaxed);
                return MIRO_EGO_SHM_TIMEOUT;
            }
        }

        atomic_store_explicit(&ring->header->producer_waiting, 1u, memory_order_seq_cst);
        const uint32_t recheck_flags =
            atomic_load_explicit(&ring->header->flags, memory_order_seq_cst);
        const uint64_t recheck_read =
            atomic_load_explicit(&ring->header->read_idx, memory_order_seq_cst);
        if ((recheck_flags & MIRO_EGO_SHM_FLAG_EOF) != 0u ||
            write_idx < recheck_read ||
            (write_idx - recheck_read) < (uint64_t)ring->slot_count) {
            atomic_store_explicit(&ring->header->producer_waiting, 0u, memory_order_relaxed);
            continue;
        }

        int wait_ret = wait_eventfd_until(ring->done_fd, has_deadline ? &deadline : NULL);
        atomic_store_explicit(&ring->header->producer_waiting, 0u, memory_order_relaxed);
        if (wait_ret < 0) {
            return MIRO_EGO_SHM_IO_ERROR;
        }
        if (wait_ret == 0) {
            const uint64_t check_read =
                atomic_load_explicit(&ring->header->read_idx, memory_order_acquire);
            if (write_idx >= check_read &&
                (write_idx - check_read) < (uint64_t)ring->slot_count) {
                continue;
            }
            atomic_fetch_add_explicit(&ring->header->dropped_frames, 1ULL,
                                      memory_order_relaxed);
            return MIRO_EGO_SHM_TIMEOUT;
        }
    }
}

miro_ego_shm_status_t miro_ego_shm_ring_push(miro_ego_shm_ring_t *ring,
                                             const uint8_t *payload,
                                             uint32_t payload_len,
                                             uint64_t frame_seq,
                                             uint64_t monotonic_ns,
                                             uint32_t flags,
                                             int timeout_ms)
{
    return push_slot_internal(ring, payload, payload_len, NULL, 0u, NULL, 0u,
                              frame_seq, monotonic_ns, 0ULL, 0u, flags, timeout_ms);
}

miro_ego_shm_status_t miro_ego_shm_ring_push_bundle(miro_ego_shm_ring_t *ring,
                                                    const uint8_t *jpeg,
                                                    uint32_t jpeg_len,
                                                    const uint8_t *pcm,
                                                    uint32_t pcm_len,
                                                    const uint8_t *meta,
                                                    uint32_t meta_len,
                                                    uint64_t frame_seq,
                                                    uint64_t monotonic_ns,
                                                    uint64_t sample_number,
                                                    uint32_t duration_ticks,
                                                    int timeout_ms)
{
    return push_slot_internal(ring, jpeg, jpeg_len, pcm, pcm_len, meta, meta_len,
                              frame_seq, monotonic_ns, sample_number, duration_ticks,
                              MIRO_EGO_SHM_SLOT_FLAG_SYNC_BUNDLE, timeout_ms);
}

miro_ego_shm_status_t miro_ego_shm_ring_set_eof(miro_ego_shm_ring_t *ring)
{
    if (ring == NULL || ring->header == NULL) {
        return MIRO_EGO_SHM_INVALID_ARG;
    }
    atomic_fetch_or_explicit(&ring->header->flags, MIRO_EGO_SHM_FLAG_EOF,
                             memory_order_seq_cst);
    if (signal_eventfd(ring->kick_fd) != 0) {
        return MIRO_EGO_SHM_IO_ERROR;
    }
    return MIRO_EGO_SHM_OK;
}
