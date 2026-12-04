/*
 * One producer / one consumer queue for compressed video packets.
 * No disk I/O or hardware buffers cross this boundary.
 * Limits include the in-flight write held by the consumer until _done().
 */

#ifndef MIRO_EGO_PACKET_QUEUE_H
#define MIRO_EGO_PACKET_QUEUE_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED 16u

typedef struct miro_ego_packet {
    struct miro_ego_packet *next;
    size_t size;
    size_t cap;
    size_t raw_bytes;
    int key_frame;
    int is_avcc;
    int ps_complete;
    unsigned char *data;
} miro_ego_packet_t;

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    miro_ego_packet_t *head;
    miro_ego_packet_t *tail;
    miro_ego_packet_t *free_head;
    size_t free_count;
    size_t bytes;
    size_t frames;
    size_t max_bytes;
    size_t max_frames;
    size_t peak_bytes;
    size_t peak_frames;
    size_t rejected;
    int closed;
} miro_ego_packet_queue_t;

static inline void miro_ego_packet_free(miro_ego_packet_t *packet)
{
    if (packet == NULL) {
        return;
    }
    free(packet->data);
    free(packet);
}

/* A failed initializer owns no resources; callers must not use/destroy it. */
static inline int miro_ego_packet_queue_init(miro_ego_packet_queue_t *queue,
                                             size_t bytes, size_t frames)
{
    memset(queue, 0, sizeof(*queue));
    int ret = pthread_mutex_init(&queue->lock, NULL);
    if (ret != 0) {
        return ret;
    }
    ret = pthread_cond_init(&queue->ready, NULL);
    if (ret != 0) {
        pthread_mutex_destroy(&queue->lock);
        return ret;
    }
    queue->max_bytes = bytes;
    queue->max_frames = frames;
    return 0;
}

static inline miro_ego_packet_t *miro_ego_packet_queue_acquire(
    miro_ego_packet_queue_t *queue, size_t min_cap)
{
    miro_ego_packet_t *packet = NULL;
    pthread_mutex_lock(&queue->lock);
    if (queue->free_head != NULL) {
        packet = queue->free_head;
        queue->free_head = packet->next;
        queue->free_count -= 1u;
    }
    pthread_mutex_unlock(&queue->lock);

    if (packet == NULL) {
        packet = (miro_ego_packet_t *)calloc(1, sizeof(*packet));
        if (packet == NULL) {
            return NULL;
        }
    }
    if (min_cap > packet->cap) {
        size_t ncap = packet->cap ? packet->cap : 4096u;
        while (ncap < min_cap) {
            if (ncap > SIZE_MAX / 2u) {
                ncap = min_cap;
                break;
            }
            ncap *= 2u;
        }
        unsigned char *next_data = (unsigned char *)realloc(packet->data, ncap);
        if (next_data == NULL) {
            miro_ego_packet_free(packet);
            return NULL;
        }
        packet->data = next_data;
        packet->cap = ncap;
    }
    packet->next = NULL;
    packet->size = 0u;
    packet->raw_bytes = 0u;
    packet->key_frame = 0;
    packet->is_avcc = 0;
    packet->ps_complete = 0;
    return packet;
}

static inline void miro_ego_packet_queue_recycle(miro_ego_packet_queue_t *queue,
                                                 miro_ego_packet_t *packet)
{
    if (packet == NULL) {
        return;
    }
    packet->next = NULL;
    packet->size = 0u;
    packet->raw_bytes = 0u;
    packet->key_frame = 0;
    packet->is_avcc = 0;
    packet->ps_complete = 0;
    pthread_mutex_lock(&queue->lock);
    if (!queue->closed && queue->free_count < MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED) {
        packet->next = queue->free_head;
        queue->free_head = packet;
        queue->free_count += 1u;
        pthread_mutex_unlock(&queue->lock);
        return;
    }
    pthread_mutex_unlock(&queue->lock);
    miro_ego_packet_free(packet);
}

static inline int miro_ego_packet_queue_push_packet(miro_ego_packet_queue_t *queue,
                                                    miro_ego_packet_t *packet)
{
    if (packet == NULL || packet->size == 0u || packet->data == NULL ||
        packet->size > queue->max_bytes) {
        pthread_mutex_lock(&queue->lock);
        queue->rejected += 1u;
        pthread_mutex_unlock(&queue->lock);
        miro_ego_packet_queue_recycle(queue, packet);
        return -1;
    }
    packet->next = NULL;

    pthread_mutex_lock(&queue->lock);
    if (queue->closed || packet->size > queue->max_bytes - queue->bytes ||
        queue->frames >= queue->max_frames) {
        queue->rejected += 1u;
        int can_recycle = !queue->closed &&
                          queue->free_count < MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED;
        if (can_recycle) {
            packet->size = 0u;
            packet->raw_bytes = 0u;
            packet->key_frame = 0;
            packet->is_avcc = 0;
            packet->ps_complete = 0;
            packet->next = queue->free_head;
            queue->free_head = packet;
            queue->free_count += 1u;
        }
        pthread_mutex_unlock(&queue->lock);
        if (!can_recycle) {
            miro_ego_packet_free(packet);
        }
        return -1;
    }
    if (queue->tail != NULL) {
        queue->tail->next = packet;
    } else {
        queue->head = packet;
    }
    queue->tail = packet;
    queue->bytes += packet->size;
    queue->frames += 1u;
    if (queue->bytes > queue->peak_bytes) {
        queue->peak_bytes = queue->bytes;
    }
    if (queue->frames > queue->peak_frames) {
        queue->peak_frames = queue->frames;
    }
    pthread_cond_signal(&queue->ready);
    pthread_mutex_unlock(&queue->lock);
    return 0;
}

static inline int miro_ego_packet_queue_push(miro_ego_packet_queue_t *queue,
                                             const void *data,
                                             size_t size, int key_frame)
{
    if (size == 0u || data == NULL || size > queue->max_bytes) {
        pthread_mutex_lock(&queue->lock);
        queue->rejected += 1u;
        pthread_mutex_unlock(&queue->lock);
        return -1;
    }
    miro_ego_packet_t *packet = miro_ego_packet_queue_acquire(queue, size);
    if (packet == NULL) {
        pthread_mutex_lock(&queue->lock);
        queue->rejected += 1u;
        pthread_mutex_unlock(&queue->lock);
        return -1;
    }
    packet->size = size;
    packet->raw_bytes = size;
    packet->key_frame = key_frame;
    packet->is_avcc = 0;
    packet->ps_complete = 0;
    memcpy(packet->data, data, size);
    return miro_ego_packet_queue_push_packet(queue, packet);
}

static inline miro_ego_packet_t *miro_ego_packet_queue_pop(miro_ego_packet_queue_t *queue)
{
    pthread_mutex_lock(&queue->lock);
    while (queue->head == NULL && !queue->closed) {
        pthread_cond_wait(&queue->ready, &queue->lock);
    }
    miro_ego_packet_t *packet = queue->head;
    if (packet != NULL) {
        queue->head = packet->next;
        if (queue->head == NULL) {
            queue->tail = NULL;
        }
    }
    pthread_mutex_unlock(&queue->lock);
    return packet;
}

static inline void miro_ego_packet_queue_done(miro_ego_packet_queue_t *queue,
                                              miro_ego_packet_t *packet)
{
    if (packet == NULL) {
        return;
    }
    pthread_mutex_lock(&queue->lock);
    queue->bytes -= packet->size;
    queue->frames -= 1u;
    int can_recycle = !queue->closed &&
                      queue->free_count < MIRO_EGO_PACKET_QUEUE_MAX_RECYCLED;
    if (can_recycle) {
        packet->size = 0u;
        packet->raw_bytes = 0u;
        packet->key_frame = 0;
        packet->is_avcc = 0;
        packet->ps_complete = 0;
        packet->next = queue->free_head;
        queue->free_head = packet;
        queue->free_count += 1u;
    }
    pthread_mutex_unlock(&queue->lock);
    if (!can_recycle) {
        miro_ego_packet_free(packet);
    }
}

static inline void miro_ego_packet_queue_close(miro_ego_packet_queue_t *queue)
{
    pthread_mutex_lock(&queue->lock);
    queue->closed = 1;
    pthread_cond_broadcast(&queue->ready);
    pthread_mutex_unlock(&queue->lock);
}

static inline void miro_ego_packet_queue_destroy(miro_ego_packet_queue_t *queue)
{
    miro_ego_packet_queue_close(queue);
    miro_ego_packet_t *packet;
    while ((packet = miro_ego_packet_queue_pop(queue)) != NULL) {
        miro_ego_packet_queue_done(queue, packet);
    }
    pthread_mutex_lock(&queue->lock);
    miro_ego_packet_t *free_list = queue->free_head;
    queue->free_head = NULL;
    queue->free_count = 0u;
    pthread_mutex_unlock(&queue->lock);
    while (free_list != NULL) {
        miro_ego_packet_t *next = free_list->next;
        miro_ego_packet_free(free_list);
        free_list = next;
    }
    pthread_mutex_destroy(&queue->lock);
    pthread_cond_destroy(&queue->ready);
}

#endif /* MIRO_EGO_PACKET_QUEUE_H */
