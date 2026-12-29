/*
 * C liburing side of the paced comparison.
 *
 * Only engine work lives here. The Rust probe paces, times and checks the operations of every
 * engine with the same code. Functions return a negative errno on failure.
 */
#include <errno.h>
#include <liburing.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>

enum ring_mode { MODE_EVENT_DRIVEN, MODE_SQPOLL, MODE_IOPOLL };
enum { REAP_BATCH = 64, RECEIVE_GROUP = 1 };

/* liburing 2.5 predates the futex operations, so their kernel ABI is spelled out here. */
enum { OP_FUTEX_WAIT = 51, OP_FUTEX_WAKE = 52, FUTEX2_PRIVATE_U32 = 0x82 };

/* So does the flag that keeps a wait out of the iowait statistics and their cpufreq boost. */
enum { FEATURE_NO_IOWAIT = 1 << 17, ENTER_NO_IOWAIT = 1 << 7 };

#define SEND_TAG (UINT64_C(1) << 32)
#define RECEIVE_TAG (UINT64_C(2) << 32)

struct qual_c_completion {
    uint64_t op;
    int32_t result;
};

struct qual_c_ring {
    struct io_uring ring;
    enum ring_mode mode;
    unsigned in_flight;

    struct io_uring_buf_ring *group;
    unsigned char *received;
    unsigned group_entries;
    unsigned received_length;

    unsigned char *buffers;
    unsigned *free_buffers;
    unsigned free_count;
    unsigned buffer_count;
    unsigned buffer_length;

    unsigned sending_length;
    int receiving;
    int open;
};

typedef void (*qual_c_received)(void *context, const unsigned char *bytes, size_t length);

static void *map_pages(size_t length)
{
    void *pages = mmap(NULL, length, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);

    return pages == MAP_FAILED ? NULL : pages;
}

void qual_c_close(struct qual_c_ring *driver)
{
    if (driver->group != NULL)
        io_uring_free_buf_ring(&driver->ring, driver->group, driver->group_entries, RECEIVE_GROUP);
    /* Closing the ring ends every request, so no buffer is in use afterwards. */
    io_uring_queue_exit(&driver->ring);
    if (driver->received != NULL)
        munmap(driver->received, (size_t)driver->group_entries * driver->received_length);
    if (driver->buffers != NULL)
        munmap(driver->buffers, (size_t)driver->buffer_count * driver->buffer_length);
    free(driver->free_buffers);
    free(driver);
}

/*
 * Uses the setup flags that the Rust runtime prefers for the same mode, except NO_SQARRAY:
 * liburing 2.5 always writes the submission index array, which such a ring does not have.
 */
int qual_c_open(unsigned entries, int mode, unsigned sq_cpu, struct qual_c_ring **out)
{
    struct io_uring_params params = {.flags = IORING_SETUP_SINGLE_ISSUER |
                                                IORING_SETUP_SUBMIT_ALL};
    struct qual_c_ring *driver = calloc(1, sizeof(*driver));
    int result;

    if (driver == NULL)
        return -ENOMEM;
    switch ((enum ring_mode)mode) {
    case MODE_EVENT_DRIVEN:
        params.flags |= IORING_SETUP_COOP_TASKRUN | IORING_SETUP_TASKRUN_FLAG |
                        IORING_SETUP_DEFER_TASKRUN;
        break;
    case MODE_SQPOLL:
        params.flags |= IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF;
        params.sq_thread_cpu = sq_cpu;
        params.sq_thread_idle = UINT32_MAX;
        break;
    case MODE_IOPOLL:
        params.flags |= IORING_SETUP_IOPOLL | IORING_SETUP_DEFER_TASKRUN |
                        IORING_SETUP_TASKRUN_FLAG;
        break;
    }
    driver->mode = (enum ring_mode)mode;
    result = io_uring_queue_init_params(entries, &driver->ring, &params);
    if (result < 0) {
        free(driver);
        return result;
    }
    result = io_uring_register_ring_fd(&driver->ring);
    if (result < 0) {
        qual_c_close(driver);
        return result;
    }
    *out = driver;
    return 0;
}

/* Registers `count` buffers of `length` bytes for fixed reads or sends. */
int qual_c_register_buffers(struct qual_c_ring *driver, unsigned count, unsigned length)
{
    struct iovec *regions = calloc(count, sizeof(*regions));
    int result = -ENOMEM;

    driver->buffer_count = count;
    driver->buffer_length = length;
    driver->buffers = map_pages((size_t)count * length);
    driver->free_buffers = calloc(count, sizeof(*driver->free_buffers));
    if (regions != NULL && driver->buffers != NULL && driver->free_buffers != NULL) {
        for (unsigned index = 0; index < count; index++) {
            regions[index].iov_base = driver->buffers + (size_t)index * length;
            regions[index].iov_len = length;
            driver->free_buffers[driver->free_count++] = index;
        }
        result = io_uring_register_buffers(&driver->ring, regions, count);
    }
    free(regions);
    return result;
}

static int submit_staged(struct qual_c_ring *driver)
{
    int result = io_uring_sq_ready(&driver->ring) != 0 ? io_uring_submit(&driver->ring) : 0;

    return result < 0 ? result : 0;
}

static unsigned peek(struct qual_c_ring *driver, struct io_uring_cqe **completions)
{
    /* Nothing completes on a polled ring until someone enters the kernel to poll the device. */
    if (driver->mode == MODE_IOPOLL && driver->in_flight != 0 &&
        io_uring_cq_ready(&driver->ring) == 0)
        io_uring_get_events(&driver->ring);
    return io_uring_peek_batch_cqe(&driver->ring, completions, REAP_BATCH);
}

int qual_c_nop(struct qual_c_ring *driver, uint64_t op)
{
    struct io_uring_sqe *entry = io_uring_get_sqe(&driver->ring);

    if (entry == NULL)
        return -EBUSY;
    io_uring_prep_nop(entry);
    io_uring_sqe_set_data64(entry, op);
    driver->in_flight++;
    return 0;
}

/* Reads into the registered buffer `index`, which also names the operation. */
int qual_c_read_fixed(struct qual_c_ring *driver, int fd, unsigned index, uint64_t offset)
{
    struct io_uring_sqe *entry = io_uring_get_sqe(&driver->ring);

    if (entry == NULL)
        return -EBUSY;
    io_uring_prep_read_fixed(entry, fd, driver->buffers + (size_t)index * driver->buffer_length,
                             driver->buffer_length, offset, (int)index);
    io_uring_sqe_set_data64(entry, index);
    driver->in_flight++;
    return 0;
}

const unsigned char *qual_c_buffer(const struct qual_c_ring *driver, unsigned index)
{
    return driver->buffers + (size_t)index * driver->buffer_length;
}

/* Submits staged entries and stores up to REAP_BATCH completions without waiting. */
int qual_c_reap(struct qual_c_ring *driver, struct qual_c_completion *out)
{
    struct io_uring_cqe *completions[REAP_BATCH];
    int result = submit_staged(driver);
    unsigned count;

    if (result < 0)
        return result;
    count = peek(driver, completions);
    for (unsigned index = 0; index < count; index++) {
        out[index].op = io_uring_cqe_get_data64(completions[index]);
        out[index].result = completions[index]->res;
    }
    io_uring_cq_advance(&driver->ring, count);
    driver->in_flight -= count;
    return (int)count;
}

/* Gives the driver a connected socket, a provided-buffer group and zero-copy send buffers. */
int qual_c_stream_open(struct qual_c_ring *driver, int fd, unsigned group_entries,
                       unsigned received_length, unsigned sends, unsigned send_length)
{
    int result = io_uring_register_files(&driver->ring, &fd, 1);

    if (result < 0)
        return result;
    result = qual_c_register_buffers(driver, sends, send_length);
    if (result < 0)
        return result;
    driver->group_entries = group_entries;
    driver->received_length = received_length;
    driver->received = map_pages((size_t)group_entries * received_length);
    if (driver->received == NULL)
        return -ENOMEM;
    driver->group = io_uring_setup_buf_ring(&driver->ring, group_entries, RECEIVE_GROUP, 0,
                                            &result);
    if (driver->group == NULL)
        return result;
    for (unsigned index = 0; index < group_entries; index++)
        io_uring_buf_ring_add(driver->group, driver->received + (size_t)index * received_length,
                              received_length, (unsigned short)index,
                              io_uring_buf_ring_mask(group_entries), (int)index);
    io_uring_buf_ring_advance(driver->group, (int)group_entries);
    driver->open = 1;
    return 0;
}

/*
 * Sends a prefix of `bytes` and returns its length, or 0 while the previous send is unfinished.
 * One send at a time keeps the stream in order.
 */
int qual_c_stream_transmit(struct qual_c_ring *driver, const unsigned char *bytes, size_t length)
{
    struct io_uring_sqe *entry;
    unsigned char *buffer;
    unsigned index;

    if (driver->sending_length != 0 || driver->free_count == 0 || length == 0)
        return 0;
    entry = io_uring_get_sqe(&driver->ring);
    if (entry == NULL)
        return 0;
    if (length > driver->buffer_length)
        length = driver->buffer_length;
    index = driver->free_buffers[--driver->free_count];
    buffer = driver->buffers + (size_t)index * driver->buffer_length;
    memcpy(buffer, bytes, length);
    io_uring_prep_send_zc_fixed(entry, 0, buffer, length, MSG_NOSIGNAL | MSG_WAITALL, 0, index);
    entry->flags |= IOSQE_FIXED_FILE;
    io_uring_sqe_set_data64(entry, SEND_TAG | index);
    driver->sending_length = (unsigned)length;
    return (int)length;
}

static int finish_send(struct qual_c_ring *driver, const struct io_uring_cqe *completion)
{
    unsigned sent = driver->sending_length;

    if ((completion->flags & IORING_CQE_F_MORE) == 0)
        driver->free_buffers[driver->free_count++] = (unsigned)completion->user_data;
    if ((completion->flags & IORING_CQE_F_NOTIF) != 0)
        return 0;
    driver->sending_length = 0;
    if (completion->res < 0)
        return completion->res;
    return (unsigned)completion->res == sent ? 0 : -EIO;
}

static int finish_receive(struct qual_c_ring *driver, const struct io_uring_cqe *completion,
                          qual_c_received received, void *context)
{
    if ((completion->flags & IORING_CQE_F_MORE) == 0)
        driver->receiving = 0;
    if ((completion->flags & IORING_CQE_F_BUFFER) != 0) {
        unsigned index = completion->flags >> IORING_CQE_BUFFER_SHIFT;
        unsigned char *buffer = driver->received + (size_t)index * driver->received_length;

        if (completion->res > 0)
            received(context, buffer, (size_t)completion->res);
        io_uring_buf_ring_add(driver->group, buffer, driver->received_length,
                              (unsigned short)index,
                              io_uring_buf_ring_mask(driver->group_entries), 0);
        io_uring_buf_ring_advance(driver->group, 1);
    }
    if (completion->res == 0)
        driver->open = 0;
    /* The buffers are back in the ring by the time the receive is armed again. */
    return completion->res < 0 && completion->res != -ENOBUFS ? completion->res : 0;
}

/* Makes progress in both directions. Returns 0 once the peer has closed its side. */
int qual_c_stream_drive(struct qual_c_ring *driver, qual_c_received received, void *context)
{
    struct io_uring_cqe *completions[REAP_BATCH];
    unsigned count;
    int result;

    if (driver->open && !driver->receiving) {
        struct io_uring_sqe *entry = io_uring_get_sqe(&driver->ring);

        if (entry != NULL) {
            io_uring_prep_recv_multishot(entry, 0, NULL, 0, 0);
            entry->flags |= IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT;
            entry->buf_group = RECEIVE_GROUP;
            io_uring_sqe_set_data64(entry, RECEIVE_TAG);
            driver->receiving = 1;
        }
    }
    result = submit_staged(driver);
    if (result < 0)
        return result;
    count = peek(driver, completions);
    for (unsigned index = 0; index < count && result == 0; index++)
        result = (completions[index]->user_data & RECEIVE_TAG) != 0
                     ? finish_receive(driver, completions[index], received, context)
                     : finish_send(driver, completions[index]);
    io_uring_cq_advance(&driver->ring, count);
    return result < 0 ? result : driver->open;
}

/*
 * io_uring_submit_and_wait() with the enter flags and argument of the Rust runtime. The library
 * function of liburing 2.5 cannot pass NO_IOWAIT.
 */
static int submit_and_wait(struct qual_c_ring *driver, unsigned count)
{
    struct io_uring_sq *queue = &driver->ring.sq;
    struct io_uring_getevents_arg argument = {.sigmask_sz = _NSIG / 8};
    unsigned flags = IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG | IORING_ENTER_REGISTERED_RING;

    if ((driver->ring.features & FEATURE_NO_IOWAIT) != 0)
        flags |= ENTER_NO_IOWAIT;
    queue->sqe_head = queue->sqe_tail;
    io_uring_smp_store_release(queue->ktail, queue->sqe_tail);
    return io_uring_enter2((unsigned)driver->ring.enter_ring_fd,
                           queue->sqe_tail - io_uring_smp_load_acquire(queue->khead), count, flags,
                           (sigset_t *)&argument, sizeof(argument));
}

static int stage_futex(struct qual_c_ring *driver, int opcode, uint32_t *word, uint64_t value)
{
    struct io_uring_sqe *entry = io_uring_get_sqe(&driver->ring);

    if (entry == NULL)
        return -EBUSY;
    io_uring_prep_rw(opcode, entry, FUTEX2_PRIVATE_U32, word, 0, value);
    entry->addr3 = UINT32_MAX;
    return 0;
}

/*
 * Wakes the waiter of `wake` unless it is NULL, then blocks until `wait` no longer holds `seen`.
 * The wake-up and the wait share one system call.
 */
int qual_c_futex_turn(struct qual_c_ring *driver, uint32_t *wake, uint32_t *wait, uint32_t seen)
{
    unsigned pending = 0;
    int result = 0;

    if (wake != NULL) {
        result = stage_futex(driver, OP_FUTEX_WAKE, wake, 1);
        pending++;
    }
    do {
        struct io_uring_cqe *completion;

        if (result == 0)
            result = stage_futex(driver, OP_FUTEX_WAIT, wait, seen);
        pending++;
        while (result == 0 && pending != 0) {
            result = submit_and_wait(driver, pending);
            if (result < 0 && result != -EINTR)
                return result;
            result = 0;
            while (io_uring_peek_cqe(&driver->ring, &completion) == 0) {
                /* EAGAIN: the word changed before the kernel could queue the waiter. */
                if (completion->res < 0 && completion->res != -EAGAIN)
                    result = completion->res;
                io_uring_cqe_seen(&driver->ring, completion);
                pending--;
            }
        }
    } while (result == 0 && __atomic_load_n(wait, __ATOMIC_ACQUIRE) == seen);
    return result;
}
