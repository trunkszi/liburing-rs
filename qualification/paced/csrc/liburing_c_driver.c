/* C liburing baseline of the paced comparison. */
#include <liburing.h>

/* Completes one no-op on a private ring; returns 0 or a negative errno. */
int qual_liburing_c_nop(void)
{
    struct io_uring ring;
    int result = io_uring_queue_init(4, &ring, 0);

    if (result != 0)
        return result;
    io_uring_prep_nop(io_uring_get_sqe(&ring));
    result = io_uring_submit_and_wait(&ring, 1);
    if (result == 1) {
        struct io_uring_cqe *completion;

        result = io_uring_peek_cqe(&ring, &completion);
        if (result == 0) {
            result = completion->res;
            io_uring_cqe_seen(&ring, completion);
        }
    }
    io_uring_queue_exit(&ring);
    return result;
}
