/*
 * Prints the io_uring and futex2 UAPI of the kernel headers it was compiled against as JSON.
 *
 * Keys are sorted, so equal ABIs give byte-identical output. Build it only against the headers of
 * the running kernel; the distribution copy under /usr/include can be several releases older:
 *
 *   cc -O2 -D__EXPORTED_HEADERS__ -D__user= -I <shim> \
 *      -I /lib/modules/$(uname -r)/build/include/uapi abi_oracle_c.c
 *
 * <shim>/linux/compiler.h is an empty file: futex.h includes that kernel-internal header.
 */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/futex.h>
#include <linux/io_uring.h>
#include <linux/io_uring/query.h>
#include <linux/io_uring/zcrx.h>

struct constant {
    const char *name;
    int is_signed;
    unsigned long long value;
};

struct layout {
    const char *name;
    size_t size;
    size_t align;
};

struct field {
    const char *owner;
    const char *name;
    size_t offset;
};

#define CONSTANT(id) {#id, 0, (unsigned long long)(id)}
#define SIGNED_CONSTANT(id) {#id, 1, (unsigned long long)(long long)(id)}
#define LAYOUT(type) {#type, sizeof(struct type), __alignof__(struct type)}
#define FIELD(type, member) {#type, #member, offsetof(struct type, member)}
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static struct constant constants[] = {
    /* operations */
    CONSTANT(IORING_OP_NOP), CONSTANT(IORING_OP_READV), CONSTANT(IORING_OP_WRITEV),
    CONSTANT(IORING_OP_FSYNC), CONSTANT(IORING_OP_READ_FIXED), CONSTANT(IORING_OP_WRITE_FIXED),
    CONSTANT(IORING_OP_POLL_ADD), CONSTANT(IORING_OP_POLL_REMOVE),
    CONSTANT(IORING_OP_SYNC_FILE_RANGE), CONSTANT(IORING_OP_SENDMSG),
    CONSTANT(IORING_OP_RECVMSG), CONSTANT(IORING_OP_TIMEOUT), CONSTANT(IORING_OP_TIMEOUT_REMOVE),
    CONSTANT(IORING_OP_ACCEPT), CONSTANT(IORING_OP_ASYNC_CANCEL),
    CONSTANT(IORING_OP_LINK_TIMEOUT), CONSTANT(IORING_OP_CONNECT), CONSTANT(IORING_OP_FALLOCATE),
    CONSTANT(IORING_OP_OPENAT), CONSTANT(IORING_OP_CLOSE), CONSTANT(IORING_OP_FILES_UPDATE),
    CONSTANT(IORING_OP_STATX), CONSTANT(IORING_OP_READ), CONSTANT(IORING_OP_WRITE),
    CONSTANT(IORING_OP_FADVISE), CONSTANT(IORING_OP_MADVISE), CONSTANT(IORING_OP_SEND),
    CONSTANT(IORING_OP_RECV), CONSTANT(IORING_OP_OPENAT2), CONSTANT(IORING_OP_EPOLL_CTL),
    CONSTANT(IORING_OP_SPLICE), CONSTANT(IORING_OP_PROVIDE_BUFFERS),
    CONSTANT(IORING_OP_REMOVE_BUFFERS), CONSTANT(IORING_OP_TEE), CONSTANT(IORING_OP_SHUTDOWN),
    CONSTANT(IORING_OP_RENAMEAT), CONSTANT(IORING_OP_UNLINKAT), CONSTANT(IORING_OP_MKDIRAT),
    CONSTANT(IORING_OP_SYMLINKAT), CONSTANT(IORING_OP_LINKAT), CONSTANT(IORING_OP_MSG_RING),
    CONSTANT(IORING_OP_FSETXATTR), CONSTANT(IORING_OP_SETXATTR), CONSTANT(IORING_OP_FGETXATTR),
    CONSTANT(IORING_OP_GETXATTR), CONSTANT(IORING_OP_SOCKET), CONSTANT(IORING_OP_URING_CMD),
    CONSTANT(IORING_OP_SEND_ZC), CONSTANT(IORING_OP_SENDMSG_ZC),
    CONSTANT(IORING_OP_READ_MULTISHOT), CONSTANT(IORING_OP_WAITID),
    CONSTANT(IORING_OP_FUTEX_WAIT), CONSTANT(IORING_OP_FUTEX_WAKE),
    CONSTANT(IORING_OP_FUTEX_WAITV), CONSTANT(IORING_OP_FIXED_FD_INSTALL),
    CONSTANT(IORING_OP_FTRUNCATE), CONSTANT(IORING_OP_BIND), CONSTANT(IORING_OP_LISTEN),
    CONSTANT(IORING_OP_RECV_ZC), CONSTANT(IORING_OP_EPOLL_WAIT), CONSTANT(IORING_OP_READV_FIXED),
    CONSTANT(IORING_OP_WRITEV_FIXED), CONSTANT(IORING_OP_PIPE), CONSTANT(IORING_OP_NOP128),
    CONSTANT(IORING_OP_URING_CMD128), CONSTANT(IORING_OP_LAST),
    /* submission flags */
    CONSTANT(IOSQE_FIXED_FILE), CONSTANT(IOSQE_IO_DRAIN), CONSTANT(IOSQE_IO_LINK),
    CONSTANT(IOSQE_IO_HARDLINK), CONSTANT(IOSQE_ASYNC), CONSTANT(IOSQE_BUFFER_SELECT),
    CONSTANT(IOSQE_CQE_SKIP_SUCCESS), CONSTANT(IOSQE_FIXED_FILE_BIT),
    CONSTANT(IOSQE_IO_DRAIN_BIT), CONSTANT(IOSQE_IO_LINK_BIT), CONSTANT(IOSQE_IO_HARDLINK_BIT),
    CONSTANT(IOSQE_ASYNC_BIT), CONSTANT(IOSQE_BUFFER_SELECT_BIT),
    CONSTANT(IOSQE_CQE_SKIP_SUCCESS_BIT),
    /* setup */
    CONSTANT(IORING_SETUP_IOPOLL), CONSTANT(IORING_SETUP_SQPOLL), CONSTANT(IORING_SETUP_SQ_AFF),
    CONSTANT(IORING_SETUP_CQSIZE), CONSTANT(IORING_SETUP_CLAMP),
    CONSTANT(IORING_SETUP_ATTACH_WQ), CONSTANT(IORING_SETUP_R_DISABLED),
    CONSTANT(IORING_SETUP_SUBMIT_ALL), CONSTANT(IORING_SETUP_COOP_TASKRUN),
    CONSTANT(IORING_SETUP_TASKRUN_FLAG), CONSTANT(IORING_SETUP_SQE128),
    CONSTANT(IORING_SETUP_CQE32), CONSTANT(IORING_SETUP_SINGLE_ISSUER),
    CONSTANT(IORING_SETUP_DEFER_TASKRUN), CONSTANT(IORING_SETUP_NO_MMAP),
    CONSTANT(IORING_SETUP_REGISTERED_FD_ONLY), CONSTANT(IORING_SETUP_NO_SQARRAY),
    CONSTANT(IORING_SETUP_HYBRID_IOPOLL), CONSTANT(IORING_SETUP_CQE_MIXED),
    CONSTANT(IORING_SETUP_SQE_MIXED), CONSTANT(IORING_SETUP_SQ_REWIND),
    /* enter */
    CONSTANT(IORING_ENTER_GETEVENTS), CONSTANT(IORING_ENTER_SQ_WAKEUP),
    CONSTANT(IORING_ENTER_SQ_WAIT), CONSTANT(IORING_ENTER_EXT_ARG),
    CONSTANT(IORING_ENTER_REGISTERED_RING), CONSTANT(IORING_ENTER_ABS_TIMER),
    CONSTANT(IORING_ENTER_EXT_ARG_REG), CONSTANT(IORING_ENTER_NO_IOWAIT),
    /* features */
    CONSTANT(IORING_FEAT_SINGLE_MMAP), CONSTANT(IORING_FEAT_NODROP),
    CONSTANT(IORING_FEAT_SUBMIT_STABLE), CONSTANT(IORING_FEAT_RW_CUR_POS),
    CONSTANT(IORING_FEAT_CUR_PERSONALITY), CONSTANT(IORING_FEAT_FAST_POLL),
    CONSTANT(IORING_FEAT_POLL_32BITS), CONSTANT(IORING_FEAT_SQPOLL_NONFIXED),
    CONSTANT(IORING_FEAT_EXT_ARG), CONSTANT(IORING_FEAT_NATIVE_WORKERS),
    CONSTANT(IORING_FEAT_RSRC_TAGS), CONSTANT(IORING_FEAT_CQE_SKIP),
    CONSTANT(IORING_FEAT_LINKED_FILE), CONSTANT(IORING_FEAT_REG_REG_RING),
    CONSTANT(IORING_FEAT_RECVSEND_BUNDLE), CONSTANT(IORING_FEAT_MIN_TIMEOUT),
    CONSTANT(IORING_FEAT_RW_ATTR), CONSTANT(IORING_FEAT_NO_IOWAIT),
    /* mapped offsets */
    CONSTANT(IORING_OFF_SQ_RING), CONSTANT(IORING_OFF_CQ_RING), CONSTANT(IORING_OFF_SQES),
    CONSTANT(IORING_OFF_PBUF_RING), CONSTANT(IORING_OFF_PBUF_SHIFT),
    CONSTANT(IORING_OFF_MMAP_MASK),
    /* ring flags */
    CONSTANT(IORING_SQ_NEED_WAKEUP), CONSTANT(IORING_SQ_CQ_OVERFLOW),
    CONSTANT(IORING_SQ_TASKRUN), CONSTANT(IORING_CQ_EVENTFD_DISABLED),
    /* completions */
    CONSTANT(IORING_NOTIF_USAGE_ZC_COPIED), CONSTANT(IORING_CQE_F_BUFFER),
    CONSTANT(IORING_CQE_F_MORE), CONSTANT(IORING_CQE_F_SOCK_NONEMPTY),
    CONSTANT(IORING_CQE_F_NOTIF), CONSTANT(IORING_CQE_F_BUF_MORE), CONSTANT(IORING_CQE_F_SKIP),
    CONSTANT(IORING_CQE_F_32), CONSTANT(IORING_CQE_BUFFER_SHIFT),
    CONSTANT(IORING_TIMESTAMP_HW_SHIFT), CONSTANT(IORING_TIMESTAMP_TYPE_SHIFT),
    CONSTANT(IORING_CQE_F_TSTAMP_HW),
    /* registration */
    CONSTANT(IORING_RSRC_REGISTER_SPARSE), SIGNED_CONSTANT(IORING_REGISTER_FILES_SKIP),
    CONSTANT(IO_URING_OP_SUPPORTED), CONSTANT(IORING_REGISTER_BUFFERS),
    CONSTANT(IORING_UNREGISTER_BUFFERS), CONSTANT(IORING_REGISTER_FILES),
    CONSTANT(IORING_UNREGISTER_FILES), CONSTANT(IORING_REGISTER_EVENTFD),
    CONSTANT(IORING_UNREGISTER_EVENTFD), CONSTANT(IORING_REGISTER_FILES_UPDATE),
    CONSTANT(IORING_REGISTER_EVENTFD_ASYNC), CONSTANT(IORING_REGISTER_PROBE),
    CONSTANT(IORING_REGISTER_PERSONALITY), CONSTANT(IORING_UNREGISTER_PERSONALITY),
    CONSTANT(IORING_REGISTER_RESTRICTIONS), CONSTANT(IORING_REGISTER_ENABLE_RINGS),
    CONSTANT(IORING_REGISTER_FILES2), CONSTANT(IORING_REGISTER_FILES_UPDATE2),
    CONSTANT(IORING_REGISTER_BUFFERS2), CONSTANT(IORING_REGISTER_BUFFERS_UPDATE),
    CONSTANT(IORING_REGISTER_IOWQ_AFF), CONSTANT(IORING_UNREGISTER_IOWQ_AFF),
    CONSTANT(IORING_REGISTER_IOWQ_MAX_WORKERS), CONSTANT(IORING_REGISTER_RING_FDS),
    CONSTANT(IORING_UNREGISTER_RING_FDS), CONSTANT(IORING_REGISTER_PBUF_RING),
    CONSTANT(IORING_UNREGISTER_PBUF_RING), CONSTANT(IORING_REGISTER_SYNC_CANCEL),
    CONSTANT(IORING_REGISTER_FILE_ALLOC_RANGE), CONSTANT(IORING_REGISTER_PBUF_STATUS),
    CONSTANT(IORING_REGISTER_NAPI), CONSTANT(IORING_UNREGISTER_NAPI),
    CONSTANT(IORING_REGISTER_CLOCK), CONSTANT(IORING_REGISTER_CLONE_BUFFERS),
    CONSTANT(IORING_REGISTER_SEND_MSG_RING), CONSTANT(IORING_REGISTER_ZCRX_IFQ),
    CONSTANT(IORING_REGISTER_RESIZE_RINGS), CONSTANT(IORING_REGISTER_MEM_REGION),
    CONSTANT(IORING_REGISTER_QUERY), CONSTANT(IORING_REGISTER_ZCRX_CTRL),
    CONSTANT(IORING_REGISTER_BPF_FILTER), CONSTANT(IORING_REGISTER_LAST),
    CONSTANT(IORING_REGISTER_USE_REGISTERED_RING), CONSTANT(IO_WQ_BOUND),
    CONSTANT(IO_WQ_UNBOUND), CONSTANT(IORING_MEM_REGION_TYPE_USER),
    CONSTANT(IORING_MEM_REGION_REG_WAIT_ARG), CONSTANT(IORING_REGISTER_SRC_REGISTERED),
    CONSTANT(IORING_REGISTER_DST_REPLACE), CONSTANT(IORING_RESTRICTION_REGISTER_OP),
    CONSTANT(IORING_RESTRICTION_SQE_OP), CONSTANT(IORING_RESTRICTION_SQE_FLAGS_ALLOWED),
    CONSTANT(IORING_RESTRICTION_SQE_FLAGS_REQUIRED), CONSTANT(IORING_RESTRICTION_LAST),
    CONSTANT(IORING_REG_WAIT_TS),
    /* provided buffers */
    CONSTANT(IOU_PBUF_RING_MMAP), CONSTANT(IOU_PBUF_RING_INC),
    /* busy polling */
    CONSTANT(IO_URING_NAPI_REGISTER_OP), CONSTANT(IO_URING_NAPI_STATIC_ADD_ID),
    CONSTANT(IO_URING_NAPI_STATIC_DEL_ID), CONSTANT(IO_URING_NAPI_TRACKING_DYNAMIC),
    CONSTANT(IO_URING_NAPI_TRACKING_STATIC), CONSTANT(IO_URING_NAPI_TRACKING_INACTIVE),
    /* per-operation flags */
    CONSTANT(IORING_RW_ATTR_FLAG_PI), CONSTANT(IORING_FILE_INDEX_ALLOC),
    CONSTANT(IORING_URING_CMD_FIXED), CONSTANT(IORING_URING_CMD_MULTISHOT),
    CONSTANT(IORING_URING_CMD_MASK), CONSTANT(IORING_FSYNC_DATASYNC),
    CONSTANT(IORING_TIMEOUT_ABS), CONSTANT(IORING_TIMEOUT_UPDATE),
    CONSTANT(IORING_TIMEOUT_BOOTTIME), CONSTANT(IORING_TIMEOUT_REALTIME),
    CONSTANT(IORING_LINK_TIMEOUT_UPDATE), CONSTANT(IORING_TIMEOUT_ETIME_SUCCESS),
    CONSTANT(IORING_TIMEOUT_MULTISHOT), CONSTANT(IORING_TIMEOUT_IMMEDIATE_ARG),
    CONSTANT(IORING_TIMEOUT_CLOCK_MASK), CONSTANT(IORING_TIMEOUT_UPDATE_MASK),
    CONSTANT(SPLICE_F_FD_IN_FIXED), CONSTANT(IORING_POLL_ADD_MULTI),
    CONSTANT(IORING_POLL_UPDATE_EVENTS), CONSTANT(IORING_POLL_UPDATE_USER_DATA),
    CONSTANT(IORING_POLL_ADD_LEVEL), CONSTANT(IORING_ASYNC_CANCEL_ALL),
    CONSTANT(IORING_ASYNC_CANCEL_FD), CONSTANT(IORING_ASYNC_CANCEL_ANY),
    CONSTANT(IORING_ASYNC_CANCEL_FD_FIXED), CONSTANT(IORING_ASYNC_CANCEL_USERDATA),
    CONSTANT(IORING_ASYNC_CANCEL_OP), CONSTANT(IORING_RECVSEND_POLL_FIRST),
    CONSTANT(IORING_RECV_MULTISHOT), CONSTANT(IORING_RECVSEND_FIXED_BUF),
    CONSTANT(IORING_SEND_ZC_REPORT_USAGE), CONSTANT(IORING_RECVSEND_BUNDLE),
    CONSTANT(IORING_SEND_VECTORIZED), CONSTANT(IORING_ACCEPT_MULTISHOT),
    CONSTANT(IORING_ACCEPT_DONTWAIT), CONSTANT(IORING_ACCEPT_POLL_FIRST),
    CONSTANT(IORING_MSG_RING_CQE_SKIP), CONSTANT(IORING_MSG_RING_FLAGS_PASS),
    CONSTANT(IORING_FIXED_FD_NO_CLOEXEC), CONSTANT(IORING_NOP_INJECT_RESULT),
    CONSTANT(IORING_NOP_FILE), CONSTANT(IORING_NOP_FIXED_FILE),
    CONSTANT(IORING_NOP_FIXED_BUFFER), CONSTANT(IORING_NOP_TW), CONSTANT(IORING_NOP_CQE32),
    CONSTANT(IORING_MSG_DATA), CONSTANT(IORING_MSG_SEND_FD), CONSTANT(SOCKET_URING_OP_SIOCINQ),
    CONSTANT(SOCKET_URING_OP_SIOCOUTQ), CONSTANT(SOCKET_URING_OP_GETSOCKOPT),
    CONSTANT(SOCKET_URING_OP_SETSOCKOPT), CONSTANT(SOCKET_URING_OP_TX_TIMESTAMP),
    CONSTANT(SOCKET_URING_OP_GETSOCKNAME),
    /* zero-copy receive */
    CONSTANT(IORING_ZCRX_AREA_SHIFT), CONSTANT(IORING_ZCRX_AREA_MASK),
    CONSTANT(IORING_ZCRX_AREA_DMABUF), CONSTANT(ZCRX_REG_IMPORT), CONSTANT(ZCRX_REG_NODEV),
    CONSTANT(ZCRX_FEATURE_RX_PAGE_SIZE), CONSTANT(ZCRX_FEATURE_EVENT),
    CONSTANT(ZCRX_EVENT_ALLOC_FAIL), CONSTANT(ZCRX_EVENT_COPY), CONSTANT(__ZCRX_EVENT_TYPE_LAST),
    CONSTANT(ZCRX_EVENT_DESC_FLAG_STATS), CONSTANT(ZCRX_CTRL_FLUSH_RQ),
    CONSTANT(ZCRX_CTRL_EXPORT), CONSTANT(ZCRX_CTRL_ARM_EVENT), CONSTANT(ZCRX_CTRL_ADD_AREA),
    CONSTANT(__ZCRX_CTRL_LAST),
    /* query */
    CONSTANT(IO_URING_QUERY_OPCODES), CONSTANT(IO_URING_QUERY_ZCRX),
    CONSTANT(IO_URING_QUERY_SCQ), CONSTANT(IO_URING_QUERY_ZCRX_EVENT),
    CONSTANT(__IO_URING_QUERY_MAX),
    /* futex2 */
    CONSTANT(FUTEX_PRIVATE_FLAG), CONSTANT(FUTEX2_SIZE_U8), CONSTANT(FUTEX2_SIZE_U16),
    CONSTANT(FUTEX2_SIZE_U32), CONSTANT(FUTEX2_SIZE_U64), CONSTANT(FUTEX2_NUMA),
    CONSTANT(FUTEX2_MPOL), CONSTANT(FUTEX2_PRIVATE), CONSTANT(FUTEX2_SIZE_MASK),
    CONSTANT(FUTEX_32), SIGNED_CONSTANT(FUTEX_NO_NODE), CONSTANT(FUTEX_WAITV_MAX),
    CONSTANT(FUTEX_BITSET_MATCH_ANY),
};

static struct layout layouts[] = {
    LAYOUT(io_uring_sqe), LAYOUT(io_uring_attr_pi), LAYOUT(io_uring_cqe),
    LAYOUT(io_sqring_offsets), LAYOUT(io_cqring_offsets), LAYOUT(io_uring_params),
    LAYOUT(io_uring_files_update), LAYOUT(io_uring_region_desc), LAYOUT(io_uring_mem_region_reg),
    LAYOUT(io_uring_rsrc_register), LAYOUT(io_uring_rsrc_update), LAYOUT(io_uring_rsrc_update2),
    LAYOUT(io_uring_probe_op), LAYOUT(io_uring_probe), LAYOUT(io_uring_restriction),
    LAYOUT(io_uring_task_restriction), LAYOUT(io_uring_clock_register),
    LAYOUT(io_uring_clone_buffers), LAYOUT(io_uring_buf), LAYOUT(io_uring_buf_ring),
    LAYOUT(io_uring_buf_reg), LAYOUT(io_uring_buf_status), LAYOUT(io_uring_napi),
    LAYOUT(io_uring_reg_wait), LAYOUT(io_uring_getevents_arg), LAYOUT(io_uring_sync_cancel_reg),
    LAYOUT(io_uring_file_index_range), LAYOUT(io_uring_recvmsg_out), LAYOUT(io_timespec),
    LAYOUT(io_uring_zcrx_rqe), LAYOUT(io_uring_zcrx_cqe), LAYOUT(io_uring_zcrx_offsets),
    LAYOUT(io_uring_zcrx_area_reg), LAYOUT(zcrx_stats), LAYOUT(zcrx_event_desc),
    LAYOUT(io_uring_zcrx_ifq_reg), LAYOUT(zcrx_ctrl_flush_rq), LAYOUT(zcrx_ctrl_export),
    LAYOUT(zcrx_ctrl_arm_event), LAYOUT(zcrx_ctrl_add_area), LAYOUT(zcrx_ctrl),
    LAYOUT(io_uring_query_hdr), LAYOUT(io_uring_query_opcode), LAYOUT(io_uring_query_zcrx),
    LAYOUT(io_uring_query_zcrx_event), LAYOUT(io_uring_query_scq), LAYOUT(futex_waitv),
    LAYOUT(__kernel_timespec),
};

static struct field fields[] = {
    FIELD(io_uring_sqe, opcode), FIELD(io_uring_sqe, flags), FIELD(io_uring_sqe, ioprio),
    FIELD(io_uring_sqe, fd), FIELD(io_uring_sqe, off), FIELD(io_uring_sqe, addr2),
    FIELD(io_uring_sqe, cmd_op), FIELD(io_uring_sqe, addr), FIELD(io_uring_sqe, splice_off_in),
    FIELD(io_uring_sqe, level), FIELD(io_uring_sqe, optname), FIELD(io_uring_sqe, len),
    FIELD(io_uring_sqe, rw_flags), FIELD(io_uring_sqe, fsync_flags),
    FIELD(io_uring_sqe, poll_events), FIELD(io_uring_sqe, poll32_events),
    FIELD(io_uring_sqe, sync_range_flags), FIELD(io_uring_sqe, msg_flags),
    FIELD(io_uring_sqe, timeout_flags), FIELD(io_uring_sqe, accept_flags),
    FIELD(io_uring_sqe, cancel_flags), FIELD(io_uring_sqe, open_flags),
    FIELD(io_uring_sqe, statx_flags), FIELD(io_uring_sqe, fadvise_advice),
    FIELD(io_uring_sqe, splice_flags), FIELD(io_uring_sqe, rename_flags),
    FIELD(io_uring_sqe, unlink_flags), FIELD(io_uring_sqe, hardlink_flags),
    FIELD(io_uring_sqe, xattr_flags), FIELD(io_uring_sqe, msg_ring_flags),
    FIELD(io_uring_sqe, uring_cmd_flags), FIELD(io_uring_sqe, waitid_flags),
    FIELD(io_uring_sqe, futex_flags), FIELD(io_uring_sqe, install_fd_flags),
    FIELD(io_uring_sqe, nop_flags), FIELD(io_uring_sqe, pipe_flags),
    FIELD(io_uring_sqe, user_data), FIELD(io_uring_sqe, buf_index),
    FIELD(io_uring_sqe, buf_group), FIELD(io_uring_sqe, personality),
    FIELD(io_uring_sqe, splice_fd_in), FIELD(io_uring_sqe, file_index),
    FIELD(io_uring_sqe, zcrx_ifq_idx), FIELD(io_uring_sqe, optlen),
    FIELD(io_uring_sqe, addr_len), FIELD(io_uring_sqe, write_stream), FIELD(io_uring_sqe, addr3),
    FIELD(io_uring_sqe, attr_ptr), FIELD(io_uring_sqe, attr_type_mask),
    FIELD(io_uring_sqe, optval), FIELD(io_uring_sqe, cmd),
    FIELD(io_uring_attr_pi, flags), FIELD(io_uring_attr_pi, app_tag),
    FIELD(io_uring_attr_pi, len), FIELD(io_uring_attr_pi, addr), FIELD(io_uring_attr_pi, seed),
    FIELD(io_uring_attr_pi, rsvd),
    FIELD(io_uring_cqe, user_data), FIELD(io_uring_cqe, res), FIELD(io_uring_cqe, flags),
    FIELD(io_uring_cqe, big_cqe),
    FIELD(io_sqring_offsets, head), FIELD(io_sqring_offsets, tail),
    FIELD(io_sqring_offsets, ring_mask), FIELD(io_sqring_offsets, ring_entries),
    FIELD(io_sqring_offsets, flags), FIELD(io_sqring_offsets, dropped),
    FIELD(io_sqring_offsets, array), FIELD(io_sqring_offsets, resv1),
    FIELD(io_sqring_offsets, user_addr),
    FIELD(io_cqring_offsets, head), FIELD(io_cqring_offsets, tail),
    FIELD(io_cqring_offsets, ring_mask), FIELD(io_cqring_offsets, ring_entries),
    FIELD(io_cqring_offsets, overflow), FIELD(io_cqring_offsets, cqes),
    FIELD(io_cqring_offsets, flags), FIELD(io_cqring_offsets, resv1),
    FIELD(io_cqring_offsets, user_addr),
    FIELD(io_uring_params, sq_entries), FIELD(io_uring_params, cq_entries),
    FIELD(io_uring_params, flags), FIELD(io_uring_params, sq_thread_cpu),
    FIELD(io_uring_params, sq_thread_idle), FIELD(io_uring_params, features),
    FIELD(io_uring_params, wq_fd), FIELD(io_uring_params, resv), FIELD(io_uring_params, sq_off),
    FIELD(io_uring_params, cq_off),
    FIELD(io_uring_files_update, offset), FIELD(io_uring_files_update, resv),
    FIELD(io_uring_files_update, fds),
    FIELD(io_uring_region_desc, user_addr), FIELD(io_uring_region_desc, size),
    FIELD(io_uring_region_desc, flags), FIELD(io_uring_region_desc, id),
    FIELD(io_uring_region_desc, mmap_offset), FIELD(io_uring_region_desc, __resv),
    FIELD(io_uring_mem_region_reg, region_uptr), FIELD(io_uring_mem_region_reg, flags),
    FIELD(io_uring_mem_region_reg, __resv),
    FIELD(io_uring_rsrc_register, nr), FIELD(io_uring_rsrc_register, flags),
    FIELD(io_uring_rsrc_register, resv2), FIELD(io_uring_rsrc_register, data),
    FIELD(io_uring_rsrc_register, tags),
    FIELD(io_uring_rsrc_update, offset), FIELD(io_uring_rsrc_update, resv),
    FIELD(io_uring_rsrc_update, data),
    FIELD(io_uring_rsrc_update2, offset), FIELD(io_uring_rsrc_update2, resv),
    FIELD(io_uring_rsrc_update2, data), FIELD(io_uring_rsrc_update2, tags),
    FIELD(io_uring_rsrc_update2, nr), FIELD(io_uring_rsrc_update2, resv2),
    FIELD(io_uring_probe_op, op), FIELD(io_uring_probe_op, resv),
    FIELD(io_uring_probe_op, flags), FIELD(io_uring_probe_op, resv2),
    FIELD(io_uring_probe, last_op), FIELD(io_uring_probe, ops_len), FIELD(io_uring_probe, resv),
    FIELD(io_uring_probe, resv2), FIELD(io_uring_probe, ops),
    FIELD(io_uring_restriction, opcode), FIELD(io_uring_restriction, register_op),
    FIELD(io_uring_restriction, sqe_op), FIELD(io_uring_restriction, sqe_flags),
    FIELD(io_uring_restriction, resv), FIELD(io_uring_restriction, resv2),
    FIELD(io_uring_task_restriction, flags), FIELD(io_uring_task_restriction, nr_res),
    FIELD(io_uring_task_restriction, resv), FIELD(io_uring_task_restriction, restrictions),
    FIELD(io_uring_clock_register, clockid), FIELD(io_uring_clock_register, __resv),
    FIELD(io_uring_clone_buffers, src_fd), FIELD(io_uring_clone_buffers, flags),
    FIELD(io_uring_clone_buffers, src_off), FIELD(io_uring_clone_buffers, dst_off),
    FIELD(io_uring_clone_buffers, nr), FIELD(io_uring_clone_buffers, pad),
    FIELD(io_uring_buf, addr), FIELD(io_uring_buf, len), FIELD(io_uring_buf, bid),
    FIELD(io_uring_buf, resv),
    FIELD(io_uring_buf_ring, resv1), FIELD(io_uring_buf_ring, resv2),
    FIELD(io_uring_buf_ring, resv3), FIELD(io_uring_buf_ring, tail),
    FIELD(io_uring_buf_ring, bufs),
    FIELD(io_uring_buf_reg, ring_addr), FIELD(io_uring_buf_reg, ring_entries),
    FIELD(io_uring_buf_reg, bgid), FIELD(io_uring_buf_reg, flags),
    FIELD(io_uring_buf_reg, min_left), FIELD(io_uring_buf_reg, resv),
    FIELD(io_uring_buf_status, buf_group), FIELD(io_uring_buf_status, head),
    FIELD(io_uring_buf_status, resv),
    FIELD(io_uring_napi, busy_poll_to), FIELD(io_uring_napi, prefer_busy_poll),
    FIELD(io_uring_napi, opcode), FIELD(io_uring_napi, pad), FIELD(io_uring_napi, op_param),
    FIELD(io_uring_napi, resv),
    FIELD(io_uring_reg_wait, ts), FIELD(io_uring_reg_wait, min_wait_usec),
    FIELD(io_uring_reg_wait, flags), FIELD(io_uring_reg_wait, sigmask),
    FIELD(io_uring_reg_wait, sigmask_sz), FIELD(io_uring_reg_wait, pad),
    FIELD(io_uring_reg_wait, pad2),
    FIELD(io_uring_getevents_arg, sigmask), FIELD(io_uring_getevents_arg, sigmask_sz),
    FIELD(io_uring_getevents_arg, min_wait_usec), FIELD(io_uring_getevents_arg, ts),
    FIELD(io_uring_sync_cancel_reg, addr), FIELD(io_uring_sync_cancel_reg, fd),
    FIELD(io_uring_sync_cancel_reg, flags), FIELD(io_uring_sync_cancel_reg, timeout),
    FIELD(io_uring_sync_cancel_reg, opcode), FIELD(io_uring_sync_cancel_reg, pad),
    FIELD(io_uring_sync_cancel_reg, pad2),
    FIELD(io_uring_file_index_range, off), FIELD(io_uring_file_index_range, len),
    FIELD(io_uring_file_index_range, resv),
    FIELD(io_uring_recvmsg_out, namelen), FIELD(io_uring_recvmsg_out, controllen),
    FIELD(io_uring_recvmsg_out, payloadlen), FIELD(io_uring_recvmsg_out, flags),
    FIELD(io_timespec, tv_sec), FIELD(io_timespec, tv_nsec),
    FIELD(io_uring_zcrx_rqe, off), FIELD(io_uring_zcrx_rqe, len),
    FIELD(io_uring_zcrx_rqe, __pad),
    FIELD(io_uring_zcrx_cqe, off), FIELD(io_uring_zcrx_cqe, __pad),
    FIELD(io_uring_zcrx_offsets, head), FIELD(io_uring_zcrx_offsets, tail),
    FIELD(io_uring_zcrx_offsets, rqes), FIELD(io_uring_zcrx_offsets, __resv2),
    FIELD(io_uring_zcrx_offsets, __resv),
    FIELD(io_uring_zcrx_area_reg, addr), FIELD(io_uring_zcrx_area_reg, len),
    FIELD(io_uring_zcrx_area_reg, rq_area_token), FIELD(io_uring_zcrx_area_reg, flags),
    FIELD(io_uring_zcrx_area_reg, dmabuf_fd), FIELD(io_uring_zcrx_area_reg, __resv2),
    FIELD(zcrx_stats, copy_count), FIELD(zcrx_stats, copy_bytes),
    FIELD(zcrx_event_desc, user_data), FIELD(zcrx_event_desc, type_mask),
    FIELD(zcrx_event_desc, flags), FIELD(zcrx_event_desc, stats_offset),
    FIELD(zcrx_event_desc, __resv2),
    FIELD(io_uring_zcrx_ifq_reg, if_idx), FIELD(io_uring_zcrx_ifq_reg, if_rxq),
    FIELD(io_uring_zcrx_ifq_reg, rq_entries), FIELD(io_uring_zcrx_ifq_reg, flags),
    FIELD(io_uring_zcrx_ifq_reg, area_ptr), FIELD(io_uring_zcrx_ifq_reg, region_ptr),
    FIELD(io_uring_zcrx_ifq_reg, offsets), FIELD(io_uring_zcrx_ifq_reg, zcrx_id),
    FIELD(io_uring_zcrx_ifq_reg, rx_buf_len), FIELD(io_uring_zcrx_ifq_reg, event_desc),
    FIELD(io_uring_zcrx_ifq_reg, __resv),
    FIELD(zcrx_ctrl_flush_rq, __resv),
    FIELD(zcrx_ctrl_export, zcrx_fd), FIELD(zcrx_ctrl_export, __resv1),
    FIELD(zcrx_ctrl_arm_event, event_type), FIELD(zcrx_ctrl_arm_event, __resv),
    FIELD(zcrx_ctrl_add_area, area_ptr), FIELD(zcrx_ctrl_add_area, __resv),
    FIELD(zcrx_ctrl, zcrx_id), FIELD(zcrx_ctrl, op), FIELD(zcrx_ctrl, __resv),
    FIELD(zcrx_ctrl, zc_export), FIELD(zcrx_ctrl, zc_flush), FIELD(zcrx_ctrl, zc_arm_event),
    FIELD(zcrx_ctrl, zc_area),
    FIELD(io_uring_query_hdr, next_entry), FIELD(io_uring_query_hdr, query_data),
    FIELD(io_uring_query_hdr, query_op), FIELD(io_uring_query_hdr, size),
    FIELD(io_uring_query_hdr, result), FIELD(io_uring_query_hdr, __resv),
    FIELD(io_uring_query_opcode, nr_request_opcodes),
    FIELD(io_uring_query_opcode, nr_register_opcodes),
    FIELD(io_uring_query_opcode, feature_flags), FIELD(io_uring_query_opcode, ring_setup_flags),
    FIELD(io_uring_query_opcode, enter_flags), FIELD(io_uring_query_opcode, sqe_flags),
    FIELD(io_uring_query_opcode, nr_query_opcodes), FIELD(io_uring_query_opcode, __pad),
    FIELD(io_uring_query_zcrx, register_flags), FIELD(io_uring_query_zcrx, area_flags),
    FIELD(io_uring_query_zcrx, nr_ctrl_opcodes), FIELD(io_uring_query_zcrx, features),
    FIELD(io_uring_query_zcrx, rq_hdr_size), FIELD(io_uring_query_zcrx, rq_hdr_alignment),
    FIELD(io_uring_query_zcrx, __resv2),
    FIELD(io_uring_query_zcrx_event, event_flags), FIELD(io_uring_query_zcrx_event, stats_size),
    FIELD(io_uring_query_zcrx_event, stats_off_alignment),
    FIELD(io_uring_query_zcrx_event, __resv1), FIELD(io_uring_query_zcrx_event, __resv2),
    FIELD(io_uring_query_scq, hdr_size), FIELD(io_uring_query_scq, hdr_alignment),
    FIELD(futex_waitv, val), FIELD(futex_waitv, uaddr), FIELD(futex_waitv, flags),
    FIELD(futex_waitv, __reserved),
    FIELD(__kernel_timespec, tv_sec), FIELD(__kernel_timespec, tv_nsec),
};

static int by_constant(const void *left, const void *right)
{
    return strcmp(((const struct constant *)left)->name, ((const struct constant *)right)->name);
}

static int by_layout(const void *left, const void *right)
{
    return strcmp(((const struct layout *)left)->name, ((const struct layout *)right)->name);
}

static int by_field(const void *left, const void *right)
{
    const struct field *a = left;
    const struct field *b = right;
    int owner = strcmp(a->owner, b->owner);

    return owner != 0 ? owner : strcmp(a->name, b->name);
}

static void print_constants(void)
{
    printf("  \"constants\": {\n");
    for (size_t i = 0; i < COUNT(constants); i++) {
        const struct constant *c = &constants[i];
        const char *end = i + 1 < COUNT(constants) ? "," : "";

        if (c->is_signed)
            printf("    \"%s\": %lld%s\n", c->name, (long long)c->value, end);
        else
            printf("    \"%s\": %llu%s\n", c->name, c->value, end);
    }
    printf("  },\n");
}

static void print_layouts(void)
{
    size_t next = 0;

    printf("  \"structs\": {\n");
    for (size_t i = 0; i < COUNT(layouts); i++) {
        const struct layout *s = &layouts[i];
        const char *separator = "";

        printf("    \"%s\": {\"align\": %zu, \"fields\": {", s->name, s->align);
        for (; next < COUNT(fields) && strcmp(fields[next].owner, s->name) == 0; next++) {
            printf("%s\"%s\": %zu", separator, fields[next].name, fields[next].offset);
            separator = ", ";
        }
        printf("}, \"size\": %zu}%s\n", s->size, i + 1 < COUNT(layouts) ? "," : "");
    }
    printf("  }\n");
}

int main(void)
{
    qsort(constants, COUNT(constants), sizeof(constants[0]), by_constant);
    qsort(layouts, COUNT(layouts), sizeof(layouts[0]), by_layout);
    qsort(fields, COUNT(fields), sizeof(fields[0]), by_field);

    printf("{\n");
    print_constants();
    print_layouts();
    printf("}\n");
    return fflush(stdout) == 0 && !ferror(stdout) ? EXIT_SUCCESS : EXIT_FAILURE;
}
