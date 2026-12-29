//! Prints the UAPI layout compiled into `liburing` in the format of `abi_oracle_c.c`.
use std::{
    collections::BTreeMap,
    env,
    io::{self, Write},
    mem::{align_of, offset_of, size_of},
    process::ExitCode,
};

use liburing::backend::sys::{cqe, futex, params, query_bpf, register, sqe, zcrx};
use serde::Serialize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Serialize)]
#[serde(untagged)]
enum ConstValue {
    Unsigned(u64),
    Signed(i64),
}

#[derive(Serialize)]
struct StructLayout {
    align: usize,
    fields: BTreeMap<&'static str, usize>,
    size: usize,
}

#[derive(Serialize)]
struct AbiReport {
    constants: BTreeMap<&'static str, ConstValue>,
    structs: BTreeMap<&'static str, StructLayout>,
}

fn collect_constants() -> BTreeMap<&'static str, ConstValue> {
    let mut out = BTreeMap::new();
    macro_rules! uconst {
        ($module:ident::$name:ident) => {
            out.insert(
                stringify!($name),
                ConstValue::Unsigned($module::$name as u64),
            );
        };
        ($module:ident::$name:ident => $c_name:literal) => {
            out.insert($c_name, ConstValue::Unsigned($module::$name as u64));
        };
    }
    macro_rules! sconst {
        ($module:ident::$name:ident) => {
            out.insert(stringify!($name), ConstValue::Signed($module::$name as i64));
        };
    }

    // Operations (0..=64 + LAST)
    uconst!(sqe::IORING_OP_NOP);
    uconst!(sqe::IORING_OP_READV);
    uconst!(sqe::IORING_OP_WRITEV);
    uconst!(sqe::IORING_OP_FSYNC);
    uconst!(sqe::IORING_OP_READ_FIXED);
    uconst!(sqe::IORING_OP_WRITE_FIXED);
    uconst!(sqe::IORING_OP_POLL_ADD);
    uconst!(sqe::IORING_OP_POLL_REMOVE);
    uconst!(sqe::IORING_OP_SYNC_FILE_RANGE);
    uconst!(sqe::IORING_OP_SENDMSG);
    uconst!(sqe::IORING_OP_RECVMSG);
    uconst!(sqe::IORING_OP_TIMEOUT);
    uconst!(sqe::IORING_OP_TIMEOUT_REMOVE);
    uconst!(sqe::IORING_OP_ACCEPT);
    uconst!(sqe::IORING_OP_ASYNC_CANCEL);
    uconst!(sqe::IORING_OP_LINK_TIMEOUT);
    uconst!(sqe::IORING_OP_CONNECT);
    uconst!(sqe::IORING_OP_FALLOCATE);
    uconst!(sqe::IORING_OP_OPENAT);
    uconst!(sqe::IORING_OP_CLOSE);
    uconst!(sqe::IORING_OP_FILES_UPDATE);
    uconst!(sqe::IORING_OP_STATX);
    uconst!(sqe::IORING_OP_READ);
    uconst!(sqe::IORING_OP_WRITE);
    uconst!(sqe::IORING_OP_FADVISE);
    uconst!(sqe::IORING_OP_MADVISE);
    uconst!(sqe::IORING_OP_SEND);
    uconst!(sqe::IORING_OP_RECV);
    uconst!(sqe::IORING_OP_OPENAT2);
    uconst!(sqe::IORING_OP_EPOLL_CTL);
    uconst!(sqe::IORING_OP_SPLICE);
    uconst!(sqe::IORING_OP_PROVIDE_BUFFERS);
    uconst!(sqe::IORING_OP_REMOVE_BUFFERS);
    uconst!(sqe::IORING_OP_TEE);
    uconst!(sqe::IORING_OP_SHUTDOWN);
    uconst!(sqe::IORING_OP_RENAMEAT);
    uconst!(sqe::IORING_OP_UNLINKAT);
    uconst!(sqe::IORING_OP_MKDIRAT);
    uconst!(sqe::IORING_OP_SYMLINKAT);
    uconst!(sqe::IORING_OP_LINKAT);
    uconst!(sqe::IORING_OP_MSG_RING);
    uconst!(sqe::IORING_OP_FSETXATTR);
    uconst!(sqe::IORING_OP_SETXATTR);
    uconst!(sqe::IORING_OP_FGETXATTR);
    uconst!(sqe::IORING_OP_GETXATTR);
    uconst!(sqe::IORING_OP_SOCKET);
    uconst!(sqe::IORING_OP_URING_CMD);
    uconst!(sqe::IORING_OP_SEND_ZC);
    uconst!(sqe::IORING_OP_SENDMSG_ZC);
    uconst!(sqe::IORING_OP_READ_MULTISHOT);
    uconst!(sqe::IORING_OP_WAITID);
    uconst!(sqe::IORING_OP_FUTEX_WAIT);
    uconst!(sqe::IORING_OP_FUTEX_WAKE);
    uconst!(sqe::IORING_OP_FUTEX_WAITV);
    uconst!(sqe::IORING_OP_FIXED_FD_INSTALL);
    uconst!(sqe::IORING_OP_FTRUNCATE);
    uconst!(sqe::IORING_OP_BIND);
    uconst!(sqe::IORING_OP_LISTEN);
    uconst!(sqe::IORING_OP_RECV_ZC);
    uconst!(sqe::IORING_OP_EPOLL_WAIT);
    uconst!(sqe::IORING_OP_READV_FIXED);
    uconst!(sqe::IORING_OP_WRITEV_FIXED);
    uconst!(sqe::IORING_OP_PIPE);
    uconst!(sqe::IORING_OP_NOP128);
    uconst!(sqe::IORING_OP_URING_CMD128);
    uconst!(sqe::IORING_OP_LAST);

    // Submission flags & per-op SQE flags
    uconst!(sqe::IOSQE_FIXED_FILE);
    uconst!(sqe::IOSQE_IO_DRAIN);
    uconst!(sqe::IOSQE_IO_LINK);
    uconst!(sqe::IOSQE_IO_HARDLINK);
    uconst!(sqe::IOSQE_ASYNC);
    uconst!(sqe::IOSQE_BUFFER_SELECT);
    uconst!(sqe::IOSQE_CQE_SKIP_SUCCESS);
    uconst!(sqe::IORING_RW_ATTR_FLAG_PI);
    uconst!(sqe::IORING_FILE_INDEX_ALLOC);
    uconst!(sqe::IORING_RECV_MULTISHOT);

    // Setup flags
    uconst!(params::IORING_SETUP_IOPOLL);
    uconst!(params::IORING_SETUP_SQPOLL);
    uconst!(params::IORING_SETUP_SQ_AFF);
    uconst!(params::IORING_SETUP_CQSIZE);
    uconst!(params::IORING_SETUP_CLAMP);
    uconst!(params::IORING_SETUP_ATTACH_WQ);
    uconst!(params::IORING_SETUP_R_DISABLED);
    uconst!(params::IORING_SETUP_SUBMIT_ALL);
    uconst!(params::IORING_SETUP_COOP_TASKRUN);
    uconst!(params::IORING_SETUP_TASKRUN_FLAG);
    uconst!(params::IORING_SETUP_SQE128);
    uconst!(params::IORING_SETUP_CQE32);
    uconst!(params::IORING_SETUP_SINGLE_ISSUER);
    uconst!(params::IORING_SETUP_DEFER_TASKRUN);
    uconst!(params::IORING_SETUP_NO_MMAP);
    uconst!(params::IORING_SETUP_REGISTERED_FD_ONLY);
    uconst!(params::IORING_SETUP_NO_SQARRAY);
    uconst!(params::IORING_SETUP_HYBRID_IOPOLL);
    uconst!(params::IORING_SETUP_CQE_MIXED);
    uconst!(params::IORING_SETUP_SQE_MIXED);
    uconst!(params::IORING_SETUP_SQ_REWIND);

    // Features
    uconst!(params::IORING_FEAT_SINGLE_MMAP);
    uconst!(params::IORING_FEAT_NODROP);
    uconst!(params::IORING_FEAT_SUBMIT_STABLE);
    uconst!(params::IORING_FEAT_RW_CUR_POS);
    uconst!(params::IORING_FEAT_CUR_PERSONALITY);
    uconst!(params::IORING_FEAT_FAST_POLL);
    uconst!(params::IORING_FEAT_POLL_32BITS);
    uconst!(params::IORING_FEAT_SQPOLL_NONFIXED);
    uconst!(params::IORING_FEAT_EXT_ARG);
    uconst!(params::IORING_FEAT_NATIVE_WORKERS);
    uconst!(params::IORING_FEAT_RSRC_TAGS);
    uconst!(params::IORING_FEAT_CQE_SKIP);
    uconst!(params::IORING_FEAT_LINKED_FILE);
    uconst!(params::IORING_FEAT_REG_REG_RING);
    uconst!(params::IORING_FEAT_RECVSEND_BUNDLE);
    uconst!(params::IORING_FEAT_MIN_TIMEOUT);
    uconst!(params::IORING_FEAT_RW_ATTR);
    uconst!(params::IORING_FEAT_NO_IOWAIT);

    // Enter flags
    uconst!(params::IORING_ENTER_GETEVENTS);
    uconst!(params::IORING_ENTER_SQ_WAKEUP);
    uconst!(params::IORING_ENTER_SQ_WAIT);
    uconst!(params::IORING_ENTER_EXT_ARG);
    uconst!(params::IORING_ENTER_REGISTERED_RING);
    uconst!(params::IORING_ENTER_ABS_TIMER);
    uconst!(params::IORING_ENTER_EXT_ARG_REG);
    uconst!(params::IORING_ENTER_NO_IOWAIT);

    // Ring flags & mmap offsets
    uconst!(params::IORING_SQ_NEED_WAKEUP);
    uconst!(params::IORING_SQ_CQ_OVERFLOW);
    uconst!(params::IORING_SQ_TASKRUN);
    uconst!(params::IORING_CQ_EVENTFD_DISABLED);
    uconst!(params::IORING_OFF_SQ_RING);
    uconst!(params::IORING_OFF_CQ_RING);
    uconst!(params::IORING_OFF_SQES);
    uconst!(params::IORING_OFF_PBUF_RING);
    uconst!(params::IORING_OFF_PBUF_SHIFT);
    uconst!(params::IORING_OFF_MMAP_MASK);
    uconst!(params::IORING_REG_WAIT_TS);

    // Completions
    uconst!(cqe::IORING_CQE_F_BUFFER);
    uconst!(cqe::IORING_CQE_F_MORE);
    uconst!(cqe::IORING_CQE_F_SOCK_NONEMPTY);
    uconst!(cqe::IORING_CQE_F_NOTIF);
    uconst!(cqe::IORING_CQE_F_BUF_MORE);
    uconst!(cqe::IORING_CQE_F_SKIP);
    uconst!(cqe::IORING_CQE_F_32);
    uconst!(cqe::IORING_CQE_BUFFER_SHIFT);
    uconst!(cqe::IORING_NOTIF_USAGE_ZC_COPIED);

    // Registration opcodes & flags
    uconst!(register::IORING_REGISTER_BUFFERS);
    uconst!(register::IORING_UNREGISTER_BUFFERS);
    uconst!(register::IORING_REGISTER_FILES);
    uconst!(register::IORING_UNREGISTER_FILES);
    uconst!(register::IORING_REGISTER_EVENTFD);
    uconst!(register::IORING_UNREGISTER_EVENTFD);
    uconst!(register::IORING_REGISTER_FILES_UPDATE);
    uconst!(register::IORING_REGISTER_EVENTFD_ASYNC);
    uconst!(register::IORING_REGISTER_PROBE);
    uconst!(register::IORING_REGISTER_PERSONALITY);
    uconst!(register::IORING_UNREGISTER_PERSONALITY);
    uconst!(register::IORING_REGISTER_RESTRICTIONS);
    uconst!(register::IORING_REGISTER_ENABLE_RINGS);
    uconst!(register::IORING_REGISTER_FILES2);
    uconst!(register::IORING_REGISTER_FILES_UPDATE2);
    uconst!(register::IORING_REGISTER_BUFFERS2);
    uconst!(register::IORING_REGISTER_BUFFERS_UPDATE);
    uconst!(register::IORING_REGISTER_IOWQ_AFF);
    uconst!(register::IORING_UNREGISTER_IOWQ_AFF);
    uconst!(register::IORING_REGISTER_IOWQ_MAX_WORKERS);
    uconst!(register::IORING_REGISTER_RING_FDS);
    uconst!(register::IORING_UNREGISTER_RING_FDS);
    uconst!(register::IORING_REGISTER_PBUF_RING);
    uconst!(register::IORING_UNREGISTER_PBUF_RING);
    uconst!(register::IORING_REGISTER_SYNC_CANCEL);
    uconst!(register::IORING_REGISTER_FILE_ALLOC_RANGE);
    uconst!(register::IORING_REGISTER_PBUF_STATUS);
    uconst!(register::IORING_REGISTER_NAPI);
    uconst!(register::IORING_UNREGISTER_NAPI);
    uconst!(register::IORING_REGISTER_CLOCK);
    uconst!(register::IORING_REGISTER_CLONE_BUFFERS);
    uconst!(register::IORING_REGISTER_SEND_MSG_RING);
    uconst!(register::IORING_REGISTER_ZCRX_IFQ);
    uconst!(register::IORING_REGISTER_RESIZE_RINGS);
    uconst!(register::IORING_REGISTER_MEM_REGION);
    uconst!(register::IORING_REGISTER_QUERY);
    uconst!(register::IORING_REGISTER_ZCRX_CTRL);
    uconst!(register::IORING_REGISTER_BPF_FILTER);
    uconst!(register::IORING_REGISTER_LAST);
    uconst!(register::IORING_REGISTER_USE_REGISTERED_RING);
    sconst!(register::IORING_REGISTER_FILES_SKIP);
    uconst!(register::IORING_RSRC_REGISTER_SPARSE);
    uconst!(register::IO_URING_OP_SUPPORTED);
    uconst!(register::IORING_MEM_REGION_TYPE_USER);
    uconst!(register::IORING_MEM_REGION_REG_WAIT_ARG);
    uconst!(register::IORING_REGISTER_SRC_REGISTERED);
    uconst!(register::IORING_REGISTER_DST_REPLACE);
    uconst!(register::IOU_PBUF_RING_MMAP);
    uconst!(register::IOU_PBUF_RING_INC);
    uconst!(register::IO_WQ_BOUND);
    uconst!(register::IO_WQ_UNBOUND);
    uconst!(register::IO_URING_NAPI_REGISTER_OP);
    uconst!(register::IO_URING_NAPI_STATIC_ADD_ID);
    uconst!(register::IO_URING_NAPI_STATIC_DEL_ID);
    uconst!(register::IO_URING_NAPI_TRACKING_DYNAMIC);
    uconst!(register::IO_URING_NAPI_TRACKING_STATIC);
    uconst!(register::IO_URING_NAPI_TRACKING_INACTIVE);
    uconst!(register::IORING_RESTRICTION_REGISTER_OP);
    uconst!(register::IORING_RESTRICTION_SQE_OP);
    uconst!(register::IORING_RESTRICTION_SQE_FLAGS_ALLOWED);
    uconst!(register::IORING_RESTRICTION_SQE_FLAGS_REQUIRED);
    uconst!(register::IORING_RESTRICTION_LAST);

    // Zero-copy receive
    uconst!(zcrx::IORING_ZCRX_AREA_SHIFT);
    uconst!(zcrx::IORING_ZCRX_AREA_MASK);
    uconst!(zcrx::IORING_ZCRX_AREA_DMABUF);
    uconst!(zcrx::ZCRX_REG_IMPORT);
    uconst!(zcrx::ZCRX_REG_NODEV);
    uconst!(zcrx::ZCRX_FEATURE_RX_PAGE_SIZE);
    uconst!(zcrx::ZCRX_FEATURE_EVENT);
    uconst!(zcrx::ZCRX_CTRL_FLUSH_RQ);
    uconst!(zcrx::ZCRX_CTRL_EXPORT);
    uconst!(zcrx::ZCRX_CTRL_ARM_EVENT);
    uconst!(zcrx::ZCRX_CTRL_ADD_AREA);
    uconst!(zcrx::ZCRX_CTRL_LAST => "__ZCRX_CTRL_LAST");

    // Query
    uconst!(query_bpf::IO_URING_QUERY_OPCODES);
    uconst!(query_bpf::IO_URING_QUERY_ZCRX);
    uconst!(query_bpf::IO_URING_QUERY_SCQ);
    uconst!(query_bpf::IO_URING_QUERY_ZCRX_EVENT);
    uconst!(query_bpf::IO_URING_QUERY_MAX => "__IO_URING_QUERY_MAX");

    // Futex2
    uconst!(futex::FUTEX2_SIZE_U8);
    uconst!(futex::FUTEX2_SIZE_U16);
    uconst!(futex::FUTEX2_SIZE_U32);
    uconst!(futex::FUTEX2_SIZE_U64);
    uconst!(futex::FUTEX2_SIZE_MASK);
    uconst!(futex::FUTEX2_NUMA);
    uconst!(futex::FUTEX2_MPOL);
    uconst!(futex::FUTEX2_PRIVATE);
    sconst!(futex::FUTEX_NO_NODE);
    uconst!(futex::FUTEX_WAITV_MAX);
    uconst!(futex::FUTEX_BITSET_MATCH_ANY);

    out
}

fn collect_structs(corrupt_offset: bool) -> BTreeMap<&'static str, StructLayout> {
    let mut out = BTreeMap::new();
    macro_rules! record {
        ($rust:ty => $c_name:literal { $($c_field:literal : $r_field:ident),* $(,)? }) => {{
            let mut fields = BTreeMap::new();
            $(fields.insert($c_field, offset_of!($rust, $r_field));)*
            out.insert($c_name, StructLayout {
                align: align_of::<$rust>(),
                fields,
                size: size_of::<$rust>(),
            });
        }};
    }

    record!(sqe::RawSqe => "io_uring_sqe" {
        "opcode": opcode,
        "flags": flags,
        "ioprio": ioprio,
        "fd": fd,
        "off": off,
        "addr2": off,
        "cmd_op": off,
        "addr": addr,
        "splice_off_in": addr,
        "level": addr,
        "len": len,
        "rw_flags": operation_flags,
        "fsync_flags": operation_flags,
        "poll_events": operation_flags,
        "poll32_events": operation_flags,
        "sync_range_flags": operation_flags,
        "msg_flags": operation_flags,
        "timeout_flags": operation_flags,
        "accept_flags": operation_flags,
        "cancel_flags": operation_flags,
        "open_flags": operation_flags,
        "statx_flags": operation_flags,
        "fadvise_advice": operation_flags,
        "splice_flags": operation_flags,
        "rename_flags": operation_flags,
        "unlink_flags": operation_flags,
        "hardlink_flags": operation_flags,
        "xattr_flags": operation_flags,
        "msg_ring_flags": operation_flags,
        "uring_cmd_flags": operation_flags,
        "waitid_flags": operation_flags,
        "futex_flags": operation_flags,
        "install_fd_flags": operation_flags,
        "nop_flags": operation_flags,
        "pipe_flags": operation_flags,
        "user_data": user_data,
        "buf_index": buf_index,
        "buf_group": buf_index,
        "personality": personality,
        "splice_fd_in": splice_fd_in,
        "file_index": splice_fd_in,
        "zcrx_ifq_idx": splice_fd_in,
        "optlen": splice_fd_in,
        "addr_len": splice_fd_in,
        "write_stream": splice_fd_in,
        "addr3": addr3,
        "attr_ptr": addr3,
        "optval": addr3,
        "cmd": addr3,
        "attr_type_mask": pad2,
    });
    record!(sqe::IoUringAttrPi => "io_uring_attr_pi" {
        "flags": flags, "app_tag": app_tag, "len": len, "addr": addr, "seed": seed, "rsvd": rsvd,
    });
    record!(cqe::RawCqe => "io_uring_cqe" {
        "user_data": user_data, "res": res, "flags": flags,
    });
    record!(params::IoSqringOffsets => "io_sqring_offsets" {
        "head": head, "tail": tail, "ring_mask": ring_mask, "ring_entries": ring_entries,
        "flags": flags, "dropped": dropped, "array": array, "resv1": resv1, "user_addr": user_addr,
    });
    record!(params::IoCqringOffsets => "io_cqring_offsets" {
        "head": head, "tail": tail, "ring_mask": ring_mask, "ring_entries": ring_entries,
        "overflow": overflow, "cqes": cqes, "flags": flags, "resv1": resv1, "user_addr": user_addr,
    });
    record!(params::IoUringParams => "io_uring_params" {
        "sq_entries": sq_entries, "cq_entries": cq_entries, "flags": flags,
        "sq_thread_cpu": sq_thread_cpu, "sq_thread_idle": sq_thread_idle, "features": features,
        "wq_fd": wq_fd, "resv": resv, "sq_off": sq_off, "cq_off": cq_off,
    });
    record!(register::IoUringFilesUpdate => "io_uring_files_update" {
        "offset": offset, "resv": resv, "fds": fds,
    });
    record!(register::IoUringRegionDesc => "io_uring_region_desc" {
        "user_addr": user_addr, "size": size, "flags": flags, "id": id,
        "mmap_offset": mmap_offset, "__resv": __resv,
    });
    record!(register::IoUringMemRegionReg => "io_uring_mem_region_reg" {
        "region_uptr": region_uptr, "flags": flags, "__resv": __resv,
    });
    record!(register::IoUringRsrcRegister => "io_uring_rsrc_register" {
        "nr": nr, "flags": flags, "resv2": resv2, "data": data, "tags": tags,
    });
    record!(register::IoUringRsrcUpdate => "io_uring_rsrc_update" {
        "offset": offset, "resv": resv, "data": data,
    });
    record!(register::IoUringRsrcUpdate2 => "io_uring_rsrc_update2" {
        "offset": offset, "resv": resv, "data": data, "tags": tags, "nr": nr, "resv2": resv2,
    });
    record!(register::IoUringProbeOp => "io_uring_probe_op" {
        "op": op, "resv": resv, "flags": flags, "resv2": resv2,
    });
    record!(register::IoUringProbeHeader => "io_uring_probe" {
        "last_op": last_op, "ops_len": ops_len, "resv": resv, "resv2": resv2,
    });
    record!(register::IoUringRestriction => "io_uring_restriction" {
        "opcode": opcode, "register_op": register_op, "sqe_op": register_op,
        "sqe_flags": register_op, "resv": resv, "resv2": resv2,
    });
    record!(register::IoUringTaskRestrictionHeader => "io_uring_task_restriction" {
        "flags": flags, "nr_res": nr_res, "resv": resv,
    });
    record!(register::IoUringClockRegister => "io_uring_clock_register" {
        "clockid": clockid, "__resv": __resv,
    });
    record!(register::IoUringCloneBuffers => "io_uring_clone_buffers" {
        "src_fd": src_fd, "flags": flags, "src_off": src_off, "dst_off": dst_off,
        "nr": nr, "pad": pad,
    });
    record!(register::IoUringBuf => "io_uring_buf" {
        "addr": addr, "len": len, "bid": bid, "resv": resv,
    });
    record!(register::IoUringBufRingHeader => "io_uring_buf_ring" {
        "resv1": resv1, "resv2": resv2, "resv3": resv3, "tail": tail,
    });
    record!(register::IoUringBufReg => "io_uring_buf_reg" {
        "ring_addr": ring_addr, "ring_entries": ring_entries, "bgid": bgid,
        "flags": flags, "min_left": min_left, "resv": resv,
    });
    record!(register::IoUringBufStatus => "io_uring_buf_status" {
        "buf_group": buf_group, "head": head, "resv": resv,
    });
    record!(register::IoUringNapi => "io_uring_napi" {
        "busy_poll_to": busy_poll_to, "prefer_busy_poll": prefer_busy_poll,
        "opcode": opcode, "pad": pad, "op_param": op_param, "resv": resv,
    });
    record!(params::IoUringRegWait => "io_uring_reg_wait" {
        "ts": ts, "min_wait_usec": min_wait_usec, "flags": flags,
        "sigmask": sigmask, "sigmask_sz": sigmask_sz, "pad": pad, "pad2": pad2,
    });
    record!(params::IoUringGeteventsArg => "io_uring_getevents_arg" {
        "sigmask": sigmask, "sigmask_sz": sigmask_sz, "min_wait_usec": min_wait_usec, "ts": ts,
    });
    record!(register::IoUringSyncCancelReg => "io_uring_sync_cancel_reg" {
        "addr": addr, "fd": fd, "flags": flags, "timeout": timeout,
        "opcode": opcode, "pad": pad, "pad2": pad2,
    });
    record!(register::IoUringFileIndexRange => "io_uring_file_index_range" {
        "off": off, "len": len, "resv": resv,
    });
    record!(register::IoUringRecvmsgOut => "io_uring_recvmsg_out" {
        "namelen": namelen, "controllen": controllen, "payloadlen": payloadlen, "flags": flags,
    });
    record!(params::IoTimespec => "io_timespec" {
        "tv_sec": tv_sec, "tv_nsec": tv_nsec,
    });
    record!(zcrx::IoUringZcrxRqe => "io_uring_zcrx_rqe" {
        "off": off, "len": len, "__pad": __pad,
    });
    record!(zcrx::IoUringZcrxCqe => "io_uring_zcrx_cqe" {
        "off": off, "__pad": __pad,
    });
    record!(zcrx::IoUringZcrxOffsets => "io_uring_zcrx_offsets" {
        "head": head, "tail": tail, "rqes": rqes, "__resv2": __resv2, "__resv": __resv,
    });
    record!(zcrx::IoUringZcrxAreaReg => "io_uring_zcrx_area_reg" {
        "addr": addr, "len": len, "rq_area_token": rq_area_token,
        "flags": flags, "dmabuf_fd": dmabuf_fd, "__resv2": __resv2,
    });
    record!(zcrx::IoUringZcrxIfqReg => "io_uring_zcrx_ifq_reg" {
        "if_idx": if_idx, "if_rxq": if_rxq, "rq_entries": rq_entries, "flags": flags,
        "area_ptr": area_ptr, "region_ptr": region_ptr, "offsets": offsets,
        "zcrx_id": zcrx_id, "rx_buf_len": rx_buf_len, "event_desc": __resv,
    });
    record!(zcrx::ZcrxCtrlFlushRq => "zcrx_ctrl_flush_rq" {
        "__resv": __resv,
    });
    record!(zcrx::ZcrxCtrlExport => "zcrx_ctrl_export" {
        "zcrx_fd": zcrx_fd, "__resv1": __resv1,
    });
    record!(zcrx::ZcrxCtrl => "zcrx_ctrl" {
        "zcrx_id": zcrx_id, "op": op, "__resv": __resv,
        "zc_export": payload, "zc_flush": payload, "zc_arm_event": payload, "zc_area": payload,
    });
    record!(query_bpf::IoUringQueryHdr => "io_uring_query_hdr" {
        "next_entry": next_entry, "query_data": query_data, "query_op": query_op,
        "size": size, "result": result, "__resv": __resv,
    });
    record!(query_bpf::IoUringQueryOpcode => "io_uring_query_opcode" {
        "nr_request_opcodes": nr_request_opcodes, "nr_register_opcodes": nr_register_opcodes,
        "feature_flags": feature_flags, "ring_setup_flags": ring_setup_flags,
        "enter_flags": enter_flags, "sqe_flags": sqe_flags,
        "nr_query_opcodes": nr_query_opcodes, "__pad": __pad,
    });
    record!(query_bpf::IoUringQueryZcrx => "io_uring_query_zcrx" {
        "register_flags": register_flags, "area_flags": area_flags,
        "nr_ctrl_opcodes": nr_ctrl_opcodes, "features": features,
        "rq_hdr_size": rq_hdr_size, "rq_hdr_alignment": rq_hdr_alignment, "__resv2": __resv2,
    });
    record!(query_bpf::IoUringQueryScq => "io_uring_query_scq" {
        "hdr_size": hdr_size, "hdr_alignment": hdr_alignment,
    });
    record!(futex::FutexWaitv => "futex_waitv" {
        "val": val, "uaddr": uaddr, "flags": flags, "__reserved": __reserved,
    });
    record!(params::KernelTimespec => "__kernel_timespec" {
        "tv_sec": tv_sec, "tv_nsec": tv_nsec,
    });

    if corrupt_offset {
        // Negative control: shift one mandatory SQE field offset by +4 bytes to verify
        // that the cross-language ABI oracle rejects silent struct drift.
        if let Some(sqe_layout) = out.get_mut("io_uring_sqe")
            && let Some(user_data_offset) = sqe_layout.fields.get_mut("user_data")
        {
            *user_data_offset += 4;
        }
    }

    out
}

fn main() -> ExitCode {
    let mut corrupt_offset = false;
    for arg in env::args().skip(1) {
        if arg == "--corrupt-offset" {
            corrupt_offset = true;
        } else {
            eprintln!("uapi_oracle_rs: unsupported argument {arg:?}");
            return ExitCode::from(2);
        }
    }

    let report = AbiReport {
        constants: collect_constants(),
        structs: collect_structs(corrupt_offset),
    };

    let json = match serde_json::to_string_pretty(&report) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("uapi_oracle_rs: failed to serialize report: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout
        .write_all(json.as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
    {
        eprintln!("uapi_oracle_rs: failed to write report: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
