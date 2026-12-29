"""UAPI layout comparison and stateful fuzzing suite."""
import json
import os
import re
import shutil
from collections.abc import Mapping
from pathlib import Path

import ledger
import prepare_host

SUITE_NAME = "fuzz"
MIN_STRUCT_COUNT = 30
MIN_CONSTANT_COUNT = 150
EXPECTED_OP_LAST = 65
EXPECTED_REGISTER_LAST = 38
CORRUPTED_FIELD = "io_uring_sqe.user_data"

FUZZ_TARGETS = (
    "fuzz_uapi_cqe",
    "fuzz_slab_stateful",
    "fuzz_payload_route",
    "fuzz_buffer_ring",
)

MANDATORY_STRUCTS = (
    "__kernel_timespec",
    "futex_waitv",
    "io_cqring_offsets",
    "io_sqring_offsets",
    "io_timespec",
    "io_uring_attr_pi",
    "io_uring_buf",
    "io_uring_buf_reg",
    "io_uring_buf_ring",
    "io_uring_buf_status",
    "io_uring_clock_register",
    "io_uring_clone_buffers",
    "io_uring_cqe",
    "io_uring_file_index_range",
    "io_uring_files_update",
    "io_uring_getevents_arg",
    "io_uring_mem_region_reg",
    "io_uring_napi",
    "io_uring_params",
    "io_uring_probe",
    "io_uring_probe_op",
    "io_uring_query_hdr",
    "io_uring_query_opcode",
    "io_uring_query_scq",
    "io_uring_query_zcrx",
    "io_uring_recvmsg_out",
    "io_uring_reg_wait",
    "io_uring_region_desc",
    "io_uring_restriction",
    "io_uring_rsrc_register",
    "io_uring_rsrc_update",
    "io_uring_rsrc_update2",
    "io_uring_sqe",
    "io_uring_sync_cancel_reg",
    "io_uring_task_restriction",
    "io_uring_zcrx_area_reg",
    "io_uring_zcrx_cqe",
    "io_uring_zcrx_ifq_reg",
    "io_uring_zcrx_offsets",
    "io_uring_zcrx_rqe",
    "zcrx_ctrl",
    "zcrx_ctrl_export",
    "zcrx_ctrl_flush_rq",
)

MANDATORY_STRUCT_FIELDS: Mapping[str, tuple[str, ...]] = {
    "io_uring_sqe": (
        "opcode", "flags", "ioprio", "fd", "off", "addr", "len", "rw_flags",
        "user_data", "buf_index", "personality", "splice_fd_in", "file_index",
        "addr3", "attr_type_mask",
    ),
    "io_uring_cqe": ("user_data", "res", "flags"),
    "io_uring_params": (
        "sq_entries", "cq_entries", "flags", "sq_thread_cpu", "sq_thread_idle",
        "features", "wq_fd", "resv", "sq_off", "cq_off",
    ),
    "io_sqring_offsets": (
        "head", "tail", "ring_mask", "ring_entries", "flags", "dropped", "array",
        "resv1", "user_addr",
    ),
    "io_cqring_offsets": (
        "head", "tail", "ring_mask", "ring_entries", "overflow", "cqes", "flags",
        "resv1", "user_addr",
    ),
    "io_uring_buf_ring": ("resv1", "resv2", "resv3", "tail"),
    "io_uring_buf": ("addr", "len", "bid", "resv"),
    "io_uring_zcrx_ifq_reg": (
        "if_idx", "if_rxq", "rq_entries", "flags", "area_ptr", "region_ptr",
        "offsets", "zcrx_id", "rx_buf_len", "event_desc",
    ),
    "io_uring_zcrx_rqe": ("off", "len", "__pad"),
    "io_uring_zcrx_cqe": ("off", "__pad"),
    "io_uring_query_hdr": ("next_entry", "query_data", "query_op", "size", "result", "__resv"),
    "io_uring_query_opcode": (
        "nr_request_opcodes", "nr_register_opcodes", "feature_flags",
        "ring_setup_flags", "enter_flags", "sqe_flags", "nr_query_opcodes", "__pad",
    ),
    "futex_waitv": ("val", "uaddr", "flags", "__reserved"),
    "__kernel_timespec": ("tv_sec", "tv_nsec"),
}

MANDATORY_CONSTANTS = (
    # All 65 opcodes + LAST
    "IORING_OP_NOP", "IORING_OP_READV", "IORING_OP_WRITEV", "IORING_OP_FSYNC",
    "IORING_OP_READ_FIXED", "IORING_OP_WRITE_FIXED", "IORING_OP_POLL_ADD",
    "IORING_OP_POLL_REMOVE", "IORING_OP_SYNC_FILE_RANGE", "IORING_OP_SENDMSG",
    "IORING_OP_RECVMSG", "IORING_OP_TIMEOUT", "IORING_OP_TIMEOUT_REMOVE",
    "IORING_OP_ACCEPT", "IORING_OP_ASYNC_CANCEL", "IORING_OP_LINK_TIMEOUT",
    "IORING_OP_CONNECT", "IORING_OP_FALLOCATE", "IORING_OP_OPENAT", "IORING_OP_CLOSE",
    "IORING_OP_FILES_UPDATE", "IORING_OP_STATX", "IORING_OP_READ", "IORING_OP_WRITE",
    "IORING_OP_FADVISE", "IORING_OP_MADVISE", "IORING_OP_SEND", "IORING_OP_RECV",
    "IORING_OP_OPENAT2", "IORING_OP_EPOLL_CTL", "IORING_OP_SPLICE",
    "IORING_OP_PROVIDE_BUFFERS", "IORING_OP_REMOVE_BUFFERS", "IORING_OP_TEE",
    "IORING_OP_SHUTDOWN", "IORING_OP_RENAMEAT", "IORING_OP_UNLINKAT",
    "IORING_OP_MKDIRAT", "IORING_OP_SYMLINKAT", "IORING_OP_LINKAT",
    "IORING_OP_MSG_RING", "IORING_OP_FSETXATTR", "IORING_OP_SETXATTR",
    "IORING_OP_FGETXATTR", "IORING_OP_GETXATTR", "IORING_OP_SOCKET",
    "IORING_OP_URING_CMD", "IORING_OP_SEND_ZC", "IORING_OP_SENDMSG_ZC",
    "IORING_OP_READ_MULTISHOT", "IORING_OP_WAITID", "IORING_OP_FUTEX_WAIT",
    "IORING_OP_FUTEX_WAKE", "IORING_OP_FUTEX_WAITV", "IORING_OP_FIXED_FD_INSTALL",
    "IORING_OP_FTRUNCATE", "IORING_OP_BIND", "IORING_OP_LISTEN", "IORING_OP_RECV_ZC",
    "IORING_OP_EPOLL_WAIT", "IORING_OP_READV_FIXED", "IORING_OP_WRITEV_FIXED",
    "IORING_OP_PIPE", "IORING_OP_NOP128", "IORING_OP_URING_CMD128", "IORING_OP_LAST",
    # Submission / setup / enter / feature / CQE flags
    "IOSQE_FIXED_FILE", "IOSQE_IO_DRAIN", "IOSQE_IO_LINK", "IOSQE_IO_HARDLINK",
    "IOSQE_ASYNC", "IOSQE_BUFFER_SELECT", "IOSQE_CQE_SKIP_SUCCESS",
    "IORING_SETUP_IOPOLL", "IORING_SETUP_SQPOLL", "IORING_SETUP_SQ_AFF",
    "IORING_SETUP_CQSIZE", "IORING_SETUP_CLAMP", "IORING_SETUP_ATTACH_WQ",
    "IORING_SETUP_R_DISABLED", "IORING_SETUP_SUBMIT_ALL", "IORING_SETUP_COOP_TASKRUN",
    "IORING_SETUP_TASKRUN_FLAG", "IORING_SETUP_SQE128", "IORING_SETUP_CQE32",
    "IORING_SETUP_SINGLE_ISSUER", "IORING_SETUP_DEFER_TASKRUN", "IORING_SETUP_NO_MMAP",
    "IORING_SETUP_REGISTERED_FD_ONLY", "IORING_SETUP_NO_SQARRAY",
    "IORING_SETUP_HYBRID_IOPOLL", "IORING_SETUP_CQE_MIXED", "IORING_SETUP_SQE_MIXED",
    "IORING_SETUP_SQ_REWIND",
    "IORING_ENTER_GETEVENTS", "IORING_ENTER_SQ_WAKEUP", "IORING_ENTER_SQ_WAIT",
    "IORING_ENTER_EXT_ARG", "IORING_ENTER_REGISTERED_RING", "IORING_ENTER_ABS_TIMER",
    "IORING_ENTER_EXT_ARG_REG", "IORING_ENTER_NO_IOWAIT",
    "IORING_FEAT_SINGLE_MMAP", "IORING_FEAT_NODROP", "IORING_FEAT_SUBMIT_STABLE",
    "IORING_FEAT_EXT_ARG", "IORING_FEAT_MIN_TIMEOUT", "IORING_FEAT_NO_IOWAIT",
    "IORING_SQ_NEED_WAKEUP", "IORING_SQ_CQ_OVERFLOW", "IORING_SQ_TASKRUN",
    "IORING_CQE_F_BUFFER", "IORING_CQE_F_MORE", "IORING_CQE_F_SOCK_NONEMPTY",
    "IORING_CQE_F_NOTIF", "IORING_CQE_F_BUF_MORE", "IORING_CQE_F_SKIP",
    "IORING_CQE_F_32", "IORING_CQE_BUFFER_SHIFT", "IORING_NOTIF_USAGE_ZC_COPIED",
    # Registration, pbuf, zcrx, query, futex2
    "IORING_REGISTER_BUFFERS", "IORING_UNREGISTER_BUFFERS", "IORING_REGISTER_FILES",
    "IORING_UNREGISTER_FILES", "IORING_REGISTER_PROBE", "IORING_REGISTER_RING_FDS",
    "IORING_UNREGISTER_RING_FDS", "IORING_REGISTER_PBUF_RING",
    "IORING_UNREGISTER_PBUF_RING", "IORING_REGISTER_PBUF_STATUS",
    "IORING_REGISTER_ZCRX_IFQ", "IORING_REGISTER_QUERY", "IORING_REGISTER_ZCRX_CTRL",
    "IORING_REGISTER_BPF_FILTER", "IORING_REGISTER_LAST",
    "IORING_REGISTER_USE_REGISTERED_RING", "IORING_REGISTER_FILES_SKIP",
    "IOU_PBUF_RING_MMAP", "IOU_PBUF_RING_INC",
    "IORING_ZCRX_AREA_SHIFT", "IORING_ZCRX_AREA_MASK", "ZCRX_CTRL_FLUSH_RQ",
    "ZCRX_CTRL_EXPORT", "__ZCRX_CTRL_LAST",
    "IO_URING_QUERY_OPCODES", "IO_URING_QUERY_ZCRX", "IO_URING_QUERY_SCQ",
    "IO_URING_QUERY_ZCRX_EVENT", "__IO_URING_QUERY_MAX",
    "FUTEX2_SIZE_U8", "FUTEX2_SIZE_U16", "FUTEX2_SIZE_U32", "FUTEX2_SIZE_U64",
    "FUTEX2_SIZE_MASK", "FUTEX2_NUMA", "FUTEX2_MPOL", "FUTEX2_PRIVATE",
    "FUTEX_NO_NODE", "FUTEX_WAITV_MAX", "FUTEX_BITSET_MATCH_ANY",
)


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def compare_abi_oracles(
    c_abi: Mapping,
    rs_abi: Mapping,
    *,
    mandatory_structs: tuple[str, ...] = MANDATORY_STRUCTS,
    mandatory_constants: tuple[str, ...] = MANDATORY_CONSTANTS,
    mandatory_fields: Mapping[str, tuple[str, ...]] = MANDATORY_STRUCT_FIELDS,
) -> tuple[list[str], dict]:
    """Compare kernel C UAPI report against Rust UAPI report with non-empty mandatory key sets."""
    problems: list[str] = []
    c_consts = c_abi.get("constants") if isinstance(c_abi, Mapping) else None
    rs_consts = rs_abi.get("constants") if isinstance(rs_abi, Mapping) else None
    c_structs = c_abi.get("structs") if isinstance(c_abi, Mapping) else None
    rs_structs = rs_abi.get("structs") if isinstance(rs_abi, Mapping) else None
    if not all(isinstance(part, Mapping) for part in (c_consts, rs_consts, c_structs, rs_structs)):
        return ["malformed ABI oracle JSON: expected constants and structs objects"], {}

    assert isinstance(c_consts, Mapping) and isinstance(rs_consts, Mapping)
    assert isinstance(c_structs, Mapping) and isinstance(rs_structs, Mapping)

    if len(rs_structs) < MIN_STRUCT_COUNT:
        problems.append(f"Rust ABI reports only {len(rs_structs)} structs (< {MIN_STRUCT_COUNT})")
    if len(c_structs) < MIN_STRUCT_COUNT:
        problems.append(f"C ABI reports only {len(c_structs)} structs (< {MIN_STRUCT_COUNT})")
    if len(rs_consts) < MIN_CONSTANT_COUNT:
        problems.append(
            f"Rust ABI reports only {len(rs_consts)} constants (< {MIN_CONSTANT_COUNT})"
        )
    if len(c_consts) < MIN_CONSTANT_COUNT:
        problems.append(
            f"C ABI reports only {len(c_consts)} constants (< {MIN_CONSTANT_COUNT})"
        )

    for name in mandatory_structs:
        if name not in c_structs:
            problems.append(f"C ABI missing mandatory struct {name}")
        if name not in rs_structs:
            problems.append(f"Rust ABI missing mandatory struct {name}")

    for name in mandatory_constants:
        if name not in c_consts:
            problems.append(f"C ABI missing mandatory constant {name}")
        if name not in rs_consts:
            problems.append(f"Rust ABI missing mandatory constant {name}")

    for name, expected in (
        ("IORING_OP_LAST", EXPECTED_OP_LAST),
        ("IORING_REGISTER_LAST", EXPECTED_REGISTER_LAST),
    ):
        for side, table in (("C", c_consts), ("Rust", rs_consts)):
            actual = table.get(name)
            if not _is_exact_int(actual) or actual != expected:
                problems.append(f"{side} {name}={actual!r}, expected {expected}")

    compared_constants = 0
    for name, rs_val in sorted(rs_consts.items()):
        if name not in c_consts:
            problems.append(f"constant {name} emitted by Rust is absent from C oracle")
            continue
        c_val = c_consts[name]
        if not (_is_exact_int(c_val) and _is_exact_int(rs_val)) or c_val != rs_val:
            problems.append(f"constant {name} mismatch: C={c_val!r} vs Rust={rs_val!r}")
        else:
            compared_constants += 1

    compared_structs = 0
    compared_fields = 0
    for name, rs_layout in sorted(rs_structs.items()):
        c_layout = c_structs.get(name)
        if not isinstance(c_layout, Mapping) or not isinstance(rs_layout, Mapping):
            problems.append(f"struct {name} missing or malformed in C/Rust oracle")
            continue
        for attr in ("size", "align"):
            c_num, rs_num = c_layout.get(attr), rs_layout.get(attr)
            if not (_is_exact_int(c_num) and _is_exact_int(rs_num)) or c_num != rs_num:
                problems.append(f"struct {name}.{attr} mismatch: C={c_num!r} vs Rust={rs_num!r}")
        c_fmap = c_layout.get("fields")
        rs_fmap = rs_layout.get("fields")
        if not isinstance(c_fmap, Mapping) or not isinstance(rs_fmap, Mapping) or not rs_fmap:
            problems.append(f"struct {name} has missing or empty fields map")
            continue
        for req_field in mandatory_fields.get(name, ()):
            if req_field not in rs_fmap:
                problems.append(f"Rust struct {name} missing mandatory field {req_field}")
            if req_field not in c_fmap:
                problems.append(f"C struct {name} missing mandatory field {req_field}")
        struct_ok = True
        for field_name, rs_off in sorted(rs_fmap.items()):
            if field_name not in c_fmap:
                problems.append(f"field {name}.{field_name} emitted by Rust absent from C oracle")
                struct_ok = False
                continue
            c_off = c_fmap[field_name]
            if not (_is_exact_int(c_off) and _is_exact_int(rs_off)) or c_off != rs_off:
                problems.append(
                    f"field offset {name}.{field_name} mismatch: C={c_off!r} vs Rust={rs_off!r}"
                )
                struct_ok = False
            else:
                compared_fields += 1
        if struct_ok:
            compared_structs += 1

    if compared_structs < MIN_STRUCT_COUNT:
        problems.append(
            f"matched structs {compared_structs} below mandatory floor {MIN_STRUCT_COUNT}"
        )
    if compared_constants < MIN_CONSTANT_COUNT:
        problems.append(
            f"matched constants {compared_constants} below mandatory floor {MIN_CONSTANT_COUNT}"
        )

    metrics = {
        "compared_structs": compared_structs,
        "compared_fields": compared_fields,
        "compared_constants": compared_constants,
        "c_structs": len(c_structs),
        "c_constants": len(c_consts),
        "op_last": rs_consts.get("IORING_OP_LAST", -1),
        "register_last": rs_consts.get("IORING_REGISTER_LAST", -1),
    }
    return problems, metrics


def parse_libfuzzer_runs(output: str) -> int | None:
    """Extract the highest completed libFuzzer run count reported in combined output."""
    counts = [int(match.group(1)) for match in re.finditer(r"Done\s+(\d+)\s+runs\s+in\b", output)]
    counts += [
        int(match.group(1))
        for match in re.finditer(r"stat::number_of_executed_units:\s*(\d+)", output)
    ]
    counts += [int(match.group(1)) for match in re.finditer(r"#(\d+)\s+DONE\b", output)]
    return max(counts) if counts else None


def evaluate_fuzz_target(
    target: str, result: ledger.CommandResult, required_runs: int
) -> tuple[bool, dict]:
    """Validate one libFuzzer target invocation; timeouts, non-zero exits, or short runs fail."""
    runs = parse_libfuzzer_runs(f"{result.stdout}\n{result.stderr}")
    info: dict[str, object] = {
        "returncode": result.returncode,
        "timed_out": result.timed_out,
        "runs": runs if runs is not None else 0,
        "required_runs": required_runs,
        "elapsed_ms": round(result.elapsed_ms, 2),
        "log_path": result.log_path,
    }
    if result.timed_out:
        info["error"] = f"{target} timed out"
        return False, info
    if result.returncode != 0:
        info["error"] = f"{target} exited with {result.returncode}"
        return False, info
    if runs is None or runs < required_runs:
        info["error"] = f"{target} executed {runs!r} runs (< {required_runs})"
        return False, info
    return True, info


def _build_env(target_dir: Path) -> dict[str, str]:
    tmp_dir = target_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "4"),
        "TMPDIR": str(tmp_dir),
    }
    if "RUSTC_WRAPPER" in os.environ:
        env["RUSTC_WRAPPER"] = os.environ["RUSTC_WRAPPER"]
    elif shutil.which("sccache"):
        env["RUSTC_WRAPPER"] = "sccache"
    return env


def _run_abi_cases(
    ctx: ledger.RunContext, target_dir: Path, build_env: Mapping[str, str]
) -> tuple[dict, dict]:
    uapi = prepare_host.kernel_uapi()
    if not uapi["available"]:
        reason = f"running kernel UAPI headers unavailable: {uapi['detail']}"
        return (
            ctx.row("fuzz_uapi_abi_oracle", "UNAVAILABLE", {"reason": reason}),
            ctx.row("neg_uapi_offset_corrupt", "UNAVAILABLE", {"reason": reason}),
        )

    cc = shutil.which("cc")
    if cc is None:
        reason = "C compiler `cc` not found on PATH"
        return (
            ctx.row("fuzz_uapi_abi_oracle", "UNAVAILABLE", {"reason": reason}),
            ctx.row("neg_uapi_offset_corrupt", "UNAVAILABLE", {"reason": reason}),
        )

    shim_dir = target_dir / "uapi_shim"
    linux_shim = shim_dir / "linux"
    linux_shim.mkdir(parents=True, exist_ok=True)
    (linux_shim / "compiler.h").write_text("")

    abi_c_bin = target_dir / "abi_oracle_c"
    abi_timeout = float(ctx.budget("fuzz_uapi_abi_oracle")["timeout_s"])
    cc_res = ctx.run(
        [
            cc, "-O2", "-Wall", "-Wextra", "-Werror", "-D__EXPORTED_HEADERS__", "-D__user=",
            "-I", shim_dir, "-I", uapi["path"], ledger.ROOT / "fuzz/abi_oracle_c.c",
            "-o", abi_c_bin,
        ],
        "fuzz/build_abi_oracle_c",
        abi_timeout,
        env={"TMPDIR": build_env["TMPDIR"]},
    )
    if cc_res.timed_out or cc_res.returncode != 0:
        reason = f"failed to build abi_oracle_c (rc={cc_res.returncode}, timed_out={cc_res.timed_out})"
        return (
            ctx.row("fuzz_uapi_abi_oracle", "FAIL", {"reason": reason}, cc_res),
            ctx.row("neg_uapi_offset_corrupt", "FAIL", {"reason": reason}, cc_res),
        )

    rs_build = ctx.run(
        [
            "cargo", "build", "--manifest-path", ledger.ROOT / "fuzz/Cargo.toml",
            "--locked", "--release", "--bin", "uapi_oracle_rs",
        ],
        "fuzz/build_uapi_oracle_rs",
        abi_timeout,
        env=build_env,
    )
    if rs_build.timed_out or rs_build.returncode != 0:
        reason = (
            f"failed to build uapi_oracle_rs (rc={rs_build.returncode}, "
            f"timed_out={rs_build.timed_out})"
        )
        return (
            ctx.row("fuzz_uapi_abi_oracle", "FAIL", {"reason": reason}, rs_build),
            ctx.row("neg_uapi_offset_corrupt", "FAIL", {"reason": reason}, rs_build),
        )

    c_run = ctx.run([abi_c_bin], "fuzz/run_abi_oracle_c", 60.0)
    if c_run.timed_out or c_run.returncode != 0:
        reason = f"abi_oracle_c failed (rc={c_run.returncode}, timed_out={c_run.timed_out})"
        return (
            ctx.row("fuzz_uapi_abi_oracle", "FAIL", {"reason": reason}, c_run),
            ctx.row("neg_uapi_offset_corrupt", "FAIL", {"reason": reason}, c_run),
        )
    try:
        c_abi = json.loads(c_run.stdout)
    except json.JSONDecodeError as err:
        reason = f"abi_oracle_c emitted invalid JSON: {err}"
        return (
            ctx.row("fuzz_uapi_abi_oracle", "FAIL", {"reason": reason}, c_run),
            ctx.row("neg_uapi_offset_corrupt", "FAIL", {"reason": reason}, c_run),
        )

    rs_bin = target_dir / "release/uapi_oracle_rs"
    rs_run = ctx.run([rs_bin], "fuzz/run_uapi_oracle_rs", 60.0)
    if rs_run.timed_out or rs_run.returncode != 0:
        reason = f"uapi_oracle_rs failed (rc={rs_run.returncode}, timed_out={rs_run.timed_out})"
        abi_row = ctx.row("fuzz_uapi_abi_oracle", "FAIL", {"reason": reason}, rs_run)
    else:
        try:
            rs_abi = json.loads(rs_run.stdout)
        except json.JSONDecodeError as err:
            abi_row = ctx.row(
                "fuzz_uapi_abi_oracle", "FAIL",
                {"reason": f"uapi_oracle_rs emitted invalid JSON: {err}"}, rs_run,
            )
        else:
            problems, metrics = compare_abi_oracles(c_abi, rs_abi)
            metrics["uapi_headers"] = uapi["path"]
            if problems:
                abi_row = ctx.row(
                    "fuzz_uapi_abi_oracle", "FAIL",
                    {**metrics, "reason": "; ".join(problems[:5]), "mismatch_count": len(problems)},
                    rs_run,
                )
            else:
                abi_row = ctx.row("fuzz_uapi_abi_oracle", "PASS", metrics, rs_run)

    neg_timeout = float(ctx.budget("neg_uapi_offset_corrupt")["timeout_s"])
    neg_run = ctx.run([rs_bin, "--corrupt-offset"], "fuzz/run_uapi_oracle_rs_corrupt", neg_timeout)
    if neg_run.timed_out or neg_run.returncode != 0:
        neg_row = ctx.row(
            "neg_uapi_offset_corrupt", "FAIL",
            {"reason": f"corrupt oracle failed (rc={neg_run.returncode}, timed_out={neg_run.timed_out})"},
            neg_run,
        )
    else:
        try:
            corrupt_abi = json.loads(neg_run.stdout)
        except json.JSONDecodeError as err:
            neg_row = ctx.row(
                "neg_uapi_offset_corrupt", "FAIL",
                {"reason": f"corrupt oracle emitted invalid JSON: {err}"}, neg_run,
            )
        else:
            problems, metrics = compare_abi_oracles(c_abi, corrupt_abi)
            caught = any(CORRUPTED_FIELD in item for item in problems)
            if caught:
                neg_row = ctx.row(
                    "neg_uapi_offset_corrupt", "NEG_CAUGHT",
                    {**metrics, "corrupted_field": CORRUPTED_FIELD, "detected": problems[0]},
                    neg_run,
                )
            else:
                neg_row = ctx.row(
                    "neg_uapi_offset_corrupt", "FAIL",
                    {**metrics, "reason": f"oracle failed to catch corrupted {CORRUPTED_FIELD}"},
                    neg_run,
                )

    return abi_row, neg_row


def _run_fuzz_targets(ctx: ledger.RunContext, build_env: Mapping[str, str]) -> dict:
    tool = prepare_host._tool(["cargo-fuzz", "--version"])
    if not tool["available"]:
        return ctx.row(
            "fuzz_stateful_targets", "UNAVAILABLE",
            {"reason": f"cargo-fuzz unavailable: {tool['detail']}"},
        )

    budget = ctx.budget("fuzz_stateful_targets")
    runs_per_target = int(budget["runs_per_target"])
    timeout_s = float(budget["timeout_s"])

    meta_res = ctx.run(
        [
            "cargo", "metadata", "--manifest-path", ledger.ROOT / "fuzz/Cargo.toml",
            "--locked", "--format-version", "1", "--no-deps",
        ],
        "fuzz/cargo_metadata",
        60.0,
        env=build_env,
    )
    if meta_res.timed_out or meta_res.returncode != 0:
        return ctx.row(
            "fuzz_stateful_targets", "FAIL",
            {"reason": f"cargo metadata --locked failed (rc={meta_res.returncode})"},
            meta_res,
        )

    fuzz_env = {
        "CARGO_TARGET_DIR": build_env["CARGO_TARGET_DIR"],
        "CARGO_BUILD_JOBS": build_env["CARGO_BUILD_JOBS"],
        "TMPDIR": build_env["TMPDIR"],
        "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
    }
    if "RUSTC_WRAPPER" in build_env:
        fuzz_env["RUSTC_WRAPPER"] = build_env["RUSTC_WRAPPER"]

    per_target_timeout = max(30.0, timeout_s / len(FUZZ_TARGETS))
    details: dict[str, dict] = {}
    failures: list[str] = []
    total_elapsed = 0.0
    total_runs = 0
    last_result: ledger.CommandResult | None = None

    for target in FUZZ_TARGETS:
        corpus_dir = ledger.ROOT / "fuzz/corpus" / target
        artifact_dir = ledger.ROOT / "fuzz/artifacts" / target
        work_dir = ctx.out_dir / "fuzz_work" / target
        corpus_dir.mkdir(parents=True, exist_ok=True)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        work_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            "cargo", "+nightly", "fuzz", "run",
            "--fuzz-dir", str(ledger.ROOT / "fuzz"),
            target, str(corpus_dir), "--",
            f"-runs={runs_per_target}",
            "-rss_limit_mb=1024",
            "-jobs=1",
            "-workers=1",
            f"-artifact_prefix={artifact_dir}/",
        ]
        res = ctx.run(cmd, f"fuzz/{target}", per_target_timeout, env=fuzz_env, cwd=work_dir)
        last_result = res
        total_elapsed += res.elapsed_ms
        ok, info = evaluate_fuzz_target(target, res, runs_per_target)
        details[target] = info
        total_runs += int(info["runs"])
        if not ok:
            failures.append(str(info["error"]))

    metrics = {
        "targets_total": len(FUZZ_TARGETS),
        "targets_passed": len(FUZZ_TARGETS) - len(failures),
        "runs_per_target": runs_per_target,
        "total_runs": total_runs,
        "targets": details,
    }
    if failures:
        metrics["reason"] = "; ".join(failures)
        return ctx.row(
            "fuzz_stateful_targets", "FAIL", metrics, last_result, elapsed_ms=total_elapsed
        )
    return ctx.row(
        "fuzz_stateful_targets", "PASS", metrics, last_result, elapsed_ms=total_elapsed
    )


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    target_dir = ledger.ROOT / "target"
    build_env = _build_env(target_dir)
    abi_row, neg_row = _run_abi_cases(ctx, target_dir, build_env)
    fuzz_row = _run_fuzz_targets(ctx, build_env)
    return [abi_row, fuzz_row, neg_row]


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
