//! High-frequency SIGUSR1 + CQ overflow + TASKRUN + SQPOLL + REGISTERED_FD_ONLY stress.

use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use clap::Parser;
use liburing::{
    Completion, OperationId, OperationPayload, Proactor, ProactorConfig, ProactorMode,
    SubmissionContext, SubsystemId, UringError,
    backend::{
        IoUring,
        ring::{
            NativeRing,
            geometry::{Cqe16, Sqe64},
        },
        sys::{
            params::{
                IORING_ENTER_GETEVENTS, IORING_SETUP_CQSIZE, IORING_SETUP_NO_MMAP,
                IORING_SETUP_NO_SQARRAY, IORING_SETUP_REGISTERED_FD_ONLY, IORING_SQ_CQ_OVERFLOW,
                IoUringParams,
            },
            sqe::RawSqe,
        },
    },
    socket_io::{CompletionSocketIo, ReceiveMode, SocketEvent, SocketIoConfig},
};
use qual_harness::{
    frame::{FRAME_HEADER, SequenceOracle, decode_frame, encode_frame},
    outcome::{Engine, Outcome, OutcomeWriter, Status},
    resources::ResourceSnapshot,
};
use qual_stress::{StressResult, check_no_leaks, err_ctx, pin_owner_and_sq_cpu, retry_eintr};
use serde_json::{Map, Value, json};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

static SIGUSR1_COUNT: AtomicU64 = AtomicU64::new(0);
const SUB_SIG: SubsystemId = SubsystemId::new_unchecked(1);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    SIGUSR1_COUNT.fetch_add(1, Ordering::Relaxed);
}

struct SignalTimerGuard {
    timer: libc::timer_t,
    prev_action: libc::sigaction,
}

impl SignalTimerGuard {
    fn start(hz: u32) -> StressResult<Self> {
        if hz == 0 {
            return Err("signal_hz must be nonzero".to_owned());
        }
        SIGUSR1_COUNT.store(0, Ordering::Relaxed);
        // SAFETY: Zeroed `sigaction` is a valid initial C struct before populating fields.
        let mut prev_action: libc::sigaction = unsafe { core::mem::zeroed() };
        // SAFETY: Zeroed `sigaction` is a valid initial C struct before populating fields.
        let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
        // Deliberately omit SA_RESTART so io_uring_enter observes real EINTR delivery.
        action.sa_sigaction = handle_sigusr1 as *const () as usize;
        action.sa_flags = 0;
        // SAFETY: `action.sa_mask` is writable storage; `handle_sigusr1` is async-signal-safe.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGUSR1, &action, &mut prev_action) != 0 {
                return Err(err_ctx("sigaction(SIGUSR1)", io::Error::last_os_error()));
            }
        }

        // SAFETY: Zeroed sigevent initializes union fields cleanly for SIGEV_SIGNAL.
        let mut ev: libc::sigevent = unsafe { core::mem::zeroed() };
        ev.sigev_notify = libc::SIGEV_SIGNAL;
        ev.sigev_signo = libc::SIGUSR1;
        let mut timer: libc::timer_t = core::ptr::null_mut();
        // SAFETY: `ev` and `timer` are live writable objects for synchronous timer creation.
        if unsafe { libc::timer_create(libc::CLOCK_MONOTONIC, &mut ev, &mut timer) } != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Restores previous SIGUSR1 handler on timer creation error.
            unsafe {
                libc::sigaction(libc::SIGUSR1, &prev_action, core::ptr::null_mut());
            }
            return Err(err_ctx("timer_create", err));
        }

        let period_ns = (1_000_000_000u64 / u64::from(hz)).max(10_000);
        let ts = libc::timespec {
            tv_sec: (period_ns / 1_000_000_000) as libc::time_t,
            tv_nsec: (period_ns % 1_000_000_000) as libc::c_long,
        };
        let spec = libc::itimerspec {
            it_interval: ts,
            it_value: ts,
        };
        // SAFETY: `timer` is a valid newly created POSIX timer and `spec` is initialized.
        if unsafe { libc::timer_settime(timer, 0, &spec, core::ptr::null_mut()) } != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Delete failed timer and restore handler cleanly.
            unsafe {
                libc::timer_delete(timer);
                libc::sigaction(libc::SIGUSR1, &prev_action, core::ptr::null_mut());
            }
            return Err(err_ctx("timer_settime", err));
        }
        Ok(Self { timer, prev_action })
    }
}

impl Drop for SignalTimerGuard {
    fn drop(&mut self) {
        // SAFETY: Disarms and deletes the owned POSIX timer before restoring previous disposition.
        unsafe {
            let disarmed: libc::itimerspec = core::mem::zeroed();
            libc::timer_settime(self.timer, 0, &disarmed, core::ptr::null_mut());
            libc::timer_delete(self.timer);
            libc::sigaction(libc::SIGUSR1, &self.prev_action, core::ptr::null_mut());
        }
    }
}

#[derive(Parser)]
#[command(name = "signal_overflow_stress")]
struct Args {
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_delimiter = ',', default_values_t = vec![4, 8])]
    ring_entries: Vec<u32>,
    #[arg(long, default_value_t = 2_000)]
    signal_hz: u32,
    #[arg(long, default_value_t = 5)]
    duration_s: u64,
}

fn op_id(seq: u64) -> OperationId {
    OperationId::pack(SUB_SIG, OperationPayload::new_unchecked(seq))
}

fn shutdown_retry_eintr(proactor: &mut Proactor) -> StressResult<()> {
    for _ in 0..256 {
        match proactor.shutdown() {
            Ok(()) => return Ok(()),
            Err(UringError::Submit(libc::EINTR) | UringError::Wait(libc::EINTR)) => continue,
            Err(err) => return Err(err_ctx("proactor.shutdown", err)),
        }
    }
    Err("proactor.shutdown exceeded EINTR retry limit".to_owned())
}

fn run_event_taskrun_overflow_pass(entries: u32, frames_target: usize) -> StressResult<(u64, u64)> {
    let cq_entries = entries;
    let burst = (cq_entries as usize) * 3;
    let mut proactor = Proactor::new(ProactorConfig {
        mode: ProactorMode::event_driven(),
        entries,
        cq_entries: Some(cq_entries),
        staged_capacity: burst + 32,
        operation_capacity: burst + 32,
        max_cqe_batch: burst + 16,
        enable_optimizations: true,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("event_taskrun proactor", e))?;

    // Step A: Force real IORING_SQ_CQ_OVERFLOW by submitting burst > cq_entries before reaping.
    for seq in 1..=(burst as u64) {
        proactor
            .alloc_sqe(op_id(seq))
            .map_err(|e| err_ctx("overflow alloc_sqe", e))?;
    }
    proactor
        .submit()
        .map_err(|e| err_ctx("overflow submit", e))?;

    let mut reaped = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while reaped < burst {
        if Instant::now() >= deadline {
            drop(shutdown_retry_eintr(&mut proactor));
            return Err(format!("event overflow stalled at {reaped}/{burst}"));
        }
        proactor
            .wait_completions(
                1,
                Some(Duration::from_millis(20)),
                &mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                    if cqe.result != 0 {
                        return Err(UringError::InvalidConfig("overflow NOP failed"));
                    }
                    reaped += 1;
                    Ok(())
                },
            )
            .map_err(|e| err_ctx("overflow wait", e))?;
    }

    // Step B: Framed socket stream under TASKRUN + SIGUSR1 interrupts verifying 0 dropped frames.
    let mut io = CompletionSocketIo::new(
        &mut proactor,
        SocketIoConfig {
            subsystem: SUB_SIG,
            sockets: 2,
            operations: 16,
            receive_buffers: 8,
            send_buffers: 4,
            buffer_len: 512,
            ..SocketIoConfig::default()
        },
    )
    .map_err(|e| err_ctx("signal socket io", e))?;

    let (rx_stream, mut tx_stream) =
        retry_eintr(UnixStream::pair).map_err(|e| err_ctx("unix pair", e))?;
    let rx_sock = io
        .insert(rx_stream.into())
        .map_err(|e| err_ctx("insert rx_sock", e))?;
    io.receive(&mut proactor, rx_sock, ReceiveMode::Multishot)
        .map_err(|e| err_ctx("arm multishot recv", e))?;

    let mut oracle = SequenceOracle::default();
    let mut rx_buf = Vec::<u8>::with_capacity(1024);
    let mut encode_buf = [0u8; FRAME_HEADER + 16];

    for seq in 0..(frames_target as u64) {
        let payload = seq.to_le_bytes();
        let n =
            encode_frame(&mut encode_buf, seq, &payload).map_err(|e| err_ctx("encode_frame", e))?;
        let mut written = 0;
        while written < n {
            let chunk = retry_eintr(|| tx_stream.write(&encode_buf[written..n]))
                .map_err(|e| err_ctx("tx write", e))?;
            written += chunk;
        }
        let step_deadline = Instant::now() + Duration::from_secs(3);
        while oracle.accepted() <= seq {
            if Instant::now() >= step_deadline {
                let _ignored = io.close(&mut proactor, rx_sock);
                drop(shutdown_retry_eintr(&mut proactor));
                return Err(format!("framed stream stalled at seq {seq}"));
            }
            proactor
                .wait_completions(
                    1,
                    Some(Duration::from_millis(20)),
                    &mut |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
                        io.on_completion(cqe, ctx, |event| {
                            if let SocketEvent::Received { data, .. } = event {
                                rx_buf.extend_from_slice(&data);
                                loop {
                                    match decode_frame(&rx_buf) {
                                        Ok(frame) => {
                                            let consumed = frame.encoded_len();
                                            oracle
                                                .accept(frame.seq)
                                                .map_err(|_| UringError::CompletionsDropped)?;
                                            rx_buf.drain(..consumed);
                                        }
                                        Err(qual_harness::frame::FrameError::Incomplete {
                                            ..
                                        }) => break,
                                        Err(_) => return Err(UringError::CompletionsDropped),
                                    }
                                }
                            }
                            Ok(())
                        })
                    },
                )
                .map_err(|e| err_ctx("frame wait_completions", e))?;
        }
    }

    io.close(&mut proactor, rx_sock)
        .map_err(|e| err_ctx("close rx_sock", e))?;
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while io.operation_count() != 0 {
        if Instant::now() >= drain_deadline {
            return Err("timed out draining socket close under SIGUSR1".to_owned());
        }
        proactor
            .wait_completions(
                1,
                Some(Duration::from_millis(20)),
                &mut |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
                    io.on_completion(cqe, ctx, |_| Ok(()))
                },
            )
            .map_err(|e| err_ctx("drain close wait", e))?;
    }
    let overflows = proactor.stats().cq_overflow_flushes;
    shutdown_retry_eintr(&mut proactor)?;
    Ok((overflows, oracle.accepted()))
}

fn run_sqpoll_overflow_pass(entries: u32, sq_cpu: u32) -> StressResult<(u64, u64)> {
    let cq_entries = entries;
    let burst = (cq_entries as usize) * 3;
    let mut proactor = Proactor::new(ProactorConfig {
        mode: ProactorMode::sq_poll(sq_cpu),
        entries,
        cq_entries: Some(cq_entries),
        staged_capacity: burst + 8,
        operation_capacity: burst + 8,
        max_cqe_batch: burst + 8,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("sqpoll overflow proactor", e))?;

    for seq in 0..(burst as u64) {
        proactor
            .alloc_sqe(op_id(seq + 1))
            .map_err(|e| err_ctx("sqpoll alloc_sqe", e))?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    // Publish all entries into the tiny SQ while SQPOLL consumes them into an overflowing CQ.
    let mut published = 0usize;
    while published < burst {
        if Instant::now() >= deadline {
            drop(shutdown_retry_eintr(&mut proactor));
            return Err("sqpoll overflow publish timed out".to_owned());
        }
        published += proactor.submit().map_err(|e| err_ctx("sqpoll submit", e))?;
        core::hint::spin_loop();
    }
    let mut completed = 0u64;
    while (completed as usize) < burst {
        if Instant::now() >= deadline {
            drop(shutdown_retry_eintr(&mut proactor));
            return Err(format!(
                "sqpoll overflow drain stalled at {completed}/{burst}"
            ));
        }
        proactor
            .tick(&mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                if cqe.result != 0 {
                    return Err(UringError::InvalidConfig("sqpoll overflow NOP failed"));
                }
                completed += 1;
                Ok(())
            })
            .map_err(|e| err_ctx("sqpoll tick", e))?;
        core::hint::spin_loop();
    }
    let overflows = proactor.stats().cq_overflow_flushes;
    shutdown_retry_eintr(&mut proactor)?;
    Ok((overflows, completed))
}

/// Exercises REGISTERED_FD_ONLY + NO_MMAP + CQ overflow under SIGUSR1 EINTR storms.
fn run_registered_fd_only_pass(entries: u32) -> StressResult<(u64, u64)> {
    let mut ring = NativeRing::<Sqe64, Cqe16>::with_params(
        entries,
        IoUringParams {
            cq_entries: entries,
            flags: IORING_SETUP_NO_MMAP
                | IORING_SETUP_NO_SQARRAY
                | IORING_SETUP_REGISTERED_FD_ONLY
                | IORING_SETUP_CQSIZE,
            ..Default::default()
        },
    )
    .map_err(|e| err_ctx("registered_fd_only NativeRing setup", e))?;

    let mut oracle = SequenceOracle::default();
    let mut overflow_seen = 0u64;
    let total = u64::from(entries) * 3;
    let mut submitted = 0u64;
    let mut completed = 0u64;
    let deadline = Instant::now() + Duration::from_secs(5);

    while completed < total {
        if Instant::now() >= deadline {
            return Err(format!(
                "registered_fd_only timed out at {completed}/{total}"
            ));
        }
        let mut pushed = 0u32;
        {
            let mut sq = ring
                .submission()
                .map_err(|e| err_ctx("registered_fd_only sq", e))?;
            while submitted < total && pushed < entries {
                // SAFETY: Operand-free NOP entry copied into exclusive user-memory SQ.
                match unsafe {
                    sq.push(&RawSqe {
                        user_data: submitted,
                        ..Default::default()
                    })
                } {
                    Ok(()) => {
                        submitted += 1;
                        pushed += 1;
                    }
                    Err(UringError::SqRingFull) => break,
                    Err(err) => return Err(err_ctx("registered_fd_only sq.push", err)),
                }
            }
            let _ignored = sq.publish_and_need_wakeup();
            if sq.flags() & IORING_SQ_CQ_OVERFLOW != 0 {
                overflow_seen += 1;
            }
        }
        // Submit without draining first to force CQ overflow when submitted > entries.
        let want = if submitted >= total || submitted - completed >= u64::from(entries) * 2 {
            1
        } else {
            0
        };
        let enter_flags = if want > 0 { IORING_ENTER_GETEVENTS } else { 0 };
        loop {
            match ring.enter(pushed, want, enter_flags) {
                Ok(_) => break,
                Err(UringError::Submit(libc::EINTR)) => {
                    pushed = 0;
                    continue;
                }
                Err(err) => return Err(err_ctx("registered_fd_only ring.enter", err)),
            }
        }
        if want > 0 {
            let mut cq = ring.completion();
            cq.refresh_tail();
            while let Some(cqe) = cq.pop() {
                if cqe.res != 0 {
                    return Err(format!("registered_fd_only NOP failed with {}", cqe.res));
                }
                oracle
                    .accept(cqe.user_data)
                    .map_err(|e| err_ctx("registered_fd_only sequence", e))?;
                completed += 1;
            }
            cq.commit_head();
        }
    }

    // SAFETY: Every submitted NOP delivered its final CQE above; safe to release NO_MMAP memory.
    unsafe { ring.confirm_drained() };
    drop(ring);
    Ok((overflow_seen, completed))
}

/// Verifies `Submitter::submit_and_wait(0)` flushes `IORING_SQ_CQ_OVERFLOW` with `want=0`
/// and zero pending SQEs in both EventDriven+TASKRUN and SQPOLL modes under SIGUSR1 storms.
fn run_submitter_overflow_pass(entries: u32, sq_cpu: u32) -> StressResult<(u64, u64)> {
    let mut flushes = 0u64;
    let mut completed_total = 0u64;

    // Sub-pass A: EventDriven + COOP_TASKRUN + TASKRUN_FLAG.
    {
        let mut ring = IoUring::builder()
            .setup_cqsize(entries)
            .setup_coop_taskrun()
            .setup_taskrun_flag()
            .build(entries)
            .map_err(|e| err_ctx("submitter overflow event ring", e))?;
        let mut oracle = SequenceOracle::default();

        for batch in 0..2u64 {
            {
                let mut sq = ring.submission();
                for i in 0..u64::from(entries) {
                    let uid = batch * u64::from(entries) + i;
                    // SAFETY: Operand-free NOP entry copied into exclusive SQ storage.
                    unsafe {
                        sq.push(&RawSqe {
                            user_data: uid,
                            ..Default::default()
                        })
                        .map_err(|e| err_ctx("submitter event push", e))?;
                    }
                }
            }
            retry_eintr(|| ring.submitter().submit_and_wait(0))
                .map_err(|e| err_ctx("submitter event submit", e))?;
        }
        if !ring.submission().cq_overflow() {
            return Err("submitter event pass did not trigger IORING_SQ_CQ_OVERFLOW".to_owned());
        }
        {
            let mut cq = ring.completion();
            for cqe in &mut cq {
                if cqe.result() != 0 {
                    return Err(format!("submitter event NOP failed: {}", cqe.result()));
                }
                oracle
                    .accept(cqe.user_data())
                    .map_err(|e| err_ctx("submitter event seq 1", e))?;
                completed_total += 1;
            }
        }
        if !ring.completion().is_empty() {
            return Err("submitter event CQ not empty before overflow flush".to_owned());
        }
        // Flush overflowed completions via Submitter::submit(None, 0) with 0 pending SQEs.
        retry_eintr(|| ring.submitter().submit_and_wait(0))
            .map_err(|e| err_ctx("submitter event overflow flush", e))?;
        {
            let mut cq = ring.completion();
            let flushed = cq.len();
            if flushed != entries as usize {
                return Err(format!(
                    "Submitter::submit_and_wait(0) failed to flush event CQ_OVERFLOW: expected \
                     {entries} CQEs, got {flushed}"
                ));
            }
            for cqe in &mut cq {
                if cqe.result() != 0 {
                    return Err(format!(
                        "submitter event overflow NOP failed: {}",
                        cqe.result()
                    ));
                }
                oracle
                    .accept(cqe.user_data())
                    .map_err(|e| err_ctx("submitter event seq 2", e))?;
                completed_total += 1;
            }
        }
        flushes += 1;
    }

    // Sub-pass B: SQPOLL mode where Submitter::submit must NOT early-return when CQ_OVERFLOW is
    // set.
    {
        let mut ring = IoUring::builder()
            .setup_cqsize(entries)
            .setup_sqpoll(1)
            .setup_sqpoll_cpu(sq_cpu)
            .build(entries)
            .map_err(|e| err_ctx("submitter overflow sqpoll ring", e))?;
        let mut oracle = SequenceOracle::default();

        // Batch 1: fill CQ ring to capacity.
        {
            let mut sq = ring.submission();
            for i in 0..u64::from(entries) {
                // SAFETY: Operand-free NOP entry copied into exclusive SQ storage.
                unsafe {
                    sq.push(&RawSqe {
                        user_data: i,
                        ..Default::default()
                    })
                    .map_err(|e| err_ctx("submitter sqpoll push 1", e))?;
                }
            }
        }
        retry_eintr(|| ring.submitter().submit_and_wait(0))
            .map_err(|e| err_ctx("submitter sqpoll wake 1", e))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while ring.completion().len() < entries as usize || !ring.submission().is_empty() {
            if Instant::now() >= deadline {
                return Err("submitter sqpoll timed out filling CQ".to_owned());
            }
            core::hint::spin_loop();
        }

        // Batch 2: overflow CQ ring without draining batch 1.
        {
            let mut sq = ring.submission();
            for i in 0..u64::from(entries) {
                // SAFETY: Operand-free NOP entry copied into exclusive SQ storage.
                unsafe {
                    sq.push(&RawSqe {
                        user_data: u64::from(entries) + i,
                        ..Default::default()
                    })
                    .map_err(|e| err_ctx("submitter sqpoll push 2", e))?;
                }
            }
        }
        retry_eintr(|| ring.submitter().submit_and_wait(0))
            .map_err(|e| err_ctx("submitter sqpoll wake 2", e))?;
        let ov_deadline = Instant::now() + Duration::from_secs(3);
        while !ring.submission().cq_overflow() || !ring.submission().is_empty() {
            if Instant::now() >= ov_deadline {
                return Err("submitter sqpoll did not trigger IORING_SQ_CQ_OVERFLOW".to_owned());
            }
            core::hint::spin_loop();
        }

        // Drain in-ring CQEs so CQ is empty while overflow queue still holds batch 2.
        {
            let mut cq = ring.completion();
            for cqe in &mut cq {
                if cqe.result() != 0 {
                    return Err(format!("submitter sqpoll NOP failed: {}", cqe.result()));
                }
                oracle
                    .accept(cqe.user_data())
                    .map_err(|e| err_ctx("submitter sqpoll seq 1", e))?;
                completed_total += 1;
            }
        }
        if !ring.completion().is_empty() {
            return Err("submitter sqpoll CQ not empty before overflow flush".to_owned());
        }
        // Flush overflow via Submitter::submit_and_wait(0) with 0 pending SQEs.
        retry_eintr(|| ring.submitter().submit_and_wait(0))
            .map_err(|e| err_ctx("submitter sqpoll overflow flush", e))?;
        {
            let mut cq = ring.completion();
            let flushed = cq.len();
            if flushed != entries as usize {
                return Err(format!(
                    "Submitter::submit_and_wait(0) failed to flush sqpoll CQ_OVERFLOW: expected \
                     {entries} CQEs, got {flushed}"
                ));
            }
            for cqe in &mut cq {
                if cqe.result() != 0 {
                    return Err(format!(
                        "submitter sqpoll overflow NOP failed: {}",
                        cqe.result()
                    ));
                }
                oracle
                    .accept(cqe.user_data())
                    .map_err(|e| err_ctx("submitter sqpoll seq 2", e))?;
                completed_total += 1;
            }
        }
        flushes += 1;
    }

    Ok((flushes, completed_total))
}

fn run_stress(args: &Args) -> StressResult<Map<String, Value>> {
    let (_, sq_cpu) = pin_owner_and_sq_cpu()?;
    let _timer = SignalTimerGuard::start(args.signal_hz)?;

    let started = Instant::now();
    let target_dur = Duration::from_secs(args.duration_s.max(1));
    let mut iterations = 0u64;
    let mut event_overflows = 0u64;
    let mut sqpoll_overflows = 0u64;
    let mut registered_overflows = 0u64;
    let mut submitter_overflow_flushes = 0u64;
    let mut frames_verified = 0u64;
    let mut sqpoll_ops = 0u64;
    let mut registered_only_ops = 0u64;
    let mut submitter_ops = 0u64;

    loop {
        for &entries in &args.ring_entries {
            let (ev_ov, frames) = run_event_taskrun_overflow_pass(entries, 16)?;
            event_overflows += ev_ov;
            frames_verified += frames;

            let (sq_ov, sq_n) = run_sqpoll_overflow_pass(entries, sq_cpu as u32)?;
            sqpoll_overflows += sq_ov;
            sqpoll_ops += sq_n;

            let (reg_ov, reg_n) = run_registered_fd_only_pass(entries)?;
            registered_overflows += reg_ov;
            registered_only_ops += reg_n;

            let (sub_ov, sub_n) = run_submitter_overflow_pass(entries, sq_cpu as u32)?;
            submitter_overflow_flushes += sub_ov;
            submitter_ops += sub_n;

            iterations += 1;
        }
        if started.elapsed() >= target_dur {
            break;
        }
    }

    drop(_timer);
    let signals_received = SIGUSR1_COUNT.load(Ordering::Relaxed);
    if signals_received == 0 {
        return Err("no SIGUSR1 signals were observed during stress window".to_owned());
    }
    if event_overflows == 0
        || sqpoll_overflows == 0
        || registered_overflows == 0
        || submitter_overflow_flushes == 0
    {
        return Err(format!(
            "missing CQ overflow coverage across segments: event={event_overflows} \
             sqpoll={sqpoll_overflows} registered={registered_overflows} \
             submitter={submitter_overflow_flushes}"
        ));
    }

    let cq_overflow_flushes =
        event_overflows + sqpoll_overflows + registered_overflows + submitter_overflow_flushes;
    let mut metrics = Map::new();
    metrics.insert("ring_entries".to_owned(), json!(args.ring_entries));
    metrics.insert("signal_hz".to_owned(), json!(args.signal_hz));
    metrics.insert("signals_received".to_owned(), json!(signals_received));
    metrics.insert("cq_overflow_flushes".to_owned(), json!(cq_overflow_flushes));
    metrics.insert("event_overflows".to_owned(), json!(event_overflows));
    metrics.insert("sqpoll_overflows".to_owned(), json!(sqpoll_overflows));
    metrics.insert(
        "registered_overflows".to_owned(),
        json!(registered_overflows),
    );
    metrics.insert(
        "submitter_overflow_flushes".to_owned(),
        json!(submitter_overflow_flushes),
    );
    metrics.insert("frames_verified".to_owned(), json!(frames_verified));
    metrics.insert("sqpoll_ops".to_owned(), json!(sqpoll_ops));
    metrics.insert("registered_only_ops".to_owned(), json!(registered_only_ops));
    metrics.insert("submitter_ops".to_owned(), json!(submitter_ops));
    metrics.insert("iterations".to_owned(), json!(iterations));
    metrics.insert("dropped_frames".to_owned(), json!(0));
    metrics.insert("deadlocks".to_owned(), json!(0));
    Ok(metrics)
}

fn main() -> ExitCode {
    let args = Args::parse();
    let started = Instant::now();
    let before = match ResourceSnapshot::capture() {
        Ok(snap) => snap,
        Err(err) => {
            eprintln!("signal_overflow_stress: snapshot failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let outcome = match run_stress(&args)
        .and_then(|metrics| check_no_leaks(&before, "stress_signal_overflow").map(|()| metrics))
    {
        Ok(metrics) => Outcome {
            engine: Engine::LiburingRs,
            case_id: "stress_signal_overflow",
            status: Status::Pass,
            elapsed: started.elapsed(),
            metrics,
        },
        Err(reason) => {
            let mut metrics = Map::new();
            metrics.insert("reason".to_owned(), Value::String(reason));
            Outcome {
                engine: Engine::LiburingRs,
                case_id: "stress_signal_overflow",
                status: Status::Fail,
                elapsed: started.elapsed(),
                metrics,
            }
        }
    };

    let mut writer = match OutcomeWriter::create(&args.out) {
        Ok(w) => w,
        Err(err) => {
            eprintln!("signal_overflow_stress: failed to create outcome file: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = writer.append(&outcome) {
        eprintln!("signal_overflow_stress: failed to write outcome: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
