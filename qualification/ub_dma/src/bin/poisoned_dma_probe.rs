//! Process-local DMA lifetime checks. The ledger bounds blocking waits.
#[cfg(not(miri))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    io::{self, Write},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use liburing::{
    BufferId, Completion, Proactor, ProactorConfig, SubmissionContext, SubsystemId, UringError,
    backend::{
        register::{RegisterTarget, register_buffers, unregister_buffers},
        ring::NativeRing,
        sys::{cqe::RawCqe, params::IORING_ENTER_GETEVENTS, sqe::RawSqe},
    },
    ops,
};
use qual_harness::outcome::{Engine, Outcome, OutcomeWriter, Status};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const READ: u64 = 1;
const CANCEL: u64 = 2;
const CANARY: u8 = 0xa5;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Probe {
    Wait,
    Early,
    EarlyFixed,
}

fn protect(page: *mut u8, len: usize, permissions: i32) -> io::Result<()> {
    // SAFETY: The caller supplies one complete, private, page-aligned mapping.
    if unsafe { libc::mprotect(page.cast(), len, permissions) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn pop(ring: &mut NativeRing) -> Result<RawCqe> {
    let mut cq = ring.completion();
    cq.refresh_tail();
    let entry = cq.pop().ok_or("missing completion")?;
    assert_eq!(cq.commit_head(), 1);
    Ok(entry)
}

fn submit(ring: &mut NativeRing, entry: RawSqe, wait: u32) -> Result<()> {
    let mut sq = ring.submission()?;
    // SAFETY: Only private pipe reads and cancel requests are submitted. The mapping
    // stays allocated until the final read CQE, including on the early protection path.
    unsafe { sq.push(&entry)? };
    assert_eq!(sq.publish_and_need_wakeup().0, 1);
    assert_eq!(ring.enter(1, wait, IORING_ENTER_GETEVENTS)?, 1);
    Ok(())
}

fn cancellation(ring: &mut NativeRing, probe: Probe) -> Result<()> {
    let (reader, mut writer) = io::pipe()?;
    // SAFETY: sysconf reads a constant property and takes no pointer operands.
    let len = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })?;
    // On an unexpected error leave this mapping to process exit: a pending read
    // could still reference it while the ring is being torn down.
    // SAFETY: Request a new anonymous page without replacing any existing mappings.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    let page = page.cast::<u8>();
    // SAFETY: The mapping is writable and has no outstanding users yet.
    unsafe { page.write_bytes(CANARY, len) };
    let target = RegisterTarget::VfsFd(ring.handle().ok_or("closed ring")?.enter_target().0);
    let mut read = RawSqe::default();
    if probe == Probe::EarlyFixed {
        let iov = libc::iovec {
            iov_base: page.cast(),
            iov_len: len,
        };
        // SAFETY: The full page remains allocated through final CQE and unregister.
        unsafe {
            register_buffers(target, &[iov])?;
            ops::prep_read_fixed(&mut read, reader.as_raw_fd(), page, 1, 0, BufferId(0));
        }
    } else {
        // SAFETY: The allocation and pipe outlive the submitted read.
        unsafe { ops::prep_read(&mut read, reader.as_raw_fd(), page, 1, 0) };
    }
    read.user_data = READ;
    submit(ring, read, 0)?;
    // A stale cancellation key makes the miss deterministic. Its CQE does not
    // establish that the outstanding read has stopped using the page.
    let key = if probe == Probe::Wait {
        READ
    } else {
        READ + 10
    };
    let mut cancel = RawSqe::default();
    // SAFETY: This cancel matches only an integer user_data value.
    unsafe { ops::prep_cancel_user_data(&mut cancel, key, 0) };
    cancel.user_data = CANCEL;
    submit(ring, cancel, if probe == Probe::Wait { 2 } else { 1 })?;
    let first = pop(ring)?;
    if probe == Probe::Wait {
        let second = pop(ring)?;
        let (ack, done) = if first.user_data == READ {
            (second, first)
        } else {
            (first, second)
        };
        assert_eq!((ack.user_data, ack.res), (CANCEL, 0));
        assert_eq!(
            (done.user_data, done.res, done.flags),
            (READ, -libc::ECANCELED, 0)
        );
        protect(page, len, libc::PROT_NONE)?;
    } else {
        assert_eq!((first.user_data, first.res), (CANCEL, -libc::ENOENT));
        protect(page, len, libc::PROT_NONE)?;
        writer.write_all(&[!CANARY])?;
        ring.enter(0, 1, IORING_ENTER_GETEVENTS)?;
        let done = pop(ring)?;
        assert_eq!((done.user_data, done.flags), (READ, 0));
        if probe == Probe::EarlyFixed {
            assert_eq!(done.res, 1);
            protect(page, len, libc::PROT_READ)?;
            // SAFETY: The final CQE retired the only writer and read access is restored.
            unsafe {
                assert_eq!(page.read_volatile(), !CANARY);
                assert_eq!(page.add(1).read_volatile(), CANARY);
                unregister_buffers(target)?;
            }
        } else {
            assert_eq!(done.res, -libc::EFAULT);
        }
    }
    // SAFETY: Both requests are terminal and no registration remains.
    if unsafe { libc::munmap(page.cast(), len) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn handoff(iterations: u32) -> Result<()> {
    let mut ring = Proactor::new(ProactorConfig::default())?;
    ring.configure_fixed_buffers(3, 64)?;
    let mut pipes = [io::pipe()?, io::pipe()?, io::pipe()?];
    for round in 0..iterations {
        for (tag, (reader, writer)) in (1u8..).zip(&mut pipes) {
            let marker = tag.wrapping_add(round as u8);
            writer.write_all(&[marker; 8])?;
            // SAFETY: Each buffer becomes tracked before publication and survives dispatch.
            let mut handle = unsafe { ring.fixed_buffers()? }.checkout()?;
            handle.as_mut_slice().fill(!marker);
            let addr = handle.as_mut_ptr();
            let index = handle.id();
            ring.prepare_keyed_buffer_sqe_with(SubsystemId(tag), handle.into_in_flight(), |sqe| {
                // SAFETY: The registered slot and pipe survive the final completion.
                unsafe { ops::prep_read_fixed(sqe, reader.as_raw_fd(), addr, 8, 0, index) };
            })?;
        }
        let mut held = Vec::with_capacity(2);
        let mut seen = [false; 3];
        let mut dispatch = |c: Completion, ctx: &mut SubmissionContext<'_>| {
            assert_eq!(c.result, 8);
            let tag = c.operation_id.subsystem_id().raw();
            assert!(!std::mem::replace(&mut seen[usize::from(tag) - 1], true));
            if tag != 3 {
                let handle = ctx
                    .take_completed_buffer()
                    .ok_or(UringError::FixedBuffersExhausted)?;
                assert!(ctx.take_completed_buffer().is_none());
                let marker = tag.wrapping_add(round as u8);
                assert_eq!(&handle.as_slice()[..8], &[marker; 8]);
                assert_eq!(handle.as_slice()[8], !marker);
                held.push(handle);
            }
            Ok(())
        };
        assert_eq!(
            ring.wait_completions(3, Some(Duration::from_secs(2)), &mut dispatch)?,
            3
        );
        assert_eq!(seen, [true; 3]);
        assert_ne!(held[0].id(), held[1].id());
        // SAFETY: The borrowed pool is only queried and never detached.
        assert_eq!(unsafe { ring.fixed_buffers()? }.available(), 1);
        if round + 1 == iterations {
            assert!(matches!(
                ring.shutdown(),
                Err(UringError::Syscall {
                    errno: libc::EBUSY,
                    ..
                })
            ));
        }
        drop(held);
    }
    ring.shutdown()?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let case_id = args.next().ok_or("missing case")?;
    let iterations = args.next().ok_or("missing iterations")?.parse::<u32>()?;
    let mut output = OutcomeWriter::create(args.next().ok_or("missing outcome path")?)?;
    assert!(iterations > 0);
    let start = Instant::now();
    let mut outcome = Outcome {
        engine: Engine::LiburingRs,
        case_id: &case_id,
        status: Status::Pass,
        elapsed: Duration::ZERO,
        metrics: Default::default(),
    };
    match case_id.as_str() {
        "poisoned_dma_fixed_read_handoff" => handoff(iterations)?,
        "poisoned_dma_cancel_wait" | "neg_early_release_on_cancel" => {
            let mut ring = NativeRing::with_params(8, Default::default())?;
            if case_id == "poisoned_dma_cancel_wait" {
                for _ in 0..iterations {
                    cancellation(&mut ring, Probe::Wait)?;
                }
            } else {
                let mut faults = 0u32;
                let mut writes = 0u32;
                for _ in 0..iterations {
                    cancellation(&mut ring, Probe::Early)?;
                    faults += 1;
                    cancellation(&mut ring, Probe::EarlyFixed)?;
                    writes += 1;
                }
                outcome.metrics.insert("late_efault".into(), faults.into());
                outcome
                    .metrics
                    .insert("canary_changes".into(), writes.into());
                outcome.status = Status::NegCaught;
            }
        }
        _ => return Err("unknown case".into()),
    }
    outcome
        .metrics
        .insert("iterations".into(), iterations.into());
    outcome.elapsed = start.elapsed();
    output.append(&outcome)?;
    Ok(())
}
