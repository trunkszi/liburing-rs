//! Engines built on this repository's `liburing`.
use std::{io, net::TcpStream, os::fd::AsRawFd, path::Path, sync::atomic::Ordering};

use liburing::{
    BufferGroupId, Completion, DirectAccess, DirectFile, OperationId, OperationPayload, Proactor,
    ProactorMode, SubmissionContext, SubsystemId, UringError, UringFileSlot, backend,
    futex2::{self, FutexFlags, FutexWord},
    operation_slab::OperationKey,
    ops::net,
};

use crate::{DEPTH, blocks, handoff::Signal, pace::Engine, stream::StreamEngine};

const RING_ENTRIES: u32 = 2 * DEPTH as u32;
const OPERATION: SubsystemId = SubsystemId::new_unchecked(1);
const RECEIVE: SubsystemId = SubsystemId::new_unchecked(2);
const SEND: SubsystemId = SubsystemId::new_unchecked(3);
const RECEIVE_GROUP: BufferGroupId = BufferGroupId(1);

/// Shape of the echo server's buffers, shared with the C engine.
pub(crate) const RECEIVE_BUFFERS: u16 = 256;
pub(crate) const RECEIVE_LENGTH: usize = 2048;
pub(crate) const SEND_BUFFERS: u16 = 16;
pub(crate) const SEND_LENGTH: usize = 16 * 1024;

/// Keeps the errno, by which the caller tells an unsupported feature from a defect.
fn system_error(error: UringError) -> io::Error {
    match error {
        UringError::RingInit(errno)
        | UringError::Submit(errno)
        | UringError::Wait(errno)
        | UringError::BufferRingSetup(errno)
        | UringError::Syscall { errno, .. } => io::Error::from_raw_os_error(errno),
        other => io::Error::other(other),
    }
}

fn proactor(mode: ProactorMode) -> io::Result<Proactor> {
    Proactor::builder()
        .entries(RING_ENTRIES)
        .mode(mode)
        .build()
        .map_err(system_error)
}

fn checked(completion: Completion) -> liburing::Result<usize> {
    usize::try_from(completion.result).map_err(|_| UringError::from_errno(completion.result))
}

/// NOPs through the submission and completion queues.
pub struct Nops {
    proactor: Proactor,
    in_flight: usize,
}

impl Nops {
    /// # Errors
    ///
    /// Returns the ring setup error.
    pub fn new(mode: ProactorMode) -> io::Result<Self> {
        Ok(Self {
            proactor: proactor(mode)?,
            in_flight: 0,
        })
    }
}

impl Engine for Nops {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.in_flight == DEPTH {
            return Ok(false);
        }
        let id = OperationId::pack(OPERATION, OperationPayload::new_unchecked(op));
        self.proactor.alloc_sqe(id).map_err(system_error)?;
        self.in_flight += 1;
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        let in_flight = &mut self.in_flight;
        self.proactor
            .tick(
                &mut |completion: Completion, _: &mut SubmissionContext<'_>| {
                    checked(completion)?;
                    *in_flight -= 1;
                    finished(completion.operation_id.payload().raw());
                    Ok(())
                },
            )
            .map_err(system_error)?;
        Ok(())
    }
}

/// Direct reads into registered buffers.
pub struct DirectReads {
    proactor: Proactor,
    file: DirectFile,
    operations: Box<[u64]>,
    in_flight: usize,
}

impl DirectReads {
    /// # Errors
    ///
    /// Returns the error of the ring, the buffer registration or the direct open.
    pub fn new(mode: ProactorMode, path: &Path) -> io::Result<Self> {
        let file = DirectFile::open(path, DirectAccess::ReadOnly).map_err(system_error)?;
        let mut proactor = proactor(mode)?;
        proactor
            .configure_direct_buffers(DEPTH as u16, blocks::BLOCK, file.mem_align())
            .map_err(system_error)?;
        Ok(Self {
            operations: vec![0; proactor.remaining_capacity().max(4096)].into_boxed_slice(),
            proactor,
            file,
            in_flight: 0,
        })
    }
}

impl Engine for DirectReads {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.in_flight == DEPTH {
            return Ok(false);
        }
        // SAFETY: The buffer goes to this ring's tracked read, which holds it until completion.
        let pool = unsafe { self.proactor.fixed_buffers() }.map_err(system_error)?;
        let buffer = pool.checkout().map_err(system_error)?.into_in_flight();
        let key = self
            .file
            .read_fixed(
                &mut self.proactor,
                OPERATION,
                buffer,
                blocks::BLOCK,
                blocks::offset(op),
            )
            .map_err(system_error)?;
        self.operations[key.slot()] = op;
        self.in_flight += 1;
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        let Self {
            proactor,
            operations,
            in_flight,
            ..
        } = self;
        proactor
            .tick(
                &mut |completion: Completion, context: &mut SubmissionContext<'_>| {
                    *in_flight -= 1;
                    let read = checked(completion)?;
                    let key = OperationKey::from_payload(completion.operation_id.payload())?;
                    let op = operations[key.slot()];
                    let buffer =
                        context
                            .take_completed_buffer()
                            .ok_or(UringError::InvalidConfig(
                                "a read finished without its buffer",
                            ))?;
                    blocks::check(op, &buffer.as_slice()[..read])?;
                    finished(op);
                    Ok(())
                },
            )
            .map_err(system_error)?;
        Ok(())
    }
}

/// Echo server side: registered socket, provided-buffer ring and zero-copy sends.
pub struct ZeroCopyStream {
    proactor: Proactor,
    slot: UringFileSlot,
    receiving: bool,
    open: bool,
    sending: Option<usize>,
    _socket: TcpStream,
}

impl ZeroCopyStream {
    /// Takes a blocking socket: the kernel would fail instead of waiting on a nonblocking one.
    ///
    /// # Errors
    ///
    /// Returns the ring setup or registration error.
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        let mut proactor = proactor(ProactorMode::event_driven())?;
        proactor.configure_fixed_files(1).map_err(system_error)?;
        let slot = proactor
            .fixed_files_mut()
            .and_then(|files| files.insert(socket.as_raw_fd()))
            .map_err(system_error)?;
        proactor
            .configure_fixed_buffers(SEND_BUFFERS, SEND_LENGTH)
            .map_err(system_error)?;
        proactor
            .register_buffer_ring(RECEIVE_GROUP, RECEIVE_BUFFERS, RECEIVE_LENGTH)
            .map_err(system_error)?;
        Ok(Self {
            proactor,
            slot,
            receiving: false,
            open: true,
            sending: None,
            _socket: socket,
        })
    }
}

impl StreamEngine for ZeroCopyStream {
    fn receive(&mut self, received: &mut impl FnMut(&[u8])) -> io::Result<bool> {
        let Self {
            proactor,
            slot,
            receiving,
            open,
            sending,
            ..
        } = self;
        if *open && !*receiving {
            proactor
                .prepare_keyed_sqe_with(RECEIVE, |sqe| {
                    // SAFETY: The ring keeps the registered socket and the buffer group until the
                    // receive ends, and received bytes are only read through their lease.
                    unsafe {
                        net::prep_recv_multishot(sqe, slot.raw() as i32, RECEIVE_GROUP, 0);
                        (*sqe).flags |= backend::IOSQE_FIXED_FILE as u8;
                    }
                })
                .map_err(system_error)?;
            *receiving = true;
        }
        proactor
            .tick(
                &mut |completion: Completion, context: &mut SubmissionContext<'_>| {
                    if completion.operation_id.subsystem_id() == SEND {
                        if completion.flags & backend::IORING_CQE_F_NOTIF != 0 {
                            return Ok(());
                        }
                        return match (checked(completion)?, sending.take()) {
                            (sent, Some(expected)) if sent == expected => Ok(()),
                            _ => Err(UringError::InvalidConfig("a send ended early")),
                        };
                    }
                    *receiving = completion.has_more();
                    if completion.flags & backend::IORING_CQE_F_BUFFER != 0 {
                        let group = context.buffer_ring(RECEIVE_GROUP)?;
                        // SAFETY: This is the receive's own completion, taken once.
                        let lease =
                            unsafe { group.lease_from_cqe(completion.flags, completion.result) }?;
                        received(&lease);
                    }
                    match completion.result {
                        0 => *open = false,
                        // Every lease above is back in the ring before the receive is armed again.
                        result if result < 0 && result != -libc::ENOBUFS => {
                            return Err(UringError::from_errno(result));
                        }
                        _ => {}
                    }
                    Ok(())
                },
            )
            .map_err(system_error)?;
        Ok(self.open)
    }

    fn transmit(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.sending.is_some() {
            return Ok(0);
        }
        // SAFETY: The buffer goes to this ring's tracked send, which holds it until the kernel's
        // notification.
        let pool = unsafe { self.proactor.fixed_buffers() }.map_err(system_error)?;
        if pool.available() == 0 {
            return Ok(0);
        }
        let mut buffer = pool.checkout().map_err(system_error)?;
        let length = bytes.len().min(SEND_LENGTH);
        buffer.as_mut_slice()[..length].copy_from_slice(&bytes[..length]);
        let (address, index, slot) = (buffer.as_ptr(), buffer.id(), self.slot);
        self.proactor
            .prepare_keyed_buffer_sqe_with(SEND, buffer.into_in_flight(), |sqe| {
                // SAFETY: The ring holds the registered buffer and socket until the notification.
                unsafe {
                    net::prep_send_zc_fixed(
                        sqe,
                        slot.raw() as i32,
                        address,
                        length,
                        libc::MSG_NOSIGNAL | libc::MSG_WAITALL,
                        0,
                        index,
                    );
                    (*sqe).flags |= backend::IOSQE_FIXED_FILE as u8;
                }
            })
            .map_err(system_error)?;
        self.sending = Some(length);
        Ok(length)
    }
}

/// Futex wake-up and wait in one submission.
pub struct RingSignal(Proactor);

impl RingSignal {
    /// # Errors
    ///
    /// Returns the ring setup error.
    pub fn new() -> io::Result<Self> {
        proactor(ProactorMode::event_driven()).map(Self)
    }
}

const FUTEX_FLAGS: FutexFlags = FutexFlags::PRIVATE_U32;

impl Signal for RingSignal {
    fn turn(&mut self, wake: Option<&FutexWord>, wait: &FutexWord, seen: u32) -> io::Result<()> {
        let proactor = &mut self.0;
        let mut pending = 0_u32;
        if let Some(word) = wake {
            proactor
                .prepare_keyed_sqe_with(OPERATION, |sqe| {
                    // SAFETY: The word outlives the wake-up, which finishes during submission.
                    unsafe {
                        liburing::prep_futex_wake(
                            sqe,
                            word.0.as_ptr(),
                            1,
                            liburing::FUTEX_BITSET_MATCH_ANY,
                            FUTEX_FLAGS.bits(),
                        );
                    }
                })
                .map_err(system_error)?;
            pending += 1;
        }
        loop {
            proactor
                .prepare_keyed_sqe_with(OPERATION, |sqe| {
                    // SAFETY: This call returns only after the wait has completed or failed, and
                    // the word outlives it; an early error ends the process.
                    unsafe {
                        liburing::prep_futex_wait(
                            sqe,
                            wait.0.as_ptr(),
                            u64::from(seen),
                            liburing::FUTEX_BITSET_MATCH_ANY,
                            FUTEX_FLAGS.bits(),
                        );
                    }
                })
                .map_err(system_error)?;
            pending += 1;
            while pending != 0 {
                proactor
                    .wait_completions(
                        pending,
                        None,
                        &mut |completion: Completion, _: &mut SubmissionContext<'_>| {
                            pending -= 1;
                            // EAGAIN: the word changed before the kernel could queue the waiter.
                            if completion.result < 0 && completion.result != -libc::EAGAIN {
                                return Err(UringError::from_errno(completion.result));
                            }
                            Ok(())
                        },
                    )
                    .map_err(system_error)?;
            }
            if wait.0.load(Ordering::Acquire) != seen {
                return Ok(());
            }
        }
    }
}

/// The `futex2` system calls without a ring.
pub struct SyscallSignal;

impl Signal for SyscallSignal {
    fn turn(&mut self, wake: Option<&FutexWord>, wait: &FutexWord, seen: u32) -> io::Result<()> {
        const ANY: u64 = liburing::FUTEX_BITSET_MATCH_ANY;
        if let Some(word) = wake {
            futex2::futex_wake_u32(word, ANY, 1, FUTEX_FLAGS).map_err(system_error)?;
        }
        while wait.0.load(Ordering::Acquire) == seen {
            let slept =
                futex2::futex_wait_u32(wait, seen, ANY, FUTEX_FLAGS, None, libc::CLOCK_MONOTONIC);
            match slept.map_err(system_error) {
                Err(error) if !matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) => {
                    return Err(error);
                }
                _ => {}
            }
        }
        Ok(())
    }
}
