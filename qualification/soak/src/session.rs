//! One life of a `Proactor` that carries every kind of traffic at once.
//!
//! Sockets, direct file I/O, cancellation and futex waits share one ring and one buffer pool. A
//! session ends only after everything it started has been accounted for.
use std::{
    error::Error,
    fs::File,
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    process,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use liburing::{
    BufferGroupId, Completion, CompletionDispatcher, DirectAccess, DirectFile,
    FUTEX_BITSET_MATCH_ANY, OperationId, Proactor, ProactorMode, SubmissionContext, SubsystemId,
    UringError,
    operation_slab::OperationKey,
    ops::{prep_futex_wait, prep_poll_add},
    socket_io::{CompletionSocketIo, ReceiveMode, SocketEvent, SocketId, SocketIoConfig},
};
use qual_harness::frame::{self, FRAME_HEADER, FrameError, SequenceOracle};
use serde::Serialize;

use crate::peer::{self, Peer, Words};

const SOCKETS: SubsystemId = SubsystemId::new_unchecked(1);
const STORAGE: SubsystemId = SubsystemId::new_unchecked(2);
const CANCELLED: SubsystemId = SubsystemId::new_unchecked(3);
const FUTEX: SubsystemId = SubsystemId::new_unchecked(4);

const CONNECTIONS: usize = 4;
/// One fixed buffer, one received buffer and one file block have this size.
const BUFFER: usize = 4096;
/// Fewer than the sockets, so that they exhaust the group and have to arm their receives again.
const RECEIVE_BUFFERS: u16 = 4;
const SEND_BUFFERS: u16 = 32;
const FILE_BLOCKS: u64 = 256;
/// One write per this many file operations, and a pause between them, spare the disk.
const FILE_WRITE_EVERY: u64 = 16;
const FILE_PAUSE: Duration = Duration::from_micros(500);
const DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// Work completed and verified.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Tally {
    pub frames_sent: u64,
    pub frames_verified: u64,
    pub bytes_verified: u64,
    pub zero_copy_releases: u64,
    pub receive_rearms: u64,
    pub file_writes: u64,
    pub file_reads_verified: u64,
    pub cancellations: u64,
    pub futex_handoffs: u64,
}

impl Tally {
    pub fn add(&mut self, other: &Self) {
        self.frames_sent += other.frames_sent;
        self.frames_verified += other.frames_verified;
        self.bytes_verified += other.bytes_verified;
        self.zero_copy_releases += other.zero_copy_releases;
        self.receive_rearms += other.receive_rearms;
        self.file_writes += other.file_writes;
        self.file_reads_verified += other.file_reads_verified;
        self.cancellations += other.cancellations;
        self.futex_handoffs += other.futex_handoffs;
    }

    /// Kinds of traffic that never happened. A soak without them would prove nothing about them.
    pub fn idle_kinds(&self) -> Vec<&'static str> {
        [
            ("frames", self.frames_verified),
            ("zero-copy releases", self.zero_copy_releases),
            ("receive rearms", self.receive_rearms),
            ("file writes", self.file_writes),
            ("file reads", self.file_reads_verified),
            ("cancellations", self.cancellations),
            ("futex handoffs", self.futex_handoffs),
        ]
        .into_iter()
        .filter_map(|(kind, count)| (count == 0).then_some(kind))
        .collect()
    }
}

/// File for direct I/O. It is removed when this value is dropped.
pub struct Storage {
    path: PathBuf,
}

impl Storage {
    /// # Errors
    ///
    /// Returns the file system error.
    pub fn create(directory: &Path) -> io::Result<Self> {
        let storage = Self {
            path: directory.join(format!("soak-blocks-{}.bin", process::id())),
        };
        File::create(&storage.path)?.set_len(FILE_BLOCKS * BUFFER as u64)?;
        Ok(storage)
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.path) {
            eprintln!("cannot remove {}: {error}", self.path.display());
        }
    }
}

/// Verifies one frame stream that arrives in arbitrary pieces.
struct Inbox {
    verified: SequenceOracle,
    partial: Vec<u8>,
}

impl Inbox {
    fn new() -> Self {
        Self {
            verified: SequenceOracle::default(),
            partial: Vec::with_capacity(2 * BUFFER),
        }
    }

    fn accept(&mut self, bytes: &[u8], tally: &mut Tally) -> Result<(), FrameError> {
        self.partial.extend_from_slice(bytes);
        let mut used = 0;
        loop {
            match frame::decode_frame(&self.partial[used..]) {
                Ok(frame) => {
                    self.verified.accept(frame.seq)?;
                    used += frame.encoded_len();
                    tally.frames_verified += 1;
                    tally.bytes_verified += frame.encoded_len() as u64;
                }
                // No frame is longer than a buffer, so a larger length is a corrupted one.
                Err(FrameError::Incomplete { needed }) if needed <= BUFFER => break,
                Err(error) => return Err(error),
            }
        }
        self.partial.drain(..used);
        Ok(())
    }
}

/// One end of a connection. It sends one frame stream and verifies the one of its peer.
struct Endpoint {
    socket: SocketId,
    receive: Option<OperationId>,
    inbox: Inbox,
    frame: Box<[u8]>,
    /// The unsent rest of `frame`.
    unsent: std::ops::Range<usize>,
    sending: bool,
    sent: u64,
}

impl Endpoint {
    fn new(socket: SocketId) -> Self {
        Self {
            socket,
            receive: None,
            inbox: Inbox::new(),
            frame: vec![0; BUFFER].into_boxed_slice(),
            unsent: 0..0,
            sending: false,
            sent: 0,
        }
    }

    /// Fills `frame` with the next message. Lengths vary so that frames straddle buffers.
    fn next_frame(&mut self) -> Result<(), FrameError> {
        let length = self.sent.wrapping_mul(0x9E37_79B9) as usize % (BUFFER - FRAME_HEADER) + 1;
        let payload = [self.sent as u8; BUFFER];
        let encoded = frame::encode_frame(&mut self.frame, self.sent, &payload[..length])?;
        self.unsent = 0..encoded;
        self.sent += 1;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct FileAccess {
    block: u64,
    write: Option<u64>,
}

struct FileTraffic {
    file: DirectFile,
    stored: [Option<u64>; FILE_BLOCKS as usize],
    active: Option<FileAccess>,
    count: u64,
    next: Instant,
}

/// Everything the completions of a session refer to.
struct Traffic {
    sockets: CompletionSocketIo,
    endpoints: Vec<Endpoint>,
    closing: bool,
    storage: FileTraffic,
    never_ready: OwnedFd,
    doomed: Option<OperationKey>,
    words: Arc<Words>,
    awaited: Option<u32>,
    answered: u32,
    waiting: bool,
    tally: Tally,
    /// Explains the generic error that ended the dispatch.
    defect: Option<String>,
}

fn connections(sockets: &mut CompletionSocketIo) -> Result<Vec<Endpoint>, Box<dyn Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut endpoints = Vec::with_capacity(2 * CONNECTIONS);
    for _ in 0..CONNECTIONS {
        let near = TcpStream::connect(listener.local_addr()?)?;
        let (far, _) = listener.accept()?;
        for stream in [near, far] {
            stream.set_nodelay(true)?;
            endpoints.push(Endpoint::new(sockets.insert(stream.into())?));
        }
    }
    Ok(endpoints)
}

fn never_ready() -> io::Result<OwnedFd> {
    // SAFETY: The call takes no pointer.
    let descriptor = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The kernel has just created this descriptor for the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

fn endpoint_of(endpoints: &mut [Endpoint], socket: SocketId) -> liburing::Result<&mut Endpoint> {
    endpoints
        .iter_mut()
        .find(|endpoint| endpoint.socket == socket)
        .ok_or(UringError::InvalidConfig(
            "an event names an unknown socket",
        ))
}

/// Bounded queues and pools fill up under load; the work is then offered again later.
const fn is_full(error: &UringError) -> bool {
    matches!(
        error,
        UringError::SqRingFull | UringError::FixedBuffersExhausted
    )
}

impl Traffic {
    fn new(
        proactor: &mut Proactor,
        storage: &Storage,
        words: &Arc<Words>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut sockets = CompletionSocketIo::new(
            proactor,
            SocketIoConfig {
                subsystem: SOCKETS,
                sockets: 2 * CONNECTIONS,
                operations: 256,
                receive_group: BufferGroupId(1),
                receive_buffers: RECEIVE_BUFFERS,
                send_buffers: SEND_BUFFERS,
                buffer_len: BUFFER,
            },
        )?;
        Ok(Self {
            endpoints: connections(&mut sockets)?,
            sockets,
            closing: false,
            storage: FileTraffic {
                file: DirectFile::open(&storage.path, DirectAccess::ReadWrite)?,
                stored: [None; FILE_BLOCKS as usize],
                active: None,
                count: 0,
                next: Instant::now(),
            },
            never_ready: never_ready()?,
            doomed: None,
            answered: words.answer.0.load(Ordering::Acquire),
            words: Arc::clone(words),
            awaited: None,
            waiting: false,
            tally: Tally::default(),
            defect: None,
        })
    }

    /// Starts whatever can be started. With `more` unset it only finishes what has begun.
    fn advance(&mut self, proactor: &mut Proactor, more: bool) -> Result<(), Box<dyn Error>> {
        for index in 0..self.endpoints.len() {
            self.advance_socket(proactor, index, more)?;
        }
        if more {
            self.start_file_access(proactor)?;
        }
        self.advance_cancellation(proactor, more)?;
        self.advance_futex(proactor, more)?;
        Ok(())
    }

    fn advance_socket(
        &mut self,
        proactor: &mut Proactor,
        index: usize,
        more: bool,
    ) -> Result<(), Box<dyn Error>> {
        let endpoint = &mut self.endpoints[index];
        if endpoint.receive.is_none() {
            match self
                .sockets
                .receive(proactor, endpoint.socket, ReceiveMode::Multishot)
            {
                Ok(operation) => endpoint.receive = Some(operation),
                Err(error) if is_full(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if endpoint.sending {
            return Ok(());
        }
        if endpoint.unsent.is_empty() && more {
            endpoint.next_frame()?;
            self.tally.frames_sent += 1;
        }
        if !endpoint.unsent.is_empty() {
            let zero_copy = !endpoint.sent.is_multiple_of(4);
            let bytes = &endpoint.frame[endpoint.unsent.clone()];
            match self
                .sockets
                .send(proactor, endpoint.socket, bytes, zero_copy)
            {
                Ok(_) => endpoint.sending = true,
                Err(error) if is_full(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn start_file_access(&mut self, proactor: &mut Proactor) -> Result<(), Box<dyn Error>> {
        let storage = &mut self.storage;
        if storage.active.is_some() || Instant::now() < storage.next {
            return Ok(());
        }
        // SAFETY: The buffer goes to this ring's tracked I/O, which holds it until completion.
        let pool = unsafe { proactor.fixed_buffers() }?;
        if pool.available() == 0 {
            return Ok(());
        }
        let mut buffer = pool.checkout()?;
        let round = storage.count / FILE_WRITE_EVERY;
        let writing = storage.count.is_multiple_of(FILE_WRITE_EVERY);
        // Reads go over the blocks of earlier rounds, of which round zero has just written one.
        let block = if writing {
            round % FILE_BLOCKS
        } else {
            storage.count.wrapping_mul(0x9E37_79B9) % (round + 1).min(FILE_BLOCKS)
        };
        let write = writing.then_some(storage.count);
        let offset = block * BUFFER as u64;
        let staged = if let Some(seq) = write {
            let payload = [seq as u8; BUFFER - FRAME_HEADER];
            frame::encode_frame(buffer.as_mut_slice(), seq, &payload)?;
            storage
                .file
                .write_fixed(proactor, STORAGE, buffer.into_in_flight(), BUFFER, offset)
        } else {
            buffer.as_mut_slice().fill(0);
            storage
                .file
                .read_fixed(proactor, STORAGE, buffer.into_in_flight(), BUFFER, offset)
        };
        match staged {
            Ok(_) => {
                storage.active = Some(FileAccess { block, write });
                storage.count += 1;
                storage.next = Instant::now() + FILE_PAUSE;
                Ok(())
            }
            Err(error) if is_full(&error) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn advance_cancellation(
        &mut self,
        proactor: &mut Proactor,
        more: bool,
    ) -> liburing::Result<()> {
        if let Some(key) = self.doomed {
            // A second request for the same target is harmless and returns without a submission.
            return match proactor.cancel_key(key) {
                Err(error) if !is_full(&error) => Err(error),
                _ => Ok(()),
            };
        }
        if !more {
            return Ok(());
        }
        let descriptor = self.never_ready.as_raw_fd();
        let staged = proactor.prepare_keyed_sqe_with(CANCELLED, |sqe| {
            // SAFETY: The descriptor stays open until the session has drained.
            unsafe { prep_poll_add(sqe, descriptor, libc::POLLIN as u32) };
        });
        match staged {
            Ok(key) => self.doomed = Some(key),
            Err(error) if is_full(&error) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn advance_futex(&mut self, proactor: &mut Proactor, more: bool) -> liburing::Result<()> {
        if self.awaited.is_none() {
            if !more {
                return Ok(());
            }
            let request = self.answered + 1;
            Peer::request(&self.words, request)?;
            self.awaited = Some(request);
        }
        if self.waiting {
            return Ok(());
        }
        let seen = self.answered;
        let answer = self.words.answer.0.as_ptr();
        let staged = proactor.prepare_keyed_sqe_with(FUTEX, |sqe| {
            // SAFETY: The session keeps the word alive until its wait has completed.
            unsafe {
                prep_futex_wait(
                    sqe,
                    answer,
                    u64::from(seen),
                    FUTEX_BITSET_MATCH_ANY,
                    peer::FLAGS.bits(),
                );
            }
        });
        match staged {
            Ok(_) => self.waiting = true,
            Err(error) if is_full(&error) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn fail(&mut self, defect: impl Into<String>) -> liburing::Result<()> {
        self.defect = Some(defect.into());
        Err(UringError::InvalidConfig("the workload found a defect"))
    }

    fn socket_completed(
        &mut self,
        completion: Completion,
        context: &mut SubmissionContext<'_>,
    ) -> liburing::Result<()> {
        let Self {
            sockets,
            endpoints,
            closing,
            tally,
            defect,
            ..
        } = self;
        if !completion.has_more()
            && let Some(endpoint) = endpoints
                .iter_mut()
                .find(|endpoint| endpoint.receive == Some(completion.operation_id))
        {
            endpoint.receive = None;
        }
        sockets.on_completion(completion, context, |event| {
            let problem = match event {
                SocketEvent::Received { socket, data, .. } => endpoint_of(endpoints, socket)?
                    .inbox
                    .accept(&data, tally)
                    .err()
                    .map(|error| error.to_string()),
                SocketEvent::Sent { socket, bytes, .. } => {
                    let endpoint = endpoint_of(endpoints, socket)?;
                    endpoint.sending = false;
                    endpoint.unsent.start += bytes;
                    (endpoint.unsent.start > endpoint.unsent.end || bytes == 0)
                        .then(|| format!("a send reported {bytes} bytes"))
                }
                SocketEvent::SendReleased { .. } => {
                    tally.zero_copy_releases += 1;
                    None
                }
                SocketEvent::BufferUnavailable { .. } => {
                    tally.receive_rearms += 1;
                    None
                }
                SocketEvent::ReadClosed { .. } | SocketEvent::Cancelled { .. } if *closing => None,
                SocketEvent::Closed { .. } => None,
                SocketEvent::ReadClosed { .. } => Some("a stream ended early".into()),
                SocketEvent::Cancelled { .. } => Some("live socket work was cancelled".into()),
                SocketEvent::Error { errno, .. } => {
                    Some(io::Error::from_raw_os_error(errno).to_string())
                }
            };
            if problem.is_some() {
                *defect = problem;
                return Err(UringError::InvalidConfig("the workload found a defect"));
            }
            Ok(())
        })
    }

    fn file_completed(
        &mut self,
        completion: Completion,
        context: &mut SubmissionContext<'_>,
    ) -> liburing::Result<()> {
        let (Some(access), Some(buffer)) =
            (self.storage.active.take(), context.take_completed_buffer())
        else {
            return self.fail("a file completion without its request or buffer");
        };
        if completion.result != BUFFER as i32 {
            return self.fail(format!("file I/O returned {}", completion.result));
        }
        let stored = &mut self.storage.stored[access.block as usize];
        if access.write.is_some() {
            *stored = access.write;
            self.tally.file_writes += 1;
            return Ok(());
        }
        match frame::decode_frame(buffer.as_slice()) {
            Ok(frame) if Some(frame.seq) == *stored => {
                self.tally.file_reads_verified += 1;
                Ok(())
            }
            found => {
                let defect = format!("block {} holds {found:?}", access.block);
                self.fail(defect)
            }
        }
    }

    fn futex_completed(&mut self, completion: Completion) -> liburing::Result<()> {
        self.waiting = false;
        // EAGAIN: the answer arrived before the kernel could queue the waiter.
        if completion.result != 0 && completion.result != -libc::EAGAIN {
            return self.fail(format!("the futex wait returned {}", completion.result));
        }
        let value = self.words.answer.0.load(Ordering::Acquire);
        if Some(value) == self.awaited {
            self.awaited = None;
            self.answered = value;
            self.tally.futex_handoffs += 1;
        } else if value != self.answered {
            return self.fail(format!("answer {value} instead of {:?}", self.awaited));
        }
        Ok(())
    }

    /// Whether every frame, file access, cancellation and handoff has come to its end.
    fn drained(&self) -> bool {
        self.storage.active.is_none()
            && self.doomed.is_none()
            && self.awaited.is_none()
            && !self.waiting
            && (0..self.endpoints.len()).all(|index| {
                let sender = &self.endpoints[index ^ 1];
                !sender.sending
                    && sender.unsent.is_empty()
                    && self.endpoints[index].inbox.verified.accepted() == sender.sent
            })
    }

    fn close_sockets(&mut self, proactor: &mut Proactor) -> liburing::Result<()> {
        self.closing = true;
        for endpoint in &self.endpoints {
            self.sockets.close(proactor, endpoint.socket)?;
        }
        Ok(())
    }
}

impl CompletionDispatcher for Traffic {
    fn dispatch(
        &mut self,
        completion: Completion,
        context: &mut SubmissionContext<'_>,
    ) -> liburing::Result<()> {
        match completion.operation_id.subsystem_id() {
            SOCKETS => self.socket_completed(completion, context),
            STORAGE => self.file_completed(completion, context),
            FUTEX => self.futex_completed(completion),
            CANCELLED => {
                self.doomed = None;
                if completion.result != -libc::ECANCELED {
                    return self.fail(format!("a cancelled poll returned {}", completion.result));
                }
                self.tally.cancellations += 1;
                Ok(())
            }
            other => self.fail(format!("a completion for subsystem {}", other.raw())),
        }
    }
}

fn harvest(proactor: &mut Proactor, traffic: &mut Traffic) -> Result<(), Box<dyn Error>> {
    let harvested = if proactor.mode().allows_blocking_wait() {
        proactor.wait_completions(1, Some(Duration::from_millis(1)), traffic)
    } else {
        proactor.tick(traffic)
    };
    harvested
        .map(|_| ())
        .map_err(|error| match traffic.defect.take() {
            Some(defect) => defect.into(),
            None => error.into(),
        })
}

/// Builds a ring in `mode`, runs all traffic for `duration`, accounts for it and tears down.
///
/// # Errors
///
/// Returns the first lost, repeated or corrupted item, or the first unexpected result.
pub fn run(
    mode: ProactorMode,
    duration: Duration,
    storage: &Storage,
    words: &Arc<Words>,
) -> Result<Tally, Box<dyn Error>> {
    let mut proactor = Proactor::builder().entries(128).mode(mode).build()?;
    let mut traffic = Traffic::new(&mut proactor, storage, words)?;

    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        traffic.advance(&mut proactor, true)?;
        harvest(&mut proactor, &mut traffic)?;
    }
    let limit = Instant::now() + DRAIN_LIMIT;
    while !traffic.drained() {
        if Instant::now() > limit {
            let missing = traffic.tally.frames_sent - traffic.tally.frames_verified;
            return Err(format!("the session did not drain: {missing} frames missing").into());
        }
        traffic.advance(&mut proactor, false)?;
        harvest(&mut proactor, &mut traffic)?;
    }
    traffic.close_sockets(&mut proactor)?;
    while traffic.sockets.socket_count() != 0 {
        if Instant::now() > limit {
            return Err("the sockets did not close".into());
        }
        harvest(&mut proactor, &mut traffic)?;
    }
    proactor.shutdown()?;
    Ok(traffic.tally)
}

#[cfg(test)]
mod tests;
