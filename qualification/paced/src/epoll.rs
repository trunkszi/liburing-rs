//! Readiness baselines: `eventfd` and sockets under `epoll`, and plain direct `pread`.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::TcpStream,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileExt, OpenOptionsExt},
    },
    path::Path,
    sync::atomic::Ordering,
};

use liburing::futex2::FutexWord;

use crate::{blocks, handoff::Signal, pace::BlockingOperation, stream::StreamEngine};

const BLOCK_FOREVER: i32 = -1;
const POLL: i32 = 0;

fn owned(result: libc::c_int) -> io::Result<OwnedFd> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The caller passes a descriptor that a system call has just created.
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}

/// Watches one descriptor for input.
struct Watch(OwnedFd);

impl Watch {
    fn new(target: &impl AsRawFd) -> io::Result<Self> {
        // SAFETY: The call takes no pointer.
        let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        let mut interest = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 0,
        };
        // SAFETY: Both descriptors are open and the event outlives the call.
        let added = unsafe {
            libc::epoll_ctl(
                epoll.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                target.as_raw_fd(),
                &mut interest,
            )
        };
        if added < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(epoll))
    }

    /// Returns whether the descriptor has input.
    fn ready(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        // SAFETY: The event is writable for the one entry that the call may store.
        match unsafe { libc::epoll_wait(self.0.as_raw_fd(), &mut event, 1, timeout_ms) } {
            count if count >= 0 => Ok(count != 0),
            _ => match io::Error::last_os_error() {
                error if error.kind() == io::ErrorKind::Interrupted => Ok(false),
                error => Err(error),
            },
        }
    }
}

fn event_counter() -> io::Result<File> {
    // SAFETY: The call takes no pointer.
    owned(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }).map(File::from)
}

/// Smallest round trip through `epoll`: post an event, wait for it, consume it.
pub struct EventRoundTrip {
    counter: File,
    watch: Watch,
}

impl EventRoundTrip {
    /// # Errors
    ///
    /// Returns the descriptor creation error.
    pub fn new() -> io::Result<Self> {
        let counter = event_counter()?;
        Ok(Self {
            watch: Watch::new(&counter)?,
            counter,
        })
    }
}

impl BlockingOperation for EventRoundTrip {
    fn perform(&mut self, op: u64) -> io::Result<()> {
        // Posting zero would leave the counter without an event.
        let posted = op + 1;
        self.counter.write_all(&posted.to_ne_bytes())?;
        while !self.watch.ready(BLOCK_FOREVER)? {}
        let mut consumed = [0; size_of::<u64>()];
        self.counter.read_exact(&mut consumed)?;
        if u64::from_ne_bytes(consumed) != posted {
            return Err(io::Error::other("the event counter lost an event"));
        }
        Ok(())
    }
}

#[repr(C, align(4096))]
struct AlignedBlock([u8; blocks::BLOCK]);

/// Synchronous direct reads of the same file.
pub struct DirectPread {
    file: File,
    buffer: Box<AlignedBlock>,
}

impl DirectPread {
    /// # Errors
    ///
    /// Returns the direct open error.
    pub fn new(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)?,
            buffer: Box::new(AlignedBlock([0; blocks::BLOCK])),
        })
    }
}

impl BlockingOperation for DirectPread {
    fn perform(&mut self, op: u64) -> io::Result<()> {
        let read = self.file.read_at(&mut self.buffer.0, blocks::offset(op))?;
        blocks::check(op, &self.buffer.0[..read])
    }
}

/// Echo server side on a nonblocking socket.
pub struct PolledStream {
    socket: TcpStream,
    watch: Watch,
    buffer: Box<[u8]>,
}

impl PolledStream {
    /// # Errors
    ///
    /// Returns the socket or descriptor creation error.
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            watch: Watch::new(&socket)?,
            socket,
            buffer: vec![0; 16 * 1024].into_boxed_slice(),
        })
    }
}

impl StreamEngine for PolledStream {
    fn receive(&mut self, received: &mut impl FnMut(&[u8])) -> io::Result<bool> {
        if !self.watch.ready(POLL)? {
            return Ok(true);
        }
        let count = self.socket.read(&mut self.buffer)?;
        received(&self.buffer[..count]);
        Ok(count != 0)
    }

    fn transmit(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.socket.write(bytes) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(0),
            other => other,
        }
    }
}

/// Wakes the other thread through its event counter.
pub struct EventSignal {
    own: File,
    watch: Watch,
    other: File,
}

impl EventSignal {
    /// Creates the two ends.
    ///
    /// # Errors
    ///
    /// Returns the descriptor creation error.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (left, right) = (event_counter()?, event_counter()?);
        let end = |own: &File, other: &File| {
            Ok::<_, io::Error>(Self {
                own: own.try_clone()?,
                watch: Watch::new(own)?,
                other: other.try_clone()?,
            })
        };
        Ok((end(&left, &right)?, end(&right, &left)?))
    }
}

impl Signal for EventSignal {
    fn turn(&mut self, wake: Option<&FutexWord>, wait: &FutexWord, seen: u32) -> io::Result<()> {
        if wake.is_some() {
            self.other.write_all(&1_u64.to_ne_bytes())?;
        }
        while wait.0.load(Ordering::Acquire) == seen {
            if self.watch.ready(BLOCK_FOREVER)? {
                self.own.read_exact(&mut [0; size_of::<u64>()])?;
            }
        }
        Ok(())
    }
}
