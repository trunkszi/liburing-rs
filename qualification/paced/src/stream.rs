//! TCP echo over loopback: the paced client and the server loop around an engine.
//!
//! The client is the same for every engine, so only the server side differs between results.
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    ops::Range,
};

use qual_harness::frame::{self, SequenceOracle};

use crate::pace::Engine;

/// Bytes of one message, header included.
pub const MESSAGE: usize = 128;
const PAYLOAD: usize = MESSAGE - frame::FRAME_HEADER;
/// Unanswered messages the client allows, which also bounds every queue of the server.
const WINDOW: u64 = 256;
const BACKLOG: usize = 4 * WINDOW as usize * MESSAGE;

/// Moves the bytes of one connected socket. Neither method blocks.
pub trait StreamEngine {
    /// Passes received bytes to `received` in stream order. Returns `false` once the peer has
    /// closed its side.
    ///
    /// # Errors
    ///
    /// Returns the socket error.
    fn receive(&mut self, received: &mut impl FnMut(&[u8])) -> io::Result<bool>;

    /// Takes a prefix of `bytes` for sending and returns its length, or 0 while it is busy.
    ///
    /// # Errors
    ///
    /// Returns the socket error.
    fn transmit(&mut self, bytes: &[u8]) -> io::Result<usize>;
}

/// Bytes received but not yet handed to a send.
struct Backlog {
    bytes: Box<[u8]>,
    pending: Range<usize>,
}

impl Backlog {
    fn new() -> Self {
        Self {
            bytes: vec![0; BACKLOG].into_boxed_slice(),
            pending: 0..0,
        }
    }

    /// Panics when the client breaks its window, because dropping bytes would hide it.
    fn push(&mut self, bytes: &[u8]) {
        if self.pending.end + bytes.len() > self.bytes.len() {
            self.bytes.copy_within(self.pending.clone(), 0);
            self.pending = 0..self.pending.len();
        }
        let end = self.pending.end + bytes.len();
        self.bytes[self.pending.end..end].copy_from_slice(bytes);
        self.pending.end = end;
    }
}

/// Echoes until the client closes its side, which it does after the last answer.
///
/// # Errors
///
/// Returns the engine's error.
pub fn echo(engine: &mut impl StreamEngine) -> io::Result<()> {
    let mut backlog = Backlog::new();
    while engine.receive(&mut |bytes| backlog.push(bytes))? {
        let pending = backlog.pending.clone();
        if !pending.is_empty() {
            backlog.pending.start += engine.transmit(&backlog.bytes[pending])?;
        }
    }
    Ok(())
}

/// Connects two sockets over loopback without delayed sends.
///
/// # Errors
///
/// Returns the socket error.
pub fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((client, server))
}

/// Polls a nonblocking socket and checks sequence and checksum of every answer.
pub struct EchoClient {
    socket: TcpStream,
    answered: SequenceOracle,
    sent: u64,
    outgoing: Vec<u8>,
    incoming: Box<[u8]>,
    filled: usize,
}

fn unless_blocked(result: io::Result<usize>) -> io::Result<usize> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(0),
        other => other,
    }
}

impl EchoClient {
    /// # Errors
    ///
    /// Returns the socket error.
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            answered: SequenceOracle::default(),
            sent: 0,
            outgoing: Vec::with_capacity(BACKLOG),
            incoming: vec![0; BACKLOG].into_boxed_slice(),
            filled: 0,
        })
    }

    /// Tells the server that no message follows.
    ///
    /// # Errors
    ///
    /// Returns the socket error.
    pub fn close(self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Write)
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.outgoing.is_empty() {
            let sent = unless_blocked(self.socket.write(&self.outgoing))?;
            self.outgoing.drain(..sent);
        }
        Ok(())
    }
}

impl Engine for EchoClient {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.sent - self.answered.accepted() == WINDOW {
            return Ok(false);
        }
        let mut payload = [0; PAYLOAD];
        payload[..size_of::<u64>()].copy_from_slice(&op.to_le_bytes());
        let mut message = [0; MESSAGE];
        frame::encode_frame(&mut message, self.sent, &payload).map_err(io::Error::other)?;
        // The window bounds the queue to its initial capacity.
        self.outgoing.extend_from_slice(&message);
        self.sent += 1;
        self.flush()?;
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        self.flush()?;
        self.filled += unless_blocked(self.socket.read(&mut self.incoming[self.filled..]))?;
        let complete = self.filled - self.filled % MESSAGE;
        for message in self.incoming[..complete].as_chunks::<MESSAGE>().0 {
            let answer = frame::decode_frame(message).map_err(io::Error::other)?;
            self.answered.accept(answer.seq).map_err(io::Error::other)?;
            let (op, _) = answer
                .payload
                .split_first_chunk()
                .ok_or_else(|| io::Error::other("answer without operation number"))?;
            finished(u64::from_le_bytes(*op));
        }
        self.incoming.copy_within(complete..self.filled, 0);
        self.filled -= complete;
        Ok(())
    }
}
