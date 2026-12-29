//! Real-kernel resource lifecycle scenarios; no external service is substituted.
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read},
    mem::ManuallyDrop,
    net::{TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::FileExt, net::UnixStream},
    },
    rc::Rc,
    time::Duration,
};

use liburing::{
    ProactorConfig, UringError,
    backend::{self, RawSqe},
    buffer_ring::BufferRing,
    fixed_buffers::FixedBufferPool,
    fixed_files::FixedFileTable,
    id::{BufferGroupId, OperationId, OperationPayload, SubsystemId},
    ops::net,
    proactor::Proactor,
    subsystem::{Completion, CompletionDispatcher, SubmissionContext},
};
struct KernelRing {
    ring: Box<liburing::backend::IoUring>,
    staged: Vec<RawSqe>,
}
struct Cqe {
    id: u64,
    result: i32,
    flags: u32,
}
impl KernelRing {
    fn new() -> io::Result<Self> {
        Ok(Self {
            ring: Box::new(liburing::backend::IoUring::new(16)?),
            staged: Vec::with_capacity(16),
        })
    }
    fn pointer(&mut self) -> *mut liburing::backend::IoUring {
        self.ring.as_mut()
    }
    fn sqe(&mut self, id: u64) -> *mut RawSqe {
        assert!(self.staged.len() < 16, "test staging capacity exhausted");
        self.staged.push(RawSqe {
            user_data: id,
            ..RawSqe::default()
        });
        let index = self.staged.len() - 1;
        std::ptr::from_mut(&mut self.staged[index])
    }
    fn submit(&mut self) -> io::Result<()> {
        {
            let mut queue = self.ring.submission();
            for sqe in self.staged.drain(..) {
                // SAFETY: Each test retains referenced descriptor and DMA owners
                // until its final CQE; native queue copies the exact SQE bytes.
                unsafe { queue.push(&sqe) }
                    .map_err(|_| io::Error::other("test submission queue exhausted"))?;
            }
        }
        self.ring.submit()?;
        Ok(())
    }
    fn completion(&mut self) -> io::Result<Cqe> {
        if self.ring.completion().is_empty() {
            let timeout = liburing::backend::types::Timespec::new().sec(3);
            self.ring.submitter().submit_with_args(
                1,
                &liburing::backend::types::SubmitArgs::new().timespec(&timeout),
            )?;
        }
        let mut queue = self.ring.completion();
        let cqe = queue
            .next()
            .ok_or_else(|| io::Error::other("successful wait returned no CQE"))?;
        let result = Cqe {
            id: cqe.user_data(),
            result: cqe.result(),
            flags: cqe.flags(),
        };
        queue.sync();
        Ok(result)
    }
}
fn check(result: i32) -> io::Result<i32> {
    if result < 0 {
        Err(io::Error::from_raw_os_error(-result))
    } else {
        Ok(result)
    }
}
fn anonymous_file() -> io::Result<File> {
    // SAFETY: The constant name is NUL terminated; memfd_create retains no name
    // pointer and returns a newly owned descriptor on success.
    let fd = unsafe { libc::memfd_create(c"uring-fixed-resources".as_ptr(), libc::MFD_CLOEXEC) };
    check(fd)?;
    // SAFETY: The successful syscall returned unique descriptor ownership.
    Ok(unsafe { File::from_raw_fd(fd) })
}
#[test]
fn fixed_file_io_and_direct_close() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let file = anonymous_file()?;
    // SAFETY: The boxed ring remains at a stable address and outlives both
    // registration owners; the test exclusively manages its registrations.
    let mut files = unsafe { FixedFileTable::new(ring.pointer(), 1)? };
    // SAFETY: No competing fixed-buffer registration exists, and all operations
    // below deliver final CQEs before this pool and its boxed ring are dropped.
    let mut buffers = unsafe { FixedBufferPool::new(ring.pointer(), 1, 64)? };
    let slot = files.insert(file.as_raw_fd())?;
    let mut bytes = buffers.checkout()?;
    let payload = b"registered file and buffer payload";
    bytes.as_mut_slice()[..payload.len()].copy_from_slice(payload);
    let id = bytes.id();
    let address = bytes.as_mut_ptr();
    let waiting = bytes.into_in_flight();
    let sqe = ring.sqe(1);
    // SAFETY: Slot is registered and its index fits i32. The retained waiting
    // token owns the stable registered bytes until this write's final CQE.
    unsafe {
        net::prep_write_fixed(sqe, slot.raw() as i32, address, payload.len() as u32, 0, id);
        (*sqe).flags = (1_u32 << 0) as u8;
    }
    ring.submit()?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (1, payload.len() as i32));
    assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    // SAFETY: The write's own final CQE above proves the kernel released bytes.
    let mut bytes = unsafe { waiting.complete()? };
    bytes.as_mut_slice().fill(0);
    let address = bytes.as_mut_ptr();
    let waiting = bytes.into_in_flight();
    let sqe = ring.sqe(2);
    // SAFETY: The slot remains registered and the waiting token retains an
    // exclusive writable registered allocation through the read final CQE.
    unsafe {
        net::prep_read_fixed(sqe, slot.raw() as i32, address, payload.len() as u32, 0, id);
        (*sqe).flags = (1_u32 << 0) as u8;
    }
    ring.submit()?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (2, payload.len() as i32));
    assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    // SAFETY: The read's own final CQE proves exclusive user-space access.
    let bytes = unsafe { waiting.complete()? };
    assert_eq!(&bytes.as_slice()[..payload.len()], payload);
    drop(bytes);
    let sqe = ring.sqe(3);
    // SAFETY: Both prior slot operations completed; this SQE uniquely closes its
    // registered reference while File retains ownership of the original fd.
    unsafe { net::prep_close_direct(sqe, slot) };
    ring.submit()?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (3, 0));
    // SAFETY: The successful direct-close CQE is for exactly this occupied slot,
    // and every earlier operation referring to it has retired above.
    unsafe { files.reclaim_direct_close(slot)? };
    assert_eq!(files.available(), 1);
    let mut actual = vec![0; payload.len()];
    assert_eq!(file.read_at(&mut actual, 0)?, payload.len());
    assert_eq!(actual, payload);
    assert_eq!(files.insert(file.as_raw_fd())?, slot);
    files.remove(slot)?;
    buffers.unregister()?;
    files.unregister()?;
    Ok(())
}
#[test]
fn cancel_retains_dma_until_target_final() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let (reader, _writer) = UnixStream::pair()?;
    // SAFETY: The ring is stable and outlives the pool and tokens; no other
    // buffer registration exists, and the target is drained before teardown.
    let mut pool = unsafe { FixedBufferPool::new(ring.pointer(), 1, 64)? };
    let mut bytes = pool.checkout()?;
    let id = bytes.id();
    let address = bytes.as_mut_ptr();
    let mut waiting = bytes.into_in_flight();
    let generation = waiting.generation();
    let sqe = ring.sqe(11);
    // SAFETY: The registered buffer is exclusively retained by waiting; the
    // socket is kept open and empty to leave this read pending until cancellation.
    unsafe { net::prep_read_fixed(sqe, reader.as_raw_fd(), address, 64, 0, id) };
    ring.submit()?;
    waiting.quarantine()?;
    assert!(pool.checkout().is_err());
    assert!(pool.unregister().is_err());
    let sqe = ring.sqe(12);
    // SAFETY: User data 11 uniquely names the pending read. Its buffer remains
    // retained across both the cancel CQE and the target's final CQE.
    unsafe { net::prep_cancel(sqe, OperationId::from_raw(11), 0) };
    ring.submit()?;
    let mut target_final = false;
    let mut cancel_completed = false;
    for _ in 0..2 {
        let cqe = ring.completion()?;
        assert!(
            pool.checkout().is_err(),
            "CQE receipt alone must not recycle DMA"
        );
        assert_eq!(pool.available(), 0);
        match cqe.id {
            11 => {
                assert!(!target_final, "duplicate target completion");
                assert_eq!(cqe.result, -libc::ECANCELED);
                assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
                target_final = true;
            }
            12 => {
                assert!(!cancel_completed, "duplicate cancellation completion");
                assert_eq!(cqe.result, 0);
                cancel_completed = true;
            }
            id => panic!("unexpected completion user_data {id}"),
        }
    }
    assert!(target_final && cancel_completed);
    // SAFETY: Both CQEs were observed, including the original read's final
    // -ECANCELED CQE; no notification or further DMA can follow this read.
    unsafe { pool.reclaim_completed_generation(id, generation)? };
    let bytes = pool.checkout()?;
    assert_eq!(bytes.id(), id);
    drop(waiting);
    assert_eq!(
        pool.available(),
        0,
        "stale token must not free a new checkout"
    );
    drop(bytes);
    assert_eq!(pool.available(), 1);
    pool.unregister()?;
    Ok(())
}
#[test]
fn multishot_preserves_existing_flags() {
    // SAFETY: SQEs are plain C storage; this one is never submitted to a kernel.
    let mut sqe: RawSqe = unsafe { std::mem::zeroed() };
    let original = backend::IOSQE_FIXED_FILE | backend::IOSQE_IO_LINK | (1 << 4);
    sqe.flags = original as u8;
    // SAFETY: The writable SQE is private and never submitted, so no descriptor
    // or group is accessed by the kernel during this preparation-only test.
    unsafe { net::prep_recv_multishot(&mut sqe, 0, BufferGroupId(9), 0) };
    assert_eq!(
        u32::from(sqe.flags),
        original | backend::IOSQE_BUFFER_SELECT
    );
}
struct ShutdownAcceptHandler {
    calls: Rc<Cell<usize>>,
    blocked: Rc<Cell<bool>>,
}
impl CompletionDispatcher for ShutdownAcceptHandler {
    fn dispatch(
        &mut self,
        completion: Completion,
        submissions: &mut SubmissionContext<'_>,
    ) -> liburing::Result<()> {
        assert!(
            completion.result >= 0,
            "accept must complete before shutdown"
        );
        // SAFETY: This accept CQE transfers unique ownership of its returned fd.
        let accepted = unsafe { TcpStream::from_raw_fd(completion.result) };
        drop(accepted);
        self.calls.set(self.calls.get() + 1);
        assert_eq!(submissions.remaining_capacity(), 0);
        let prepared = Cell::new(false);
        let result = submissions.prepare_sqe_with(completion.operation_id, |_| prepared.set(true));
        assert_eq!(result, Err(UringError::SqRingFull));
        self.blocked.set(!prepared.get());
        Ok(())
    }
}
#[test]
fn shutdown_delivers_fd_and_blocks_followups() -> Result<(), Box<dyn std::error::Error>> {
    let mut proactor = Proactor::new(ProactorConfig {
        entries: 8,
        enable_optimizations: false,
        ..ProactorConfig::default()
    })?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    let calls = Rc::new(Cell::new(0));
    let blocked = Rc::new(Cell::new(false));
    let subsystem = SubsystemId::new_unchecked(37);
    let mut dispatcher = ShutdownAcceptHandler {
        calls: Rc::clone(&calls),
        blocked: Rc::clone(&blocked),
    };
    let id = OperationId::pack(subsystem, OperationPayload::new_unchecked(1));
    proactor.prepare_sqe_with(id, |sqe| {
        // SAFETY: The listener outlives shutdown; null address outputs are legal
        // for accept and the handler takes ownership of every successful result.
        unsafe {
            net::prep_accept(
                sqe,
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
    })?;
    proactor.submit()?;
    // SAFETY: The initialized ring is exclusively owned; reading its descriptor
    // does not submit or consume operations or change proactor accounting.
    let fd = unsafe { &*proactor.ring_mut() }.as_raw_fd();
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll borrows one initialized descriptor record. This bounded wait
    // is test-only and guarantees an accept CQE is ready before shutdown starts.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
    proactor.shutdown_with(&mut dispatcher)?;
    assert_eq!(calls.get(), 1);
    assert!(blocked.get());
    assert_eq!(
        client.read(&mut [0_u8; 1])?,
        0,
        "accepted socket must close"
    );
    proactor.shutdown_with(&mut dispatcher)?;
    assert_eq!(calls.get(), 1, "shutdown must not redeliver a completion");
    Ok(())
}
#[test]
fn oversized_completion_republishes_buffer() -> Result<(), Box<dyn std::error::Error>> {
    for entries in [1, 128] {
        let mut ring = KernelRing::new()?;
        let receiver = UdpSocket::bind("127.0.0.1:0")?;
        let sender = UdpSocket::bind("127.0.0.1:0")?;
        sender.connect(receiver.local_addr()?)?;
        // SAFETY: This stable ring exclusively owns group 9. ManuallyDrop retains
        // storage on early failure; successful teardown follows both final CQEs.
        let mut group = ManuallyDrop::new(unsafe {
            BufferRing::new(ring.pointer(), entries, 8, BufferGroupId(9))?
        });
        for id in 0..u64::from(entries) {
            let payload = b"one";
            sender.send(payload)?;
            let sqe = ring.sqe(id);
            // SAFETY: The live socket and registered group outlive this one-shot
            // receive. BUFFER_SELECT makes the null user buffer pointer unused.
            unsafe {
                net::prep_recv(sqe, receiver.as_raw_fd(), std::ptr::null_mut(), 8, 0);
                (*sqe).flags = (backend::IOSQE_BUFFER_SELECT) as u8;
                (*sqe).buf_index = 9;
            }
            ring.submit()?;
            let cqe = ring.completion()?;
            assert_eq!((cqe.id, cqe.result), (id, 3));
            assert_eq!(cqe.flags & (1 << 4), 0);
            assert_eq!(cqe.flags >> 16, id as u32);
            if id == 0 {
                let invalid_flags = (u32::from(entries) << 16) | 1;
                // SAFETY: Only the ID is fault-injected; rejection must precede payload access.
                let rejected = unsafe { group.lease_from_cqe(invalid_flags, cqe.result) };
                assert!(matches!(rejected, Err(UringError::InvalidConfig(_))));
                // SAFETY: This genuine CQE transfers exclusive ownership of the
                // selected buffer. Only its reported size is fault-injected; the
                // defensive branch must reject it without accessing that range.
                let result = unsafe { group.lease_from_cqe(cqe.flags, 9) };
                assert!(matches!(result, Err(UringError::InvalidConfig(_))));
                assert_eq!(group.returned_count(), 1);
            } else {
                // SAFETY: This unconsumed final CQE grants exclusive ownership of
                // the republished buffer; its real payload fits the allocation.
                let lease = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
                assert_eq!(&*lease, payload);
                lease.release();
            }
        }
        // SAFETY: All one-shot receives delivered final CQEs and no lease remains.
        unsafe {
            group.unregister()?;
            ManuallyDrop::drop(&mut group);
        }
    }
    Ok(())
}
#[test]
fn returned_leases_replenish_depleted_receives() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.connect(receiver.local_addr()?)?;
    // On an early error or assertion panic the registration is deliberately
    // retained: the ring exits before retained storage could be freed while a
    // multishot receive still owns it. Successful teardown explicitly drops it.
    // SAFETY: The test owns the stable ring and this unique group. The owner is
    // dropped only after every receive final CQE and lease return below.
    let mut group =
        ManuallyDrop::new(unsafe { BufferRing::new(ring.pointer(), 2, 128, BufferGroupId(7))? });
    let sqe = ring.sqe(21);
    // SAFETY: The group is registered and all descriptors were published at
    // creation. Group and socket remain alive through the multishot final CQE.
    unsafe { net::prep_recv_multishot(sqe, receiver.as_raw_fd(), group.group_id(), 0) };
    ring.submit()?;
    sender.send(b"first")?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (21, 5));
    assert_ne!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    // SAFETY: This genuine CQE selects this group exactly once and does not use
    // incremental buffers, so its selected payload is exclusively user-owned.
    let first = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
    assert_eq!(&*first, b"first");
    sender.send(b"second")?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (21, 6));
    assert_ne!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    // SAFETY: The second unconsumed CQE selects a different, exclusively owned
    // group buffer; the first lease remains alive and cannot be reselected.
    let second = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
    assert_eq!(&*second, b"second");
    assert_ne!(first.buffer_id(), second.buffer_id());
    sender.send(b"after-pressure")?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (21, -libc::ENOBUFS));
    assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    assert_eq!(group.returned_count(), 0);
    group.mark_depleted_recv(receiver.as_raw_fd(), 0, OperationId::from_raw(21))?;
    assert_eq!(
        group.rearm_depleted_recvs(|_, _, _, _| panic!("buffers remain exhausted"))?,
        0
    );
    drop(first);
    assert_eq!(group.returned_count(), 1);
    second.release();
    assert_eq!(group.returned_count(), 2);
    assert!(
        group
            .rearm_depleted_recvs(|_, _, _, _| {
                Err(liburing::UringError::InvalidConfig("submission queue full"))
            })
            .is_err()
    );
    assert_eq!(
        group.rearm_depleted_recvs(|fd, flags, operation_id, buffer_group| {
            assert_eq!(fd, receiver.as_raw_fd());
            assert_eq!(flags, 0);
            assert_eq!(operation_id, OperationId::from_raw(21));
            assert_eq!(buffer_group, group.group_id());
            let sqe = ring.sqe(operation_id.raw());
            // SAFETY: Replenishment republished both buffers, the previous
            // receive ended with ENOBUFS, and the callback retains its original
            // live descriptor, user data, flags, and registered group.
            unsafe { net::prep_recv_multishot(sqe, fd, buffer_group, flags) };
            Ok(())
        })?,
        1
    );
    assert_eq!(
        group.rearm_depleted_recvs(|_, _, _, _| panic!("already rearmed"))?,
        0
    );
    ring.submit()?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (21, 14));
    assert_ne!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    // SAFETY: The CQE belongs to the new group-select receive and has not been
    // leased before; its selected buffer is exclusively handed to user space.
    let recovered = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
    assert_eq!(&*recovered, b"after-pressure");
    recovered.release();
    // Harvest a whole exhausted batch first. Its data buffers can be returned
    // before the owner dispatches the already queued terminal ENOBUFS CQE.
    for payload in [b"early-one".as_slice(), b"early-two", b"early-after"] {
        sender.send(payload)?;
    }
    let batch = [ring.completion()?, ring.completion()?, ring.completion()?];
    for (cqe, payload) in batch[..2].iter().zip([b"early-one", b"early-two"]) {
        assert_eq!((cqe.id, cqe.result), (21, payload.len() as i32));
        // SAFETY: Each genuine, unconsumed selected-buffer CQE transfers a
        // distinct buffer; this receive uses no incremental-buffer mode.
        let lease = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
        assert_eq!(&*lease, payload);
        lease.release();
    }
    assert_eq!((batch[2].id, batch[2].result), (21, -libc::ENOBUFS));
    assert_eq!(batch[2].flags & backend::IORING_CQE_F_MORE, 0);
    let returned_before_mark = group.returned_count();
    group.mark_depleted_recv(receiver.as_raw_fd(), 0, OperationId::from_raw(21))?;
    assert_eq!(
        group.rearm_depleted_recvs(|fd, flags, operation_id, buffer_group| {
            let sqe = ring.sqe(operation_id.raw());
            // SAFETY: The prior multishot ended, its buffers were returned
            // before depletion dispatch, and the live group owns their storage.
            unsafe { net::prep_recv_multishot(sqe, fd, buffer_group, flags) };
            Ok(())
        })?,
        1,
        "already returned buffers must allow recovery without another lease drop"
    );
    assert_eq!(group.returned_count(), returned_before_mark);
    ring.submit()?;
    let cqe = ring.completion()?;
    assert_eq!((cqe.id, cqe.result), (21, 11));
    // SAFETY: This unconsumed CQE grants exclusive access to a selected buffer
    // of the rearmed receive, whose registration remains live below.
    let lease = unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? };
    assert_eq!(&*lease, b"early-after");
    lease.release();
    let sqe = ring.sqe(23);
    // SAFETY: User data 21 uniquely identifies the still-live multishot receive;
    // the group remains registered through the following final completion.
    unsafe { net::prep_cancel(sqe, OperationId::from_raw(21), 0) };
    ring.submit()?;
    let mut target_final = false;
    let mut cancel_completed = false;
    for _ in 0..2 {
        let cqe = ring.completion()?;
        match cqe.id {
            21 => {
                assert_eq!(cqe.result, -libc::ECANCELED);
                assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
                target_final = true;
            }
            23 => {
                assert_eq!(cqe.result, 0);
                cancel_completed = true;
            }
            id => panic!("unexpected completion user_data {id}"),
        }
    }
    assert!(target_final && cancel_completed);
    // SAFETY: The only operation selecting this group has delivered its final
    // CQE and all three payload leases have been released.
    unsafe { group.unregister()? };
    // SAFETY: Successful unregistration follows the target final CQE and every
    // lease return; this is the sole destruction of the retained group owner.
    unsafe { ManuallyDrop::drop(&mut group) };
    Ok(())
}

#[test]
fn fixed_file_errors_preserve_free_slots() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let file = anonymous_file()?;
    let raw = file.as_raw_fd();
    // SAFETY: The stable ring outlives the table, this test exclusively owns
    // registration, and the dense input contains a valid fd plus empty slots.
    let mut files = unsafe { FixedFileTable::register(ring.pointer(), &[-1, raw, -1])? };
    assert_eq!((files.len(), files.available()), (1, 2));
    assert!(files.insert(i32::MAX).is_err());
    assert!(files.insert(-2).is_err());
    assert_eq!((files.len(), files.available()), (1, 2));
    for index in [3, u32::MAX] {
        let slot = liburing::UringFileSlot(index);
        assert_eq!(files.get(slot), None);
        assert!(matches!(
            files.remove(slot),
            Err(liburing::UringError::InvalidFileSlot(_))
        ));
    }
    assert_eq!(files.insert(raw)?, liburing::UringFileSlot(0));
    assert_eq!(files.insert(raw)?, liburing::UringFileSlot(2));
    assert_eq!(files.insert(raw)?, liburing::UringFileSlot(3));
    assert_eq!(files.capacity(), 6);
    for index in 0..4 {
        assert_eq!(files.get(liburing::UringFileSlot(index)), Some(raw));
    }
    let middle = liburing::UringFileSlot(1);
    assert_eq!(files.remove(middle)?, raw);
    assert!(matches!(
        files.remove(middle),
        Err(liburing::UringError::InvalidFileSlot(1))
    ));
    assert_eq!(files.available(), 3);
    assert_eq!(files.insert(raw)?, middle);
    files.unregister()?;
    files.unregister()?;
    assert!(files.insert(raw).is_err());
    assert!(files.remove(middle).is_err());
    assert_eq!((files.len(), files.available()), (0, 0));
    Ok(())
}

#[test]
fn file_growth_preserves_reused_fd_identity() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let original = anonymous_file()?;
    let second = anonymous_file()?;
    original.write_all_at(b"original", 0)?;
    second.write_all_at(b"second!!", 0)?;
    // SAFETY: This test exclusively owns registration and the stable ring
    // outlives the table. Both descriptors are live during construction.
    let mut files = unsafe { FixedFileTable::register(ring.pointer(), &[original.as_raw_fd()])? };
    let first_slot = liburing::UringFileSlot(0);
    let original_fd = original.as_raw_fd();
    // SAFETY: Both descriptors are owned here. Replacing our original descriptor
    // cannot close another owner's fd; the table must retain its own file ref.
    let replaced = unsafe { libc::dup2(second.as_raw_fd(), original_fd) };
    assert_eq!(replaced, original_fd);
    drop(original);
    let second_slot = files.insert(second.as_raw_fd())?;
    assert_eq!(
        (first_slot.raw(), second_slot.raw(), files.capacity()),
        (0, 1, 2)
    );
    assert_eq!(files.get(first_slot), Some(original_fd));
    assert_eq!(files.get(second_slot), Some(second.as_raw_fd()));
    files.grow(7)?;
    assert_eq!(files.capacity(), 7);
    files.grow(1)?;
    assert_eq!(files.capacity(), 7);
    assert!(files.grow(u32::MAX).is_err());
    assert_eq!(files.capacity(), 7);
    for (slot, expected) in [(first_slot, b"original"), (second_slot, b"second!!")] {
        let mut bytes = [0_u8; 8];
        let sqe = ring.sqe(100 + u64::from(slot.raw()));
        // SAFETY: Both stable slot indices remain registered. The writable
        // stack buffer stays alive and unaccessed until the read's final CQE.
        unsafe {
            *sqe = liburing::backend::opcode::Read::new(
                liburing::backend::types::Fd(slot.raw() as i32),
                bytes.as_mut_ptr(),
                8,
            )
            .offset(0)
            .build()
            .user_data((*sqe).user_data);
            (*sqe).flags = (1_u32 << 0) as u8;
        }
        ring.submit()?;
        assert_eq!(ring.completion()?.result, 8);
        assert_eq!(&bytes, expected);
        let update = b"updated!";
        let sqe = ring.sqe(200 + u64::from(slot.raw()));
        // SAFETY: The slot remains registered and update's immutable storage
        // remains alive until the write's own final completion below.
        unsafe {
            *sqe = liburing::backend::opcode::Write::new(
                liburing::backend::types::Fd(slot.raw() as i32),
                update.as_ptr(),
                8,
            )
            .offset(0)
            .build()
            .user_data((*sqe).user_data);
            (*sqe).flags = (1_u32 << 0) as u8;
        }
        ring.submit()?;
        assert_eq!(ring.completion()?.result, 8);
        let sqe = ring.sqe(300 + u64::from(slot.raw()));
        // SAFETY: The same registered slot and stack buffer remain valid until
        // this read's final CQE, after the preceding write completed.
        unsafe {
            *sqe = liburing::backend::opcode::Read::new(
                liburing::backend::types::Fd(slot.raw() as i32),
                bytes.as_mut_ptr(),
                8,
            )
            .offset(0)
            .build()
            .user_data((*sqe).user_data);
            (*sqe).flags = (1_u32 << 0) as u8;
        }
        ring.submit()?;
        assert_eq!(ring.completion()?.result, 8);
        assert_eq!(&bytes, update);
    }
    assert_eq!(files.remove(first_slot)?, original_fd);
    assert_eq!(files.insert(second.as_raw_fd())?, first_slot);
    files.unregister()?;
    Ok(())
}

#[test]
fn mixed_epoch_receives_both_rearm() -> Result<(), Box<dyn std::error::Error>> {
    let mut ring = KernelRing::new()?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.connect(receiver.local_addr()?)?;
    // SAFETY: The stable ring and socket outlive this exclusive group; early
    // failure retains storage, and successful teardown drains all operations.
    let mut group =
        ManuallyDrop::new(unsafe { BufferRing::new(ring.pointer(), 2, 8, BufferGroupId(11))? });
    let sqe = ring.sqe(51);
    // SAFETY: Socket and group remain live through the receive's final CQE.
    unsafe { net::prep_recv_multishot(sqe, receiver.as_raw_fd(), group.group_id(), 0) };
    ring.submit()?;
    let mut leases = Vec::new();
    for _ in 0..2 {
        sender.send(b"held")?;
        let cqe = ring.completion()?;
        assert_eq!((cqe.id, cqe.result), (51, 4));
        // SAFETY: Each distinct, unconsumed CQE transfers its selected buffer.
        leases.push(unsafe { group.lease_from_cqe(cqe.flags, cqe.result)? });
    }
    sender.send(b"trigger")?;
    let first = ring.completion()?;
    let sqe = ring.sqe(52);
    // SAFETY: The socket and exhausted group remain live through completion.
    unsafe { net::prep_recv_multishot(sqe, receiver.as_raw_fd(), group.group_id(), 0) };
    ring.submit()?;
    let second = ring.completion()?;
    for (cqe, id) in [(&first, 51), (&second, 52)] {
        assert_eq!((cqe.id, cqe.result), (id, -libc::ENOBUFS));
        assert_eq!(cqe.flags & backend::IORING_CQE_F_MORE, 0);
    }
    group.mark_depleted_recv(receiver.as_raw_fd(), 0, OperationId::from_raw(51))?;
    drop(leases);
    assert_eq!(group.returned_count(), 2);
    group.mark_depleted_recv(receiver.as_raw_fd(), 0, OperationId::from_raw(52))?;
    assert_eq!(receiver.recv(&mut [0; 8])?, 7);
    let mut staged = Vec::new();
    assert_eq!(
        group.rearm_depleted_recvs(|fd, flags, operation_id, buffer_group| {
            staged.push(operation_id.raw());
            let sqe = ring.sqe(operation_id.raw());
            // SAFETY: Both previous receives ended; socket and group remain live.
            unsafe { net::prep_recv_multishot(sqe, fd, buffer_group, flags) };
            Ok(())
        })?,
        2
    );
    assert_eq!(staged, [51, 52]);
    assert_eq!(
        group.rearm_depleted_recvs(|_, _, _, _| panic!("duplicate rearm"))?,
        0
    );
    ring.submit()?;
    for id in [51, 52] {
        let sqe = ring.sqe(id + 100);
        // SAFETY: Each ID names one live receive; group storage remains retained.
        unsafe { net::prep_cancel(sqe, OperationId::from_raw(id), 0) };
        ring.submit()?;
        let mut completions = [ring.completion()?, ring.completion()?];
        completions.sort_unstable_by_key(|cqe| cqe.id);
        assert_eq!(
            (completions[0].id, completions[0].result),
            (id, -libc::ECANCELED)
        );
        assert_eq!((completions[1].id, completions[1].result), (id + 100, 0));
        assert_eq!(completions[0].flags & backend::IORING_CQE_F_MORE, 0);
    }
    // SAFETY: Both targets delivered final CQEs, and every lease was returned.
    unsafe {
        group.unregister()?;
        ManuallyDrop::drop(&mut group);
    }
    Ok(())
}

#[test]
fn slab_checkout_uses_aligned_contiguous_bytes() -> Result<(), Box<dyn std::error::Error>> {
    for (len, stride) in [(128, 128), (65, 128)] {
        let mut ring = KernelRing::new()?;
        // SAFETY: This test owns registration and drops every handle before the stable ring.
        let mut pool = unsafe { FixedBufferPool::with_alignment(ring.pointer(), 3, len, 64)? };
        let mut handles = [pool.checkout()?, pool.checkout()?, pool.checkout()?];
        let base = handles[0].as_ptr() as usize;
        for (index, handle) in handles.iter_mut().enumerate() {
            assert_eq!(handle.as_ptr() as usize, base + index * stride);
            assert_eq!(handle.as_slice().len(), len);
            assert!(handle.as_slice().iter().all(|byte| *byte == 0));
            handle.as_mut_slice().fill(index as u8 + 1);
        }
        for (index, handle) in handles.iter().enumerate() {
            assert_eq!(handle.as_slice(), &[index as u8 + 1; 128][..len]);
        }
        drop(handles);
        pool.unregister()?;
    }
    Ok(())
}

#[test]
fn empty_segment_waits_for_final_selection() -> liburing::Result<()> {
    let mut ring = backend::IoUring::new(8)?;
    // SAFETY: This isolated group is never referenced by a kernel request.
    let buffers = unsafe { BufferRing::new_incremental(&mut ring, 1, 64, BufferGroupId(91))? };
    let selected = backend::IORING_CQE_F_BUFFER;
    // SAFETY: Simulate two ordered handoffs for the idle group. The empty
    // segments expose no memory and no kernel operation can select the buffer.
    let first = unsafe { buffers.lease_from_cqe(selected | (1 << 4), 0)? };
    assert!(first.is_empty());
    drop(first);
    assert_eq!(buffers.returned_count(), 0);
    // SAFETY: The final synthetic segment ends the same idle selection.
    drop(unsafe { buffers.lease_from_cqe(selected, 0)? });
    assert_eq!(buffers.returned_count(), 1);
    Ok(())
}
