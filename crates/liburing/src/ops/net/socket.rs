//! Socket creation, addressing and acceptance.
use std::os::fd::RawFd;

use uarch::prelude::hot_inline;

use crate::{
    backend::{RawSqe, sys::sqe::*},
    ops::{init_sqe, set_target_index},
};

/// Prepares a connection to the `addrlen`-byte socket address.
/// # Errors
/// Preparation reports no errors; the operation result is returned in its CQE.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must point to one initialized, exclusively owned, writable SQE that
/// has not been published. `addr` must describe a valid address of `addrlen` bytes and remain
/// readable until the target final CQE.
#[hot_inline]
pub unsafe fn prep_connect(
    sqe: *mut RawSqe,
    fd: RawFd,
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) {
    // SAFETY: The caller owns initialized SQE storage and retains all referenced
    // descriptors and DMA operands through the target final completion.
    unsafe {
        init_sqe(sqe, IORING_OP_CONNECT, fd);
        (*sqe).addr = addr as u64;
        (*sqe).off = u64::from(addrlen);
    }
}

/// Prepares one accept with optional peer-address output and accept flags.
/// # Errors
/// Preparation reports no errors; the operation result is returned in its CQE.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must point to one initialized, exclusively owned, writable SQE that
/// has not been published. `addr` and `addrlen` must either both be null or describe exclusive
/// writable peer-address output that remains alive until the final CQE.
#[hot_inline]
pub unsafe fn prep_accept(
    sqe: *mut RawSqe,
    fd: RawFd,
    addr: *mut libc::sockaddr,
    addrlen: *mut libc::socklen_t,
    flags: i32,
) {
    // SAFETY: The caller owns initialized SQE storage and retains all referenced
    // descriptors and DMA operands through the target final completion.
    unsafe {
        init_sqe(sqe, IORING_OP_ACCEPT, fd);
        (*sqe).addr = addr as u64;
        (*sqe).off = addrlen as u64;
        (*sqe).operation_flags = flags as u32;
    }
}

/// Prepares repeated accepts with optional peer-address output.
/// # Errors
/// Preparation reports no errors; the operation result is returned in its CQE.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must point to one initialized, exclusively owned, writable SQE that
/// has not been published. `addr` and `addrlen` must both be null or remain exclusively writable
/// until the multishot final CQE; shared output may be overwritten by later
/// accepts. Every nonnegative completion descriptor must be owned or closed.
#[hot_inline]
pub unsafe fn prep_multishot_accept(
    sqe: *mut RawSqe,
    fd: RawFd,
    addr: *mut libc::sockaddr,
    addrlen: *mut libc::socklen_t,
    flags: i32,
) {
    // SAFETY: The caller owns initialized SQE storage and retains all referenced
    // descriptors and DMA operands through the target final completion.
    unsafe {
        init_sqe(sqe, IORING_OP_ACCEPT, fd);
        (*sqe).addr = addr as u64;
        (*sqe).off = addrlen as u64;
        (*sqe).operation_flags = flags as u32;
        (*sqe).ioprio |= 1;
    }
}

/// Prepares SOCKET without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// Pointer operands must cover valid readable or exclusively writable storage of the supplied
/// sizes. If submitted, retain every referenced descriptor, pointer target and registered resource
/// through final kernel use.
#[hot_inline]
pub unsafe fn prep_socket(sqe: *mut RawSqe, domain: i32, kind: i32, protocol: i32, flags: u32) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        init_sqe(sqe, IORING_OP_SOCKET, domain);
        (*sqe).off = kind as u32 as u64;
        (*sqe).len = protocol as u32;
        (*sqe).operation_flags = flags;
    }
}

/// Prepares BIND without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// Pointer operands must cover valid readable or exclusively writable storage of the supplied
/// sizes. If submitted, retain every referenced descriptor, pointer target and registered resource
/// through final kernel use.
#[hot_inline]
pub unsafe fn prep_bind(
    sqe: *mut RawSqe,
    fd: RawFd,
    addr: *const libc::sockaddr,
    len: libc::socklen_t,
) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        init_sqe(sqe, IORING_OP_BIND, fd);
        (*sqe).addr = addr as u64;
        (*sqe).off = len as u64;
    }
}

/// Prepares LISTEN without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// Pointer operands must cover valid readable or exclusively writable storage of the supplied
/// sizes. If submitted, retain every referenced descriptor, pointer target and registered resource
/// through final kernel use.
#[hot_inline]
pub unsafe fn prep_listen(sqe: *mut RawSqe, fd: RawFd, backlog: i32) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        init_sqe(sqe, IORING_OP_LISTEN, fd);
        (*sqe).len = backlog as u32;
    }
}

/// Prepares SOCKET without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// If submitted, retain socket/address outputs and fixed-file table; u32::MAX requests kernel slot
/// allocation.
#[hot_inline]
pub unsafe fn prep_socket_direct(
    sqe: *mut RawSqe,
    domain: i32,
    kind: i32,
    protocol: i32,
    flags: u32,
    index: u32,
) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        prep_socket(sqe, domain, kind, protocol, flags);
        set_target_index(sqe, index);
    }
}

/// Prepares ACCEPT without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// If submitted, retain socket/address outputs and fixed-file table; u32::MAX requests kernel slot
/// allocation.
#[hot_inline]
pub unsafe fn prep_accept_direct(
    sqe: *mut RawSqe,
    fd: RawFd,
    addr: *mut libc::sockaddr,
    len: *mut libc::socklen_t,
    flags: i32,
    index: u32,
) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        prep_accept(sqe, fd, addr, len, flags);
        set_target_index(sqe, index);
    }
}

/// Prepares ACCEPT without publishing the SQE.
/// # Errors
/// Preparation is infallible; validation and results arrive in CQEs.
/// # Panics
/// Does not panic.
/// # Safety
/// `sqe` must name exclusive, initialized, unpublished RawSqe storage.
/// If submitted, retain the socket and fixed-file table through the final CQE; account for every
/// allocated direct slot.
#[hot_inline]
pub unsafe fn prep_multishot_accept_direct(sqe: *mut RawSqe, fd: RawFd, flags: i32) {
    // SAFETY: Caller guarantees initialized exclusive SQE storage and operand lifetimes.
    unsafe {
        prep_multishot_accept(sqe, fd, core::ptr::null_mut(), core::ptr::null_mut(), flags);
        set_target_index(sqe, IORING_FILE_INDEX_ALLOC);
    }
}
