use liburing::UringError;

#[test]
fn capability_and_topology_variants_format() {
    let kernel = UringError::UnsupportedKernelVersion {
        detected_major: 6,
        detected_minor: 15,
        required_major: 6,
        required_minor: 16,
    };
    assert_eq!(
        kernel.to_string(),
        "[proactor.kernel] Linux 6.15 is unsupported; requires >= 6.16"
    );
    assert_eq!(kernel, kernel);

    let cap = UringError::UnsupportedCapability("IORING_FEAT_SQE_MIXED");
    assert_eq!(
        cap.to_string(),
        "[proactor.capability] unsupported kernel capability: IORING_FEAT_SQE_MIXED"
    );

    let topo = UringError::InvalidTopology("SQ_REWIND requires NO_SQARRAY");
    assert_eq!(
        topo.to_string(),
        "[proactor.topology] invalid ring topology: SQ_REWIND requires NO_SQARRAY"
    );

    let futex = UringError::InvalidFutex("FUTEX2_NUMA requires 8-byte alignment");
    assert_eq!(
        futex.to_string(),
        "[proactor.futex] invalid futex2 operation: FUTEX2_NUMA requires 8-byte alignment"
    );
}

#[test]
fn cold_constructors_normalize_errno() {
    assert_eq!(
        UringError::cold_syscall("io_uring_register", -libc::EINVAL),
        UringError::Syscall {
            operation: "io_uring_register",
            errno: libc::EINVAL,
        }
    );
    assert_eq!(
        UringError::cold_syscall("io_uring_register", libc::EINVAL),
        UringError::Syscall {
            operation: "io_uring_register",
            errno: libc::EINVAL,
        }
    );
    assert_eq!(
        UringError::cold_ring_init(-libc::ENOMEM),
        UringError::RingInit(libc::ENOMEM)
    );
    assert_eq!(
        UringError::cold_ring_init(libc::ENOMEM),
        UringError::RingInit(libc::ENOMEM)
    );
    assert_eq!(
        UringError::cold_submit(-libc::EAGAIN),
        UringError::Submit(libc::EAGAIN)
    );
    assert_eq!(
        UringError::cold_submit(libc::EAGAIN),
        UringError::Submit(libc::EAGAIN)
    );
    assert_eq!(
        UringError::cold_wait(-libc::EINTR),
        UringError::Wait(libc::EINTR)
    );
    assert_eq!(
        UringError::cold_wait(libc::EINTR),
        UringError::Wait(libc::EINTR)
    );
    let io_err = std::io::Error::from_raw_os_error(libc::EPERM);
    assert_eq!(
        UringError::from(io_err),
        UringError::Syscall {
            operation: "io",
            errno: libc::EPERM,
        }
    );
    let custom_io_err = std::io::Error::other("synthetic");
    assert_eq!(
        UringError::from(custom_io_err),
        UringError::Syscall {
            operation: "io",
            errno: libc::EIO,
        }
    );
}
