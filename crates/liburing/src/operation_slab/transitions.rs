use super::*;
#[hot_inline]
pub(super) fn begin_cancel(phase: OperationPhase) -> core::result::Result<OperationPhase, ()> {
    let raw = phase as u8;
    // Cancellation from `InFlight` is the common transition. The other phases
    // stay on the cold side of this branch so the straight line only stores
    // `Canceling`.
    if raw != OperationPhase::InFlight as u8 {
        cold_path();
        if raw == OperationPhase::InFlightNotifSeen as u8 {
            return Ok(OperationPhase::CancelingNotifSeen);
        }
        if raw == OperationPhase::Completed as u8 {
            return Err(());
        }
        return Ok(phase);
    }
    Ok(OperationPhase::Canceling)
}

#[hot_inline]
pub(super) fn apply_cqe(
    kind: OperationKind,
    phase: OperationPhase,
    flags: u32,
) -> core::result::Result<OperationPhase, ()> {
    let raw = phase as u8;
    if raw == OperationPhase::Completed as u8 {
        return Err(());
    }
    let more = crate::backend::cqueue::more(flags);
    let notification = crate::backend::cqueue::notif(flags);
    if kind as u8 != OperationKind::ZeroCopy as u8 {
        if notification {
            return Err(());
        }
        return Ok(if more {
            phase
        } else {
            OperationPhase::Completed
        });
    }
    if notification {
        zero_copy_notification(raw, more)
    } else {
        zero_copy_main(raw, more)
    }
}

/// Zero-copy main CQE. `MORE` on `InFlight` or `Canceling` waits for the notification
/// and drops a pending cancel; a notification already observed completes the slot.
#[hot_inline]
fn zero_copy_main(raw: u8, more: bool) -> core::result::Result<OperationPhase, ()> {
    if raw == OperationPhase::InFlight as u8 || raw == OperationPhase::Canceling as u8 {
        return Ok(if more {
            OperationPhase::AwaitingZeroCopyNotif
        } else {
            OperationPhase::Completed
        });
    }
    if raw == OperationPhase::AwaitingZeroCopyNotif as u8 {
        return Err(());
    }
    Ok(OperationPhase::Completed)
}

/// Zero-copy notification CQE. The steady state is `AwaitingZeroCopyNotif` with `MORE` clear.
#[hot_inline]
fn zero_copy_notification(raw: u8, more: bool) -> core::result::Result<OperationPhase, ()> {
    if raw == OperationPhase::AwaitingZeroCopyNotif as u8 {
        if more {
            return Err(());
        }
        return Ok(OperationPhase::Completed);
    }
    if more
        || raw == OperationPhase::InFlightNotifSeen as u8
        || raw == OperationPhase::CancelingNotifSeen as u8
    {
        return Err(());
    }
    Ok(if raw == OperationPhase::Canceling as u8 {
        OperationPhase::CancelingNotifSeen
    } else {
        OperationPhase::InFlightNotifSeen
    })
}
