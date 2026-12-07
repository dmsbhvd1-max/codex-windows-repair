//! Inactive M1 test-only hook. Include at crate root behind cfg(all(test, windows)).
#[path = "m1_observe.rs"]
mod observe;
use std::{cell::RefCell, io};
use windows_sys::Win32::Foundation::HANDLE;
pub(crate) use observe::{JobObservation, SettlementObservation};
type Slots = [Option<io::Result<JobObservation>>; 3];
thread_local! {
    static ACTIVE: RefCell<Option<Slots>> = const { RefCell::new(None) };
    static ROOT_ID: RefCell<Option<u32>> = const { RefCell::new(None) };
    static SETTLEMENT: RefCell<Option<SettlementObservation>> = const { RefCell::new(None) };
}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        ACTIVE.with(|s| { *s.borrow_mut() = None; });
        ROOT_ID.with(|s| { *s.borrow_mut() = None; });
        SETTLEMENT.with(|s| { *s.borrow_mut() = None; });
    }
}
pub(crate) fn with_observation<T>(f: impl FnOnce() -> T) -> (T, Slots, Option<SettlementObservation>) {
    ACTIVE.with(|s| {
        let mut slot = s.borrow_mut();
        assert!(slot.is_none(), "nested M1 observation");
        *slot = Some(std::array::from_fn(|_| None));
    });
    let _reset = Reset;
    ROOT_ID.with(|s| { *s.borrow_mut() = None; });
    SETTLEMENT.with(|s| { *s.borrow_mut() = None; });
    let value = f();
    let slots = ACTIVE.with(|s| s.borrow_mut().take().expect("M1 slots"));
    let settlement = SETTLEMENT.with(|s| s.borrow_mut().take());
    (value, slots, settlement)
}
// Existing three snapshots stay at their original held-handle anchors. Only the
// final test-only hook adds a bounded natural-settlement observation, still
// borrowing the same live Job, after the immediate member handle was closed.
pub(crate) unsafe fn sample(index: usize, job: HANDLE, root: Option<HANDLE>) {
    let _ = ACTIVE.try_with(|s| {
        if let Ok(mut slot) = s.try_borrow_mut() {
            if let Some(place) = slot.as_mut().and_then(|x| x.get_mut(index)) {
                if place.is_none() {
                    if index == 0 {
                        let id = root.and_then(|handle| unsafe { observe::process_id(handle) });
                        ROOT_ID.with(|s| { *s.borrow_mut() = id; });
                    }
                    let known_root_id = ROOT_ID.with(|s| *s.borrow());
                    *place = Some(unsafe { observe::observe_held_job(job, root, known_root_id) });
                    if index == 2 {
                        if let Some(Ok(immediate)) = place.as_ref() {
                            let closed = immediate.members.as_ref().is_some_and(|m|
                                m.query_ok && m.complete && m.root_id_known
                                && m.other_observation.as_ref().is_none_or(|p| p.close_ok == Some(true)));
                            if closed {
                                let later = unsafe { observe::observe_settlement(job, known_root_id, immediate.total_processes) };
                                SETTLEMENT.with(|s| { *s.borrow_mut() = Some(later); });
                            }
                        }
                    }
                }
            }
        }
    });
}
pub(crate) fn host_private_commit() -> io::Result<usize> {
    observe::host_private_commit()
}
