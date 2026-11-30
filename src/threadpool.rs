//! Win32 threadpool timer and deferred-cleanup wrappers.
//!
//! Used by [`crate::timer`] (`ThreadpoolTimer`) and [`crate::winhttp`]
//! (`defer_cleanup`).  Work and timers run on the system-managed default
//! process threadpool, so no library-owned thread can survive a `FreeLibrary`
//! call.
//!
//! # DLL-unload safety
//!
//! * [`ThreadpoolTimer`] associates the current DLL with its callback
//!   environment (`SetThreadpoolCallbackLibrary` / `RaceDll`), keeping the
//!   module loaded until every started timer callback returns (even if the
//!   callback disassociates early).  `Drop` performs the full Win32 drain:
//!   1. `SetThreadpoolTimer(_, NULL, 0, 0)` -- stop scheduling new callbacks
//!   2. `WaitForThreadpoolTimerCallbacks(_, TRUE)` -- cancel + wait
//!   3. `CloseThreadpoolTimer(_)` -- release the object
//! * [`defer_cleanup`] acquires a counted `HMODULE` reference *before*
//!   `SubmitThreadpoolWork` so a host `FreeLibrary` between submission and
//!   callback start cannot unload the DLL or skip the queued work item, marks
//!   the callback with `CallbackMayRunLong`, and releases that reference on
//!   completion via `FreeLibraryWhenCallbackReturns` (or retains and pins the
//!   module if cleanup fails or panics).

use std::time::Duration;

use windows_sys::Win32::{
    Foundation::{ERROR_SHUTDOWN_IN_PROGRESS, FILETIME, GetLastError, HMODULE},
    System::{
        LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleHandleExW,
        },
        Threading::{
            CallbackMayRunLong, CloseThreadpoolTimer, CloseThreadpoolWork, CreateThreadpoolTimer,
            CreateThreadpoolWork, FreeLibraryWhenCallbackReturns, PTP_CALLBACK_INSTANCE, PTP_TIMER,
            PTP_TIMER_CALLBACK, PTP_WORK, PTP_WORK_CALLBACK, SetThreadpoolTimer,
            SubmitThreadpoolWork, TP_CALLBACK_ENVIRON_V3, TP_CALLBACK_PRIORITY_NORMAL,
            WaitForThreadpoolTimerCallbacks,
        },
    },
};

fn get_module_handle_from_address(module_address: *const u16, flags: u32) -> Result<HMODULE, u32> {
    let mut module: HMODULE = std::ptr::null_mut();
    let loaded = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | flags,
            module_address,
            &mut module,
        )
    };
    if loaded == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(module)
    }
}

fn callback_library_environment_for_address(
    module_address: *const u16,
) -> Result<TP_CALLBACK_ENVIRON_V3, u32> {
    // SAFETY: `TP_CALLBACK_ENVIRON_V3` is a plain C struct whose zeroed state
    // matches `InitializeThreadpoolEnvironment` once `Version`,
    // `CallbackPriority`, and `Size` are set (`Default` was not implemented in
    // `windows-sys` 0.59).
    let mut environment: TP_CALLBACK_ENVIRON_V3 = unsafe { core::mem::zeroed() };
    environment.Version = 3;
    environment.CallbackPriority = TP_CALLBACK_PRIORITY_NORMAL;
    environment.Size = crate::abi::dword_size_of::<TP_CALLBACK_ENVIRON_V3>();
    // Equivalent to `SetThreadpoolCallbackLibrary` (a `WinBase.h` inline not
    // emitted by `windows-sys`), using `UNCHANGED_REFCOUNT` to pass this DLL's
    // `HMODULE` (like `DllMain`'s `hinstDLL`) without leaking a counted handle.
    environment.RaceDll = get_module_handle_from_address(
        module_address,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    )?;
    Ok(environment)
}

fn pin_module_at_address(module_address: *const u16) -> Result<(), u32> {
    get_module_handle_from_address(module_address, GET_MODULE_HANDLE_EX_FLAG_PIN).map(drop)
}

/// Pin the target module if deferred cleanup fails or panics, so late
/// callbacks cannot return into unmapped code.
fn pin_module_on_cleanup_failure(
    module_address: *const u16,
    _reason: &'static str,
    _error: Option<u32>,
) {
    let pin_result = pin_module_at_address(module_address);
    // Contain any panic from a custom `tracing::Subscriber` so this helper is
    // safe to call inside `extern "system"` callbacks.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match pin_result {
        Ok(()) => {
            warn!(
                reason = _reason,
                win32_error = ?_error,
                "deferred cleanup failed; module pinned for process lifetime"
            );
        }
        Err(_pin_error) => {
            warn!(
                reason = _reason,
                win32_error = ?_error,
                module_pin_error = _pin_error,
                "deferred cleanup failed and pinning the module also failed"
            );
        }
    }));
}

struct DeferredCleanup<F> {
    cleanup: F,
    module: HMODULE,
    module_address: *const u16,
    #[cfg(test)]
    failure_handled: Option<std::sync::mpsc::Sender<()>>,
}

unsafe extern "system" fn deferred_cleanup_callback<F>(
    instance: PTP_CALLBACK_INSTANCE,
    context: *mut core::ffi::c_void,
    work: PTP_WORK,
) where
    F: FnOnce() -> Result<(), u32> + Send + 'static,
{
    let deferred = unsafe { Box::from_raw(context.cast::<DeferredCleanup<F>>()) };
    let DeferredCleanup {
        cleanup,
        module,
        module_address,
        #[cfg(test)]
        failure_handled,
    } = *deferred;

    if instance != 0 {
        unsafe { CallbackMayRunLong(instance) };
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup));

    unsafe { CloseThreadpoolWork(work) };

    match result {
        Ok(Ok(())) => {
            if instance != 0 {
                // Release the counted `HMODULE` acquired before
                // `SubmitThreadpoolWork` once this callback returns.
                unsafe { FreeLibraryWhenCallbackReturns(instance, module) };
            }
        }
        Ok(Err(error)) => {
            // Retain `module`'s counted reference permanently (even if `PIN`
            // fails) so late native callbacks cannot execute unmapped code.
            pin_module_on_cleanup_failure(
                module_address,
                "cleanup callback returned an error",
                Some(error),
            );
            #[cfg(test)]
            if let Some(tx) = failure_handled {
                let _ = tx.send(());
            }
        }
        Err(panic_payload) => {
            pin_module_on_cleanup_failure(module_address, "cleanup callback panicked", None);
            // Dropping an arbitrary panic payload can itself panic; contain it
            // before returning across `extern "system"`.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                drop(panic_payload);
            }));
            #[cfg(test)]
            if let Some(tx) = failure_handled {
                let _ = tx.send(());
            }
        }
    }
}

fn defer_cleanup_for_address_inner<F>(
    module_address: *const u16,
    cleanup: F,
    #[cfg(test)] failure_handled: Option<std::sync::mpsc::Sender<()>>,
) -> Result<(), (u32, F)>
where
    F: FnOnce() -> Result<(), u32> + Send + 'static,
{
    if crate::abi::process_shutdown_in_progress() {
        return Err((ERROR_SHUTDOWN_IN_PROGRESS, cleanup));
    }

    // Acquire a counted reference synchronously before queuing work so a host
    // `FreeLibrary` between `SubmitThreadpoolWork` and worker start cannot
    // unload the module or cancel the unstarted work item.
    let module = match get_module_handle_from_address(module_address, 0) {
        Ok(module) => module,
        Err(error) => {
            pin_module_on_cleanup_failure(
                module_address,
                "retaining module for deferred cleanup failed",
                Some(error),
            );
            return Err((error, cleanup));
        }
    };
    let callback: PTP_WORK_CALLBACK = Some(deferred_cleanup_callback::<F>);
    let context = Box::into_raw(Box::new(DeferredCleanup {
        cleanup,
        module,
        module_address,
        #[cfg(test)]
        failure_handled,
    }));
    let work = unsafe {
        CreateThreadpoolWork(callback, context.cast::<core::ffi::c_void>(), std::ptr::null())
    };
    if work == 0 as PTP_WORK {
        let error = unsafe { GetLastError() };
        let deferred = unsafe { Box::from_raw(context) };
        let DeferredCleanup { cleanup, .. } = *deferred;
        // Intentionally do not call `FreeLibrary(module)`: the caller will
        // leak undrained native handles, so keep our counted reference in
        // addition to attempting `GET_MODULE_HANDLE_EX_FLAG_PIN`.
        pin_module_on_cleanup_failure(
            module_address,
            "threadpool work creation failed",
            Some(error),
        );
        return Err((error, cleanup));
    }

    unsafe { SubmitThreadpoolWork(work) };
    Ok(())
}

fn defer_cleanup_for_address<F>(module_address: *const u16, cleanup: F) -> Result<(), (u32, F)>
where
    F: FnOnce() -> Result<(), u32> + Send + 'static,
{
    defer_cleanup_for_address_inner(
        module_address,
        cleanup,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
fn defer_cleanup_for_address_with_failure_ack<F>(
    module_address: *const u16,
    cleanup: F,
    failure_handled: std::sync::mpsc::Sender<()>,
) -> Result<(), (u32, F)>
where
    F: FnOnce() -> Result<(), u32> + Send + 'static,
{
    defer_cleanup_for_address_inner(module_address, cleanup, Some(failure_handled))
}

/// Run blocking cleanup on a module-retained Windows threadpool work item.
///
/// Holds a counted reference to the current module until the cleanup callback
/// finishes and releases it via `FreeLibraryWhenCallbackReturns`. On
/// submission failure, retains and pins the module and returns both the Win32
/// error and the unexecuted closure so the caller can leak undrained handles.
pub(crate) fn defer_cleanup<F>(cleanup: F) -> Result<(), (u32, F)>
where
    F: FnOnce() -> Result<(), u32> + Send + 'static,
{
    defer_cleanup_for_address(get_module_handle_from_address as *const () as *const u16, cleanup)
}

/// Owned Win32 threadpool timer.
///
/// Constructed only via [`ThreadpoolTimer::new`]; closed (after drain)
/// only via `Drop`.  Not `Clone`/`Copy`, so any `&ThreadpoolTimer` is
/// proof of a live, unique handle and double-close is structurally
/// impossible.
pub(crate) struct ThreadpoolTimer {
    handle: PTP_TIMER,
}

// SAFETY: `PTP_TIMER` is an opaque OS handle; Win32 documents
// `SetThreadpoolTimer`, `WaitForThreadpoolTimerCallbacks`, and
// `CloseThreadpoolTimer` as callable from any thread on the same
// handle.  No interior mutability is exposed at the Rust level.
unsafe impl Send for ThreadpoolTimer {}
unsafe impl Sync for ThreadpoolTimer {}

impl ThreadpoolTimer {
    /// `CreateThreadpoolTimer` -- allocate a timer on the default pool.
    /// Returns `None` on allocation failure; callers should treat that
    /// as "timer disabled" (see [`crate::timer::Delay`]).
    ///
    /// # Safety
    ///
    /// `callback` must be a valid `PTP_TIMER_CALLBACK`. `context` must stay
    /// valid until any started callback has either disassociated or returned.
    /// If the callback calls `DisassociateCurrentThreadFromCallback`, it must
    /// clone any state it still needs beforehand.
    pub(crate) unsafe fn new(
        callback: PTP_TIMER_CALLBACK,
        context: *mut core::ffi::c_void,
    ) -> Option<Self> {
        // SAFETY: caller upholds `callback` / `context` validity, and
        // `get_module_handle_from_address` points inside this module.
        unsafe {
            Self::new_for_address(
                get_module_handle_from_address as *const () as *const u16,
                callback,
                context,
            )
        }
    }

    unsafe fn new_for_address(
        module_address: *const u16,
        callback: PTP_TIMER_CALLBACK,
        context: *mut core::ffi::c_void,
    ) -> Option<Self> {
        if crate::abi::process_shutdown_in_progress() {
            return None;
        }
        let environment = match callback_library_environment_for_address(module_address) {
            Ok(environment) => environment,
            Err(_error) => {
                warn!(win32_error = _error, "failed to create timer callback-library environment");
                return None;
            }
        };
        // SAFETY: caller upholds `callback` / `context` validity.
        let h = unsafe { CreateThreadpoolTimer(callback, context, &environment) };
        if h == 0 as PTP_TIMER {
            None
        } else {
            Some(Self { handle: h })
        }
    }

    /// `SetThreadpoolTimer` -- arm (`Some(due)`) or stop (`None`) the timer.
    ///
    /// `due` is interpreted as a delay from now, with 100-ns resolution.
    /// `Some(Duration::ZERO)` fires the callback immediately.
    /// Durations beyond `i64::MAX` ticks (~29,247 years) saturate.
    pub(crate) fn set_relative(&self, due: Option<Duration>) {
        match due {
            Some(d) => {
                // 100-ns ticks; saturate at i64::MAX (~29,247 years).
                let ticks = i64::try_from(d.as_nanos() / 100).unwrap_or(i64::MAX);
                // SetThreadpoolTimer reads a negative FILETIME as relative time.
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "ticks is in [0, i64::MAX] (saturated above), so -ticks cannot overflow"
                )]
                let neg = -ticks;
                let [b0, b1, b2, b3, b4, b5, b6, b7] = neg.to_le_bytes();
                let ft = FILETIME {
                    dwLowDateTime: u32::from_le_bytes([b0, b1, b2, b3]),
                    dwHighDateTime: u32::from_le_bytes([b4, b5, b6, b7]),
                };
                // SAFETY: `self.handle` is live (closed only in `Drop`).
                unsafe { SetThreadpoolTimer(self.handle, &ft, 0, 0) };
            }
            None => {
                // SAFETY: `self.handle` is live; null `pftDueTime`
                // stops further callbacks being queued.
                unsafe { SetThreadpoolTimer(self.handle, std::ptr::null(), 0, 0) };
            }
        }
    }
}

impl Drop for ThreadpoolTimer {
    fn drop(&mut self) {
        if crate::abi::process_shutdown_in_progress() {
            return;
        }
        // Stop scheduling new callbacks and wait for any started callback to
        // return (or disassociate after cloning its state).
        self.set_relative(None);
        // SAFETY: `self.handle` is owned exclusively and disarmed above.
        // The callback-library environment keeps this module loaded until any
        // disassociated callback finishes returning.
        unsafe {
            WaitForThreadpoolTimerCallbacks(self.handle, 1);
            CloseThreadpoolTimer(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{callback::CallbackContext, util::lock_or_clear};
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::Instant,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_HANDLE, FreeLibrary},
        System::{
            LibraryLoader::{GetModuleHandleW, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Threading::DisassociateCurrentThreadFromCallback,
        },
    };

    static DLL_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn load_fresh_system_dll() -> (Vec<u16>, HMODULE) {
        for candidate in [
            "cabinet.dll",
            "xmllite.dll",
            "hid.dll",
            "ktmw32.dll",
            "credui.dll",
            "oledlg.dll",
            "msimg32.dll",
            "sensapi.dll",
            "winspool.drv",
        ] {
            let name = wide_nul(candidate);
            if unsafe { GetModuleHandleW(name.as_ptr()) }.is_null() {
                let dll = unsafe {
                    LoadLibraryExW(
                        name.as_ptr(),
                        std::ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                };
                if !dll.is_null() {
                    return (name, dll);
                }
            }
        }
        panic!("expected at least one unloaded system32 test DLL candidate");
    }

    fn wait_for_module_unload(name: &[u16]) {
        let start = Instant::now();
        while !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null() {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "module remained loaded after threadpool callback returned"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn defer_cleanup_retains_module_across_free_library_and_releases_on_return() {
        let _serial = lock_or_clear(&DLL_TEST_LOCK);

        // Phase 1: `FreeLibrary` called immediately after submission (before
        // waiting for the worker to start), exercising the submit-to-start
        // window as well as callback return.
        {
            let (name, dll) = load_fresh_system_dll();
            let dll_addr = dll as usize;
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();

            defer_cleanup_for_address(dll as *const u16, move || {
                entered_tx.send(()).expect("entered receiver alive");
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release signal");
                Ok(())
            })
            .map_err(|(err, _)| err)
            .expect("defer_cleanup_for_address should succeed");

            // Drop the caller's `LoadLibraryExW` reference immediately, racing
            // worker startup.
            assert_ne!(unsafe { FreeLibrary(dll) }, 0, "FreeLibrary should succeed");

            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("queued cleanup work must not be skipped when caller unloads DLL");
            assert_eq!(
                get_module_handle_from_address(
                    dll_addr as *const u16,
                    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                ),
                Ok(dll_addr as HMODULE),
                "module must remain mapped while cleanup callback is running"
            );

            release_tx.send(()).expect("worker waiting on release");
            wait_for_module_unload(&name);
        }

        // Phase 2: `FreeLibrary` called while callback is actively blocked,
        // verifying the module stays mapped until return and then unloads.
        {
            let (name, dll) = load_fresh_system_dll();
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();

            defer_cleanup_for_address(dll as *const u16, move || {
                entered_tx.send(()).expect("entered receiver alive");
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release signal");
                Ok(())
            })
            .map_err(|(err, _)| err)
            .expect("defer_cleanup_for_address should succeed");

            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("cleanup callback should start");
            assert_ne!(unsafe { FreeLibrary(dll) }, 0, "FreeLibrary should succeed");
            assert_eq!(
                unsafe { GetModuleHandleW(name.as_ptr()) },
                dll,
                "module must stay loaded until callback returns"
            );

            release_tx.send(()).expect("worker waiting on release");
            wait_for_module_unload(&name);
        }
    }

    #[test]
    fn defer_cleanup_retains_and_pins_module_on_failure() {
        struct PanickingDropPayload;
        impl Drop for PanickingDropPayload {
            fn drop(&mut self) {
                panic!("panic while dropping panic payload");
            }
        }

        let _serial = lock_or_clear(&DLL_TEST_LOCK);

        // 1. Synchronous invalid-address failure returns the unexecuted closure.
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let ran_clone = std::sync::Arc::clone(&ran);
        let err = defer_cleanup_for_address(std::ptr::dangling::<u16>(), move || {
            ran_clone.store(true, Ordering::Relaxed);
            Ok(())
        });
        assert!(err.is_err(), "invalid module address must fail synchronously");
        assert!(!ran.load(Ordering::Relaxed), "closure must not run when submission fails");

        // 2. Cleanup returning `Err(...)` or panicking (even with a
        //    panic-on-drop payload) contains unwinding across `extern "system"`
        //    and permanently pins the DLL.
        let assert_failure_pins_module = |label: &str, fail: fn() -> Result<(), u32>| {
            let (name, dll) = load_fresh_system_dll();
            let (failure_handled_tx, failure_handled_rx) = mpsc::channel();

            defer_cleanup_for_address_with_failure_ack(dll as *const u16, fail, failure_handled_tx)
                .map_err(|(err, _)| err)
                .expect("defer_cleanup_for_address_with_failure_ack should succeed");

            assert_ne!(unsafe { FreeLibrary(dll) }, 0, "{label}: caller FreeLibrary");
            failure_handled_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("{label}: cleanup callback should finish pinning"));

            assert_eq!(unsafe { GetModuleHandleW(name.as_ptr()) }, dll, "{label}: retained");
            // Exhaust both `defer_cleanup`'s retained +1 reference and an extra
            // `FreeLibrary` call so only `GET_MODULE_HANDLE_EX_FLAG_PIN` can
            // keep `dll` mapped.
            assert_ne!(unsafe { FreeLibrary(dll) }, 0, "{label}: pinned FreeLibrary");
            assert_ne!(unsafe { FreeLibrary(dll) }, 0, "{label}: extra pinned FreeLibrary");
            assert_eq!(
                unsafe { GetModuleHandleW(name.as_ptr()) },
                dll,
                "{label}: GET_MODULE_HANDLE_EX_FLAG_PIN must keep module loaded"
            );
        };

        assert_failure_pins_module("cleanup error", || Err(ERROR_INVALID_HANDLE));
        assert_failure_pins_module("cleanup panic", || std::panic::panic_any(PanickingDropPayload));
    }

    #[test]
    fn threadpool_timer_retains_module_across_disassociated_callback_and_releases_on_return() {
        struct HeldTimer {
            disassociated: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        unsafe extern "system" fn held_timer_callback(
            instance: PTP_CALLBACK_INSTANCE,
            context: *mut core::ffi::c_void,
            _timer: PTP_TIMER,
        ) {
            if context.is_null() {
                return;
            }
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let held =
                    unsafe { CallbackContext::<HeldTimer>::clone_arc_from_raw(context as usize) };
                if instance != 0 {
                    unsafe { DisassociateCurrentThreadFromCallback(instance) };
                }
                let _ = held.disassociated.send(());
                let _ = lock_or_clear(&held.release).recv_timeout(Duration::from_secs(5));
            }));
        }

        let _serial = lock_or_clear(&DLL_TEST_LOCK);
        let (name, dll) = load_fresh_system_dll();
        let (disassociated_tx, disassociated_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let held = std::sync::Arc::new(HeldTimer {
            disassociated: disassociated_tx,
            release: Mutex::new(release_rx),
        });
        let ctx = CallbackContext::new(&held);

        let timer = unsafe {
            ThreadpoolTimer::new_for_address(
                dll as *const u16,
                Some(held_timer_callback),
                ctx.as_raw() as *mut core::ffi::c_void,
            )
        }
        .expect("ThreadpoolTimer::new_for_address should succeed");
        timer.set_relative(Some(Duration::from_millis(1)));

        disassociated_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("timer callback should fire and disassociate");

        // Dropping `timer` must return promptly even though `held_timer_callback`
        // is still blocked on `release_rx`.
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let drop_worker = std::thread::spawn(move || {
            drop(timer);
            drop(ctx);
            let _ = dropped_tx.send(());
        });
        dropped_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ThreadpoolTimer::drop must not block on a disassociated callback");
        drop_worker.join().expect("drop worker should succeed");

        // Drop the caller's `LoadLibraryExW` reference while the disassociated
        // callback is still executing.
        assert_ne!(unsafe { FreeLibrary(dll) }, 0, "FreeLibrary should succeed");
        assert_eq!(
            unsafe { GetModuleHandleW(name.as_ptr()) },
            dll,
            "SetThreadpoolCallbackLibrary must keep module mapped until disassociated callback returns"
        );

        release_tx
            .send(())
            .expect("disassociated callback should still be waiting");
        wait_for_module_unload(&name);
    }
}
