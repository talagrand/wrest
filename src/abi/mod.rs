//! Thin safe wrappers around Win32 / WinHTTP / ICU FFI calls.
//!
//! Every raw `windows_sys` call used by wrest lives in this module tree.
//! The rest of the crate never touches `unsafe` Win32 FFI directly -- it
//! calls these helpers instead.  Each wrapper:
//!
//! * returns `Result<T, Error>` so callers decide how to handle failures,
//! * performs any `&str` to null-terminated wide string conversions, and
//! * hides pointer arithmetic and `std::mem::size_of` boilerplate.
//!
//! The module is split into:
//!
//! * [`winhttp`] -- WinHTTP session, request, query, and I/O wrappers
//! * [`encoding`] -- `MultiByteToWideChar` (NLS) and ICU charset decoding
//! * [`idna`] -- UTS #46 domain processing through Windows system ICU

mod encoding;
mod idna;
mod winhttp;

// Re-export everything so callers use `crate::abi::winhttp_open_session` etc.
pub(crate) use encoding::*;
pub(crate) use idna::*;
pub(crate) use winhttp::*;

use crate::Error;
use std::ffi::CStr;
use windows_sys::Win32::{
    Foundation::{FreeLibrary, GetLastError, HMODULE},
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};

// ---------------------------------------------------------------------------
// Low-level result helpers
// ---------------------------------------------------------------------------

/// Build an [`Error`] from the calling thread's last Win32 error.
fn last_win32_error() -> Error {
    let code = unsafe { GetLastError() };
    Error::from_win32(code)
}

/// Map a Win32 `BOOL` (`i32`) return value to `Result`.
fn check_win32_bool(result: i32) -> Result<(), Error> {
    if result != 0 {
        Ok(())
    } else {
        Err(last_win32_error())
    }
}

/// Returns `true` once `ExitProcess` has begun loader teardown
/// (`RtlDllShutdownInProgress`).
///
/// At this point other threads (including OS threadpool and WinHTTP workers)
/// have already been terminated and the OS reclaims all process handles.
pub(crate) fn process_shutdown_in_progress() -> bool {
    windows_link::link!("ntdll.dll" "system" fn RtlDllShutdownInProgress() -> u8);
    unsafe { RtlDllShutdownInProgress() != 0 }
}

/// Resolve a NUL-terminated export as its exact function-pointer type.
///
/// # Safety
///
/// `T` must be the ABI-compatible function-pointer type for `name`, and
/// `module` must remain loaded while the returned pointer can be called.
unsafe fn get_proc_address<T>(module: HMODULE, name: &CStr) -> Option<T> {
    let address = unsafe { GetProcAddress(module, name.as_ptr().cast()) }?;
    assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of_val(&address),
        "function pointers must have the same size"
    );
    Some(unsafe { std::mem::transmute_copy(&address) })
}

/// Load system ICU and resolve a complete export table.
///
/// The module remains loaded when `resolve` succeeds so returned function
/// pointers stay valid. It is released when any required export is absent.
fn load_icu_exports<T>(resolve: impl FnOnce(HMODULE) -> Option<T>) -> Option<T> {
    const ICU_DLL: [u16; 8] = [
        b'i' as u16,
        b'c' as u16,
        b'u' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];

    let module = unsafe {
        LoadLibraryExW(ICU_DLL.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
    };
    if module.is_null() {
        return None;
    }

    let module = scopeguard::guard(module, |module| unsafe {
        FreeLibrary(module);
    });
    let exports = resolve(*module)?;
    // Keep ICU loaded for the process lifetime so the function table stays valid.
    let _ = scopeguard::ScopeGuard::into_inner(module);
    Some(exports)
}

// ---------------------------------------------------------------------------
// Wide-string helpers
// ---------------------------------------------------------------------------

/// Encode a Rust `&str` as a null-terminated UTF-16 wide string.
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// Size helpers
// ---------------------------------------------------------------------------

/// `size_of::<T>()` cast to `u32` (DWORD) for Win32 APIs.
#[expect(
    clippy::cast_possible_truncation,
    reason = "compile-time assert above bounds size_of::<T>() to u32::MAX"
)]
pub(crate) const fn dword_size_of<T>() -> u32 {
    const {
        assert!(std::mem::size_of::<T>() <= u32::MAX as usize, "size_of::<T>() exceeds u32::MAX");
    };
    std::mem::size_of::<T>() as u32
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_wide_table() {
        let cases: &[(&str, &[u16], &str)] = &[
            ("", &[0], "empty"),
            ("abc", &[b'a' as u16, b'b' as u16, b'c' as u16, 0], "ascii"),
            ("\u{1F600}", &[0xD83D, 0xDE00, 0], "non-BMP surrogate pair"),
        ];

        for &(input, expected, label) in cases {
            let result = to_wide(input);
            assert_eq!(result, expected, "to_wide: {label}");
        }
    }
}
