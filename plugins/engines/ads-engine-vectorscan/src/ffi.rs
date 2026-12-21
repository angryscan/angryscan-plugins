//! Safe RAII FFI wrapper around statically linked `VectorCamp/vectorscan` 5.4.14 (`libhs.a`).

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulonglong, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};

pub const HS_SUCCESS: c_int = 0;
pub const HS_INVALID: c_int = -1;
pub const HS_NOMEM: c_int = -2;
pub const HS_SCAN_TERMINATED: c_int = -3;
pub const HS_COMPILER_ERROR: c_int = -4;
pub const HS_ARCH_ERROR: c_int = -11;

/// Strictly block mode; never use `HS_MODE_SOM_HORIZON_*`.
pub const HS_MODE_BLOCK: c_uint = 1;
pub const HS_FLAG_UTF8: c_uint = 32;
pub const HS_FLAG_SOM_LEFTMOST: c_uint = 256;

#[repr(C)]
pub struct hs_database_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct hs_scratch_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct hs_compile_error_t {
    pub message: *mut c_char,
    pub expression: c_int,
}

pub type MatchEventHandler = Option<
    unsafe extern "C" fn(
        id: c_uint,
        from: c_ulonglong,
        to: c_ulonglong,
        flags: c_uint,
        context: *mut c_void,
    ) -> c_int,
>;

unsafe extern "C" {
    fn hs_valid_platform() -> c_int;
    fn hs_compile_multi(
        expressions: *const *const c_char,
        flags: *const c_uint,
        ids: *const c_uint,
        elements: c_uint,
        mode: c_uint,
        platform: *const c_void,
        db: *mut *mut hs_database_t,
        error: *mut *mut hs_compile_error_t,
    ) -> c_int;
    fn hs_free_compile_error(error: *mut hs_compile_error_t) -> c_int;
    fn hs_free_database(db: *mut hs_database_t) -> c_int;
    fn hs_database_size(database: *const hs_database_t, database_size: *mut usize) -> c_int;
    fn hs_alloc_scratch(db: *const hs_database_t, scratch: *mut *mut hs_scratch_t) -> c_int;
    fn hs_clone_scratch(src: *const hs_scratch_t, dest: *mut *mut hs_scratch_t) -> c_int;
    fn hs_free_scratch(scratch: *mut hs_scratch_t) -> c_int;
    fn hs_scratch_size(scratch: *const hs_scratch_t, scratch_size: *mut usize) -> c_int;
    fn hs_scan(
        db: *const hs_database_t,
        data: *const c_char,
        length: c_uint,
        flags: c_uint,
        scratch: *mut hs_scratch_t,
        on_event: MatchEventHandler,
        context: *mut c_void,
    ) -> c_int;
}

/// Checks whether the current CPU/platform satisfies Vectorscan's requirements (e.g. SSSE3 on `x86_64`).
pub fn valid_platform() -> Result<(), c_int> {
    // SAFETY: `hs_valid_platform` takes no arguments and inspects CPUID/host capabilities.
    let rc = unsafe { hs_valid_platform() };
    if rc == HS_SUCCESS { Ok(()) } else { Err(rc) }
}

/// Error returned by `hs_compile_multi`.
#[derive(Debug, Clone)]
pub struct CompileError {
    pub code: c_int,
    pub expression: i32,
    pub message: Option<String>,
}

/// Owned, immutable Vectorscan compiled database (`hs_database_t`).
pub struct HsDatabase {
    ptr: NonNull<hs_database_t>,
}

// SAFETY: Vectorscan databases are immutable after compilation and safe to share across threads
// when each scanning thread uses its own `HsScratch`.
unsafe impl Send for HsDatabase {}
// SAFETY: See above.
unsafe impl Sync for HsDatabase {}

impl std::fmt::Debug for HsDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HsDatabase")
            .field("ptr", &self.ptr)
            .finish()
    }
}

impl Drop for HsDatabase {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated by `hs_compile_multi` and is owned exclusively by `self`.
        let _ = unsafe { hs_free_database(self.ptr.as_ptr()) };
    }
}

/// Owned per-thread Vectorscan scratch space (`hs_scratch_t`).
pub struct HsScratch {
    ptr: NonNull<hs_scratch_t>,
}

// SAFETY: `HsScratch` is exclusively owned; transferring ownership to another thread is safe.
unsafe impl Send for HsScratch {}

impl std::fmt::Debug for HsScratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HsScratch").field("ptr", &self.ptr).finish()
    }
}

impl Drop for HsScratch {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated by `hs_alloc_scratch` or `hs_clone_scratch`.
        let _ = unsafe { hs_free_scratch(self.ptr.as_ptr()) };
    }
}

impl HsDatabase {
    /// Compiles a non-empty set of patterns in `HS_MODE_BLOCK`.
    pub fn compile_multi(
        expressions: &[&CString],
        flags: &[u32],
        ids: &[u32],
    ) -> Result<Self, CompileError> {
        if expressions.is_empty()
            || expressions.len() != flags.len()
            || expressions.len() != ids.len()
        {
            return Err(CompileError {
                code: HS_INVALID,
                expression: -1,
                message: Some(String::from("invalid compile_multi arguments")),
            });
        }
        let Ok(elements) = c_uint::try_from(expressions.len()) else {
            return Err(CompileError {
                code: HS_INVALID,
                expression: -1,
                message: Some(String::from("too many expressions for hs_compile_multi")),
            });
        };

        let raw_exprs: Vec<*const c_char> = expressions.iter().map(|s| s.as_ptr()).collect();
        let mut db_ptr: *mut hs_database_t = ptr::null_mut();
        let mut err_ptr: *mut hs_compile_error_t = ptr::null_mut();

        // SAFETY: All slices have equal length `elements` and valid pointers for the duration of the call.
        let rc = unsafe {
            hs_compile_multi(
                raw_exprs.as_ptr(),
                flags.as_ptr(),
                ids.as_ptr(),
                elements,
                HS_MODE_BLOCK,
                ptr::null(),
                &raw mut db_ptr,
                &raw mut err_ptr,
            )
        };

        if rc == HS_SUCCESS {
            if !err_ptr.is_null() {
                // SAFETY: `err_ptr` was allocated by Vectorscan.
                unsafe {
                    let _ = hs_free_compile_error(err_ptr);
                }
            }
            if let Some(ptr) = NonNull::new(db_ptr) {
                return Ok(Self { ptr });
            }
            return Err(CompileError {
                code: HS_NOMEM,
                expression: -1,
                message: Some(String::from(
                    "hs_compile_multi succeeded with null database pointer",
                )),
            });
        }

        let (expression, message) = if err_ptr.is_null() {
            (-1, None)
        } else {
            // SAFETY: `err_ptr` is non-null and owned by us until `hs_free_compile_error`.
            let (expr, msg) = unsafe {
                let err_ref = &*err_ptr;
                let msg = if err_ref.message.is_null() {
                    None
                } else {
                    Some(
                        CStr::from_ptr(err_ref.message)
                            .to_string_lossy()
                            .into_owned(),
                    )
                };
                (err_ref.expression, msg)
            };
            // SAFETY: Free error struct returned by `hs_compile_multi`.
            unsafe {
                let _ = hs_free_compile_error(err_ptr);
            }
            (expr, msg)
        };

        if !db_ptr.is_null() {
            // SAFETY: Defensive cleanup if Vectorscan returned both an error and a db pointer.
            unsafe {
                let _ = hs_free_database(db_ptr);
            }
        }

        Err(CompileError {
            code: rc,
            expression,
            message,
        })
    }

    /// Returns the compiled database size in bytes.
    pub fn size_bytes(&self) -> Result<u64, c_int> {
        let mut size: usize = 0;
        // SAFETY: `self.ptr` is a valid compiled `hs_database_t`.
        let rc = unsafe { hs_database_size(self.ptr.as_ptr(), &raw mut size) };
        if rc == HS_SUCCESS {
            Ok(u64::try_from(size).unwrap_or(u64::MAX))
        } else {
            Err(rc)
        }
    }

    /// Allocates a new scratch space for this database.
    pub fn alloc_scratch(&self) -> Result<HsScratch, c_int> {
        let mut scratch_ptr: *mut hs_scratch_t = ptr::null_mut();
        // SAFETY: `self.ptr` is valid; `scratch_ptr` starts as NULL as required by `hs_alloc_scratch`.
        let rc = unsafe { hs_alloc_scratch(self.ptr.as_ptr(), &raw mut scratch_ptr) };
        if rc == HS_SUCCESS {
            NonNull::new(scratch_ptr)
                .map(|ptr| HsScratch { ptr })
                .ok_or(HS_NOMEM)
        } else {
            if !scratch_ptr.is_null() {
                // SAFETY: Defensive cleanup.
                unsafe {
                    let _ = hs_free_scratch(scratch_ptr);
                }
            }
            Err(rc)
        }
    }

    /// Scans `data` in block mode, invoking `on_match(id, from, to)` for each match.
    ///
    /// Returning `false` from `on_match` stops scanning early. Panics inside `on_match` are
    /// caught so they never unwind across `extern "C"`.
    pub fn scan<F>(
        &self,
        scratch: &mut HsScratch,
        data: &[u8],
        mut on_match: F,
    ) -> Result<(), ScanError>
    where
        F: FnMut(u32, u64, u64) -> bool,
    {
        let Ok(length) = c_uint::try_from(data.len()) else {
            return Err(ScanError::InvalidLength);
        };

        let mut ctx = ScanContext {
            callback: &mut on_match,
            panicked: false,
        };

        // SAFETY: `self.ptr` and `scratch.ptr` are valid; `data` is valid for `length` bytes;
        // `ctx` lives for the entire synchronous duration of `hs_scan`.
        let rc = unsafe {
            hs_scan(
                self.ptr.as_ptr(),
                data.as_ptr().cast::<c_char>(),
                length,
                0,
                scratch.ptr.as_ptr(),
                Some(match_trampoline::<F>),
                (&raw mut ctx).cast::<c_void>(),
            )
        };

        if ctx.panicked {
            return Err(ScanError::CallbackPanicked);
        }
        if rc == HS_SUCCESS || rc == HS_SCAN_TERMINATED {
            Ok(())
        } else {
            Err(ScanError::HsCode(rc))
        }
    }
}

impl HsScratch {
    /// Clones this scratch space into a new independent `HsScratch`.
    pub fn clone_scratch(&self) -> Result<Self, c_int> {
        let mut dest: *mut hs_scratch_t = ptr::null_mut();
        // SAFETY: `self.ptr` is a valid allocated scratch space.
        let rc = unsafe { hs_clone_scratch(self.ptr.as_ptr(), &raw mut dest) };
        if rc == HS_SUCCESS {
            NonNull::new(dest).map(|ptr| Self { ptr }).ok_or(HS_NOMEM)
        } else {
            if !dest.is_null() {
                // SAFETY: Defensive cleanup.
                unsafe {
                    let _ = hs_free_scratch(dest);
                }
            }
            Err(rc)
        }
    }

    /// Returns the scratch space size in bytes.
    pub fn size_bytes(&self) -> Result<u64, c_int> {
        let mut size: usize = 0;
        // SAFETY: `self.ptr` is a valid scratch space.
        let rc = unsafe { hs_scratch_size(self.ptr.as_ptr(), &raw mut size) };
        if rc == HS_SUCCESS {
            Ok(u64::try_from(size).unwrap_or(u64::MAX))
        } else {
            Err(rc)
        }
    }
}

/// Error returned by [`HsDatabase::scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    InvalidLength,
    CallbackPanicked,
    HsCode(c_int),
}

struct ScanContext<'a, F> {
    callback: &'a mut F,
    panicked: bool,
}

unsafe extern "C" fn match_trampoline<F>(
    id: c_uint,
    from: c_ulonglong,
    to: c_ulonglong,
    _flags: c_uint,
    context: *mut c_void,
) -> c_int
where
    F: FnMut(u32, u64, u64) -> bool,
{
    if context.is_null() {
        return 1;
    }
    // SAFETY: `context` was passed as `&mut ScanContext<F>` by `HsDatabase::scan`.
    let ctx = unsafe { &mut *context.cast::<ScanContext<'_, F>>() };
    if ctx.panicked {
        return 1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| (ctx.callback)(id, from, to)));
    match result {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(_) => {
            ctx.panicked = true;
            1
        }
    }
}
