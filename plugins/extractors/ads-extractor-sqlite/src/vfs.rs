//! Custom read-only `sqlite3_vfs` (`"ads_ro_vfs"`) backed directly by [`ExtractorSource`].
//!
//! Guarantees zero temporary copies and zero sidecar files (`-wal`, `-shm`, `-journal`) on disk,
//! even under `SIGKILL`, and enforces strict read-only access at the VFS layer.

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use ads_plugin_sdk::{ExtractorSource, SdkError, SdkResult};
use libsqlite3_sys as ffi;
use rusqlite::{Connection, OpenFlags};

/// Registered SQLite VFS name.
pub const RO_VFS_NAME: &str = "ads_ro_vfs";

const RO_VFS_NAME_CSTR: &CStr = c"ads_ro_vfs";
const MAX_PATHNAME: c_int = 512;

struct SourceSlot {
    /// Type-erased pointer to the live `ExtractorSource<'_>` borrowed by `RoSqliteConnection`.
    /// Only dereferenced while the enclosing `Mutex` is locked and before `RoSqliteConnection::drop`
    /// closes the `Connection`.
    source_ptr: *mut ExtractorSource<'static>,
    total_len: u64,
}

// SAFETY: Access to `source_ptr` is strictly serialized by the enclosing `Mutex<SourceSlot>` and
// strictly scoped to the lifetime of `RoSqliteConnection<'a>` which holds `&'a mut ExtractorSource`.
#[allow(unsafe_code)]
unsafe impl Send for SourceSlot {}

struct VfsSourceState {
    slot: Mutex<SourceSlot>,
}

#[derive(Clone, Copy)]
struct RegisteredStatePtr(*mut VfsSourceState);

// SAFETY: The raw pointer targets a heap-allocated `VfsSourceState` whose inner `Mutex` provides
// synchronized access and whose lifetime outlives all SQLite file handles referencing it.
#[allow(unsafe_code)]
unsafe impl Send for RegisteredStatePtr {}

static VFS_REGISTRY: LazyLock<Mutex<HashMap<String, RegisteredStatePtr>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_VIRTUAL_FILE_ID: AtomicU64 = AtomicU64::new(1);
static VFS_REGISTERED: OnceLock<Result<(), c_int>> = OnceLock::new();

#[repr(C)]
struct RoSqliteFile {
    base: ffi::sqlite3_file,
    state_ptr: *mut VfsSourceState,
}

static RO_IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(ro_io_close),
    xRead: Some(ro_io_read),
    xWrite: Some(ro_io_write),
    xTruncate: Some(ro_io_truncate),
    xSync: Some(ro_io_sync),
    xFileSize: Some(ro_io_file_size),
    xLock: Some(ro_io_lock),
    xUnlock: Some(ro_io_unlock),
    xCheckReservedLock: Some(ro_io_check_reserved_lock),
    xFileControl: Some(ro_io_file_control),
    xSectorSize: Some(ro_io_sector_size),
    xDeviceCharacteristics: Some(ro_io_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

fn ensure_vfs_registered() -> SdkResult<()> {
    let res = *VFS_REGISTERED.get_or_init(|| {
        let sz_os_file = c_int::try_from(size_of::<RoSqliteFile>()).unwrap_or(c_int::MAX);
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: 1,
            szOsFile: sz_os_file,
            mxPathname: MAX_PATHNAME,
            pNext: ptr::null_mut(),
            zName: RO_VFS_NAME_CSTR.as_ptr(),
            pAppData: ptr::null_mut(),
            xOpen: Some(ro_vfs_open),
            xDelete: Some(ro_vfs_delete),
            xAccess: Some(ro_vfs_access),
            xFullPathname: Some(ro_vfs_full_pathname),
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(ro_vfs_randomness),
            xSleep: Some(ro_vfs_sleep),
            xCurrentTime: Some(ro_vfs_current_time),
            xGetLastError: Some(ro_vfs_get_last_error),
            xCurrentTimeInt64: None,
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        // Intentionally leaked for `'static` lifetime so SQLite's global VFS list pointer
        // remains valid for the entire process lifetime.
        let vfs_ptr = Box::into_raw(vfs);
        // SAFETY: `vfs_ptr` is a valid heap-allocated `sqlite3_vfs` with `'static` lifetime.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::sqlite3_vfs_register(vfs_ptr, 0) };
        if rc == ffi::SQLITE_OK {
            Ok(())
        } else {
            // SAFETY: Registration failed, so SQLite did not retain `vfs_ptr`.
            #[allow(unsafe_code)]
            unsafe {
                drop(Box::from_raw(vfs_ptr));
            }
            Err(rc)
        }
    });
    res.map_err(|rc| {
        SdkError::io(format!(
            "failed to register SQLite VFS '{RO_VFS_NAME}': rc={rc}"
        ))
    })
}

/// RAII wrapper around a read-only [`Connection`] backed by `"ads_ro_vfs"`.
///
/// Enforces drop order:
/// 1. `Connection` is dropped first (invoking `sqlite3_close` and `xClose` on all file handles).
/// 2. Virtual filename is unregistered from the global VFS registry.
/// 3. Heap-allocated `VfsSourceState` is reclaimed via `Box::from_raw`.
pub struct RoSqliteConnection<'a> {
    conn: Option<Connection>,
    vname: String,
    state_ptr: *mut VfsSourceState,
    _marker: PhantomData<&'a mut ExtractorSource<'a>>,
}

impl std::fmt::Debug for RoSqliteConnection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoSqliteConnection")
            .field("vname", &self.vname)
            .finish_non_exhaustive()
    }
}

impl<'a> RoSqliteConnection<'a> {
    /// Opens a read-only SQLite connection directly over `source` using `"ads_ro_vfs"`.
    pub fn open<'b>(source: &'a mut ExtractorSource<'b>) -> SdkResult<Self> {
        if !source.is_random_access() {
            return Err(SdkError::unsupported_dialect(
                "sqlite extractor requires a random-access source",
            ));
        }
        let total_len = source.total_len().ok_or_else(|| {
            SdkError::invalid_argument("sqlite extractor requires known total source length")
        })?;

        ensure_vfs_registered()?;

        let id = NEXT_VIRTUAL_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let vname = format!("ads_ro_{id}.sqlite");

        // Erase the inner lifetime `'b` to `'static` behind a raw pointer.
        // The pointer is ONLY dereferenced while `RoSqliteConnection<'a>` is alive (which holds
        // an exclusive borrow of `source` for `'a`) and before `conn` is closed in `Drop`.
        let raw_source_ptr: *mut ExtractorSource<'static> =
            ptr::from_mut(source).cast::<ExtractorSource<'static>>();

        let state = Box::new(VfsSourceState {
            slot: Mutex::new(SourceSlot {
                source_ptr: raw_source_ptr,
                total_len,
            }),
        });

        let state_ptr = {
            let mut reg = VFS_REGISTRY
                .lock()
                .map_err(|_| SdkError::io("SQLite VFS registry mutex poisoned"))?;
            let ptr = Box::into_raw(state);
            reg.insert(vname.clone(), RegisteredStatePtr(ptr));
            ptr
        };

        let open_res = Connection::open_with_flags_and_vfs(
            &vname,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            RO_VFS_NAME,
        );

        match open_res {
            Ok(conn) => Ok(Self {
                conn: Some(conn),
                vname,
                state_ptr,
                _marker: PhantomData,
            }),
            Err(err) => {
                if let Ok(mut reg) = VFS_REGISTRY.lock() {
                    reg.remove(&vname);
                }
                // SAFETY: `Connection::open_with_flags_and_vfs` failed so no SQLite file handles
                // remain open, and `vname` has been removed from `VFS_REGISTRY`.
                #[allow(unsafe_code)]
                unsafe {
                    drop(Box::from_raw(state_ptr));
                }
                Err(SdkError::io(format!(
                    "failed to open SQLite database via '{RO_VFS_NAME}': {err}"
                )))
            }
        }
    }

    /// Returns a shared reference to the underlying hardened [`Connection`].
    #[must_use]
    pub fn conn(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("RoSqliteConnection::conn is always Some until Drop")
    }
    /// Disables dynamic extension loading via `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION = 0`.
    pub fn disable_load_extension(&self) -> SdkResult<()> {
        let conn = self.conn();
        // SAFETY: `conn.handle()` is a valid open `sqlite3*` connection handle; passing
        // `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION`, `0`, and `NULL` matches SQLite's variadic C API.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::sqlite3_db_config(
                conn.handle(),
                ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
                0 as c_int,
                ptr::null_mut::<c_int>(),
            )
        };
        if rc == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(SdkError::io(format!(
                "failed to disable SQLite load_extension: rc={rc}"
            )))
        }
    }
}

impl Drop for RoSqliteConnection<'_> {
    fn drop(&mut self) {
        // 1. Close SQLite connection FIRST so every `RoSqliteFile` receives `xClose`.
        drop(self.conn.take());

        // 2. Remove virtual path from registry so no future `xOpen`/`xAccess` can see it.
        if let Ok(mut reg) = VFS_REGISTRY.lock() {
            reg.remove(&self.vname);
        }

        // 3. Reclaim `VfsSourceState` strictly after `sqlite3_close` has completed.
        if !self.state_ptr.is_null() {
            let ptr = self.state_ptr;
            self.state_ptr = ptr::null_mut();
            // SAFETY: `self.conn` was already dropped (closing all C file handles) and `self.vname`
            // was removed from `VFS_REGISTRY`, so no alias to `ptr` exists.
            #[allow(unsafe_code)]
            unsafe {
                drop(Box::from_raw(ptr));
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_open(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    p_file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    if p_file.is_null() {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: `p_file` has at least `size_of::<RoSqliteFile>()` bytes allocated by SQLite.
    let ro_file = unsafe { &mut *p_file.cast::<RoSqliteFile>() };
    ro_file.base.pMethods = ptr::null();
    ro_file.state_ptr = ptr::null_mut();

    // Reject any write, create, journal, WAL, or temp-file open requests.
    if (flags & (ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE)) != 0 {
        return ffi::SQLITE_READONLY;
    }
    if (flags & ffi::SQLITE_OPEN_MAIN_DB) == 0 || z_name.is_null() {
        return ffi::SQLITE_CANTOPEN;
    }

    // SAFETY: `z_name` was checked non-null and is a NUL-terminated C string from SQLite.
    let Ok(name) = unsafe { CStr::from_ptr(z_name) }.to_str() else {
        return ffi::SQLITE_CANTOPEN;
    };

    let state_ptr = {
        let Ok(reg) = VFS_REGISTRY.lock() else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some(entry) = reg.get(name) else {
            return ffi::SQLITE_CANTOPEN;
        };
        entry.0
    };

    ro_file.base.pMethods = &raw const RO_IO_METHODS;
    ro_file.state_ptr = state_ptr;
    if !p_out_flags.is_null() {
        // SAFETY: `p_out_flags` was checked non-null.
        unsafe {
            *p_out_flags = ffi::SQLITE_OPEN_READONLY;
        }
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_delete(
    _p_vfs: *mut ffi::sqlite3_vfs,
    _z_name: *const c_char,
    _sync_dir: c_int,
) -> c_int {
    ffi::SQLITE_READONLY
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_access(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    if p_res_out.is_null() {
        return ffi::SQLITE_IOERR_ACCESS;
    }
    // Default to 0 (does not exist / not accessible).
    // SAFETY: `p_res_out` was checked non-null.
    unsafe {
        *p_res_out = 0;
    }
    if z_name.is_null() || flags != ffi::SQLITE_ACCESS_EXISTS {
        return ffi::SQLITE_OK;
    }
    // SAFETY: `z_name` is a NUL-terminated C string from SQLite.
    let Ok(name) = unsafe { CStr::from_ptr(z_name) }.to_str() else {
        return ffi::SQLITE_OK;
    };
    // Explicitly report 0 for any sidecar paths (-wal, -shm, -journal).
    if name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal") {
        return ffi::SQLITE_OK;
    }
    if let Ok(reg) = VFS_REGISTRY.lock()
        && reg.contains_key(name)
    {
        // SAFETY: `p_res_out` was checked non-null.
        unsafe {
            *p_res_out = 1;
        }
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_full_pathname(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    if z_name.is_null() || z_out.is_null() || n_out <= 0 {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: `z_name` is a NUL-terminated C string from SQLite.
    let bytes = unsafe { CStr::from_ptr(z_name) }.to_bytes_with_nul();
    let Ok(cap) = usize::try_from(n_out) else {
        return ffi::SQLITE_CANTOPEN;
    };
    if bytes.len() > cap {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: `z_out` has at least `cap >= bytes.len()` writable bytes and does not overlap `bytes`.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), z_out, bytes.len());
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_randomness(
    _p_vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_out: *mut c_char,
) -> c_int {
    if z_out.is_null() || n_byte <= 0 {
        return 0;
    }
    let Ok(len) = usize::try_from(n_byte) else {
        return 0;
    };
    // SAFETY: `z_out` is writable for `len` bytes.
    unsafe {
        ptr::write_bytes(z_out, 0, len);
    }
    n_byte
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_sleep(_p_vfs: *mut ffi::sqlite3_vfs, _microseconds: c_int) -> c_int {
    0
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_current_time(_p_vfs: *mut ffi::sqlite3_vfs, pr_now: *mut f64) -> c_int {
    if !pr_now.is_null() {
        // SAFETY: `pr_now` was checked non-null.
        unsafe {
            *pr_now = 0.0;
        }
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_vfs_get_last_error(
    _p_vfs: *mut ffi::sqlite3_vfs,
    _n_buf: c_int,
    _z_buf: *mut c_char,
) -> c_int {
    0
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_close(p_file: *mut ffi::sqlite3_file) -> c_int {
    if !p_file.is_null() {
        // SAFETY: `p_file` points to a `RoSqliteFile` initialized by `ro_vfs_open`.
        let ro_file = unsafe { &mut *p_file.cast::<RoSqliteFile>() };
        ro_file.state_ptr = ptr::null_mut();
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_read(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *mut c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || z_buf.is_null() || i_amt < 0 || i_ofst < 0 {
            return ffi::SQLITE_IOERR_READ;
        }
        let Ok(amt) = usize::try_from(i_amt) else {
            return ffi::SQLITE_IOERR_READ;
        };
        if amt == 0 {
            return ffi::SQLITE_OK;
        }
        let Ok(start_offset) = u64::try_from(i_ofst) else {
            return ffi::SQLITE_IOERR_READ;
        };

        // SAFETY: `p_file` is a valid `RoSqliteFile` initialized by `ro_vfs_open`.
        let ro_file = unsafe { &*p_file.cast::<RoSqliteFile>() };
        if ro_file.state_ptr.is_null() {
            return ffi::SQLITE_IOERR_READ;
        }
        // SAFETY: `state_ptr` remains alive until after `sqlite3_close` (`RoSqliteConnection::drop`).
        let state = unsafe { &*ro_file.state_ptr };
        // SAFETY: `z_buf` is valid for `amt` writable bytes per SQLite `xRead` contract.
        let dst = unsafe { slice::from_raw_parts_mut(z_buf.cast::<u8>(), amt) };

        let Ok(mut slot) = state.slot.lock() else {
            return ffi::SQLITE_IOERR_READ;
        };
        if slot.source_ptr.is_null() {
            return ffi::SQLITE_IOERR_READ;
        }
        // SAFETY: `slot` mutex guarantees exclusive access to `source_ptr` for the duration of this
        // read; `RoSqliteConnection<'a>` guarantees the underlying `ExtractorSource` is alive.
        let source = unsafe { &mut *slot.source_ptr };

        let mut total_read = 0usize;
        while total_read < amt {
            let cur_offset =
                start_offset.saturating_add(u64::try_from(total_read).unwrap_or(u64::MAX));
            match source.read_at(cur_offset, &mut dst[total_read..]) {
                Ok(0) => break,
                Ok(n) => {
                    if n > amt - total_read {
                        return ffi::SQLITE_IOERR_READ;
                    }
                    total_read += n;
                }
                Err(_) => return ffi::SQLITE_IOERR_READ,
            }
        }

        if total_read < amt {
            // Per SQLite VFS contract: zero-fill unread tail and return SQLITE_IOERR_SHORT_READ.
            dst[total_read..].fill(0);
            return ffi::SQLITE_IOERR_SHORT_READ;
        }

        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_READ)
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_write(
    _p_file: *mut ffi::sqlite3_file,
    _z_buf: *const c_void,
    _i_amt: c_int,
    _i_ofst: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_truncate(
    _p_file: *mut ffi::sqlite3_file,
    _size: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_sync(_p_file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_file_size(
    p_file: *mut ffi::sqlite3_file,
    p_size: *mut ffi::sqlite3_int64,
) -> c_int {
    if p_file.is_null() || p_size.is_null() {
        return ffi::SQLITE_IOERR_FSTAT;
    }
    // SAFETY: `p_file` is a valid `RoSqliteFile` initialized by `ro_vfs_open`.
    let ro_file = unsafe { &*p_file.cast::<RoSqliteFile>() };
    if ro_file.state_ptr.is_null() {
        return ffi::SQLITE_IOERR_FSTAT;
    }
    // SAFETY: `state_ptr` remains alive until after `sqlite3_close`.
    let state = unsafe { &*ro_file.state_ptr };
    let Ok(slot) = state.slot.lock() else {
        return ffi::SQLITE_IOERR_FSTAT;
    };
    let Ok(size_i64) = ffi::sqlite3_int64::try_from(slot.total_len) else {
        return ffi::SQLITE_IOERR_FSTAT;
    };
    // SAFETY: `p_size` was checked non-null.
    unsafe {
        *p_size = size_i64;
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_lock(_p_file: *mut ffi::sqlite3_file, _level: c_int) -> c_int {
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_unlock(_p_file: *mut ffi::sqlite3_file, _level: c_int) -> c_int {
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_check_reserved_lock(
    _p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    if !p_res_out.is_null() {
        // SAFETY: `p_res_out` was checked non-null.
        unsafe {
            *p_res_out = 0;
        }
    }
    ffi::SQLITE_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_file_control(
    _p_file: *mut ffi::sqlite3_file,
    op: c_int,
    _p_arg: *mut c_void,
) -> c_int {
    match op {
        ffi::SQLITE_FCNTL_SIZE_HINT | ffi::SQLITE_FCNTL_CHUNK_SIZE => ffi::SQLITE_OK,
        _ => ffi::SQLITE_NOTFOUND,
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_sector_size(_p_file: *mut ffi::sqlite3_file) -> c_int {
    4096
}

#[allow(unsafe_code)]
unsafe extern "C" fn ro_io_device_characteristics(_p_file: *mut ffi::sqlite3_file) -> c_int {
    ffi::SQLITE_IOCAP_IMMUTABLE
}
