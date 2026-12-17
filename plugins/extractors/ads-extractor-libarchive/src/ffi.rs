//! Minimal FFI bindings to the vendored BSD-2 `libarchive` static library.

#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_void};

#[repr(C)]
pub struct Archive {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ArchiveEntry {
    _private: [u8; 0],
}

#[cfg(unix)]
pub type LaModeT = libc::mode_t;
#[cfg(windows)]
pub type LaModeT = u16;

pub const ARCHIVE_EOF: c_int = 1;
pub const ARCHIVE_OK: c_int = 0;
pub const ARCHIVE_RETRY: c_int = -10;
pub const ARCHIVE_WARN: c_int = -20;
pub const ARCHIVE_FATAL: c_int = -30;

pub const ARCHIVE_FORMAT_BASE_MASK: c_int = 0x00ff_0000;
pub const ARCHIVE_FORMAT_CPIO: c_int = 0x0001_0000;
pub const ARCHIVE_FORMAT_ISO9660: c_int = 0x0004_0000;
pub const ARCHIVE_FORMAT_CAB: c_int = 0x000C_0000;
pub const ARCHIVE_FORMAT_RAR: c_int = 0x000D_0000;
pub const ARCHIVE_FORMAT_7ZIP: c_int = 0x000E_0000;
pub const ARCHIVE_FORMAT_RAR_V5: c_int = 0x0010_0000;

pub const AE_IFMT: u32 = 0o170_000;
pub const AE_IFREG: u32 = 0o100_000;

pub type ArchiveReadCallback = unsafe extern "C" fn(
    archive: *mut Archive,
    client_data: *mut c_void,
    buffer: *mut *const c_void,
) -> isize;

pub type ArchiveSkipCallback =
    unsafe extern "C" fn(archive: *mut Archive, client_data: *mut c_void, request: i64) -> i64;

pub type ArchiveSeekCallback = unsafe extern "C" fn(
    archive: *mut Archive,
    client_data: *mut c_void,
    offset: i64,
    whence: c_int,
) -> i64;

unsafe extern "C" {
    pub fn archive_read_new() -> *mut Archive;
    pub fn archive_read_free(a: *mut Archive) -> c_int;

    pub fn archive_read_support_format_rar(a: *mut Archive) -> c_int;
    pub fn archive_read_support_format_rar5(a: *mut Archive) -> c_int;
    pub fn archive_read_support_format_cab(a: *mut Archive) -> c_int;
    pub fn archive_read_support_format_iso9660(a: *mut Archive) -> c_int;
    pub fn archive_read_support_format_cpio(a: *mut Archive) -> c_int;
    pub fn archive_read_support_format_7zip(a: *mut Archive) -> c_int;

    pub fn archive_read_set_read_callback(a: *mut Archive, cb: ArchiveReadCallback) -> c_int;
    pub fn archive_read_set_skip_callback(a: *mut Archive, cb: ArchiveSkipCallback) -> c_int;
    pub fn archive_read_set_seek_callback(a: *mut Archive, cb: ArchiveSeekCallback) -> c_int;
    pub fn archive_read_set_callback_data(a: *mut Archive, client_data: *mut c_void) -> c_int;
    pub fn archive_read_open1(a: *mut Archive) -> c_int;

    pub fn archive_read_next_header(a: *mut Archive, entry: *mut *mut ArchiveEntry) -> c_int;
    pub fn archive_read_data(a: *mut Archive, buf: *mut c_void, len: usize) -> isize;
    pub fn archive_read_data_skip(a: *mut Archive) -> c_int;
    pub fn archive_read_has_encrypted_entries(a: *mut Archive) -> c_int;
    pub fn archive_format(a: *mut Archive) -> c_int;
    pub fn archive_error_string(a: *mut Archive) -> *const c_char;

    pub fn archive_entry_pathname_utf8(entry: *mut ArchiveEntry) -> *const c_char;
    pub fn archive_entry_pathname(entry: *mut ArchiveEntry) -> *const c_char;
    pub fn archive_entry_filetype(entry: *mut ArchiveEntry) -> LaModeT;
    pub fn archive_entry_size(entry: *mut ArchiveEntry) -> i64;
    pub fn archive_entry_size_is_set(entry: *mut ArchiveEntry) -> c_int;
    pub fn archive_entry_is_encrypted(entry: *mut ArchiveEntry) -> c_int;
}
