// Copyright (C) 2026 Yasvara OS
//
// Zero-allocation /sys/class/wakeup/* scanner and parser for libsuspend_rs.
// Standalone Rust Edition 2021 module with zero external crate dependencies.

use std::ffi::{c_char, c_void};
use std::io;

/// Default Linux sysfs wakeup class directory (NUL-terminated).
pub const DEFAULT_WAKEUP_SYSFS_PATH: &[u8] = b"/sys/class/wakeup\0";

/// Maximum inline wakeup source name length stored on the stack.
pub const MAX_WAKEUP_NAME_LEN: usize = 128;

// Portable Linux/Android fcntl/unistd constants.
const AT_FDCWD: i32 = -100;
const O_RDONLY: i32 = 0;
const O_CLOEXEC: i32 = 0o2000000;
const SEEK_SET: i32 = 0;
const EINTR: i32 = 4;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_DIRECTORY: i32 = 0o40000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECTORY: i32 = 0o200000;

#[cfg(target_arch = "aarch64")]
const SYS_GETDENTS64: isize = 61;
#[cfg(target_arch = "x86_64")]
const SYS_GETDENTS64: isize = 217;

#[cfg(target_pointer_width = "64")]
type OffT = i64;
#[cfg(target_pointer_width = "32")]
type OffT = i32;

extern "C" {
    fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
    fn pread(fd: i32, buf: *mut c_void, count: usize, offset: OffT) -> isize;
    fn lseek(fd: i32, offset: OffT, whence: i32) -> OffT;
    fn close(fd: i32) -> i32;
    fn syscall(number: isize, ...) -> isize;
}

/// RAII file descriptor guard ensuring `close(fd)` on every exit path.
struct FdGuard(i32);

impl FdGuard {
    #[inline]
    fn raw(&self) -> i32 {
        self.0
    }
}

impl Drop for FdGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

/// Stack-allocated kernel wakeup source sample parsed from `/sys/class/wakeup/wakeup*`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelWakeupSample {
    pub name_buf: [u8; MAX_WAKEUP_NAME_LEN],
    pub name_len: u16,
    pub active_count: i64,
    pub event_count: i64,
    pub wakeup_count: i64,
    pub expire_count: i64,
    pub active_time_ms: i64,
    pub total_time_ms: i64,
    pub max_time_ms: i64,
    pub last_change_ms: i64,
    pub prevent_suspend_time_ms: i64,
    pub is_active: bool,
}

impl KernelWakeupSample {
    /// Returns a zero-initialized `KernelWakeupSample`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            name_buf: [0u8; MAX_WAKEUP_NAME_LEN],
            name_len: 0,
            active_count: 0,
            event_count: 0,
            wakeup_count: 0,
            expire_count: 0,
            active_time_ms: 0,
            total_time_ms: 0,
            max_time_ms: 0,
            last_change_ms: 0,
            prevent_suspend_time_ms: 0,
            is_active: false,
        }
    }

    /// Returns the parsed wakeup source name bytes.
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(MAX_WAKEUP_NAME_LEN);
        &self.name_buf[..len]
    }

    /// Returns the parsed wakeup source name as UTF-8 if valid.
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(self.name_bytes()).ok()
    }
}

impl Default for KernelWakeupSample {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

#[inline]
fn is_eintr() -> bool {
    io::Error::last_os_error().raw_os_error() == Some(EINTR)
}

#[inline]
fn openat_retry(dir_fd: i32, path_nul: &[u8], flags: i32) -> Option<FdGuard> {
    if path_nul.is_empty() || *path_nul.last()? != 0 {
        return None;
    }
    loop {
        let fd = unsafe { openat(dir_fd, path_nul.as_ptr() as *const c_char, flags) };
        if fd >= 0 {
            return Some(FdGuard(fd));
        }
        if !is_eintr() {
            return None;
        }
    }
}

/// Zero-allocation sysfs attribute reader using raw `openat` + `pread(offset=0)` + `close`.
#[inline]
pub fn read_sysfs_attr_at(dir_fd: i32, filename_nul: &[u8], out_buf: &mut [u8]) -> Option<usize> {
    if dir_fd < 0 || out_buf.is_empty() {
        return None;
    }
    let fd = openat_retry(dir_fd, filename_nul, O_RDONLY | O_CLOEXEC)?;
    loop {
        let n = unsafe {
            pread(
                fd.raw(),
                out_buf.as_mut_ptr() as *mut c_void,
                out_buf.len(),
                0 as OffT,
            )
        };
        if n >= 0 {
            return Some(n as usize);
        }
        if !is_eintr() {
            return None;
        }
    }
}

#[inline]
fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Fast, zero-allocation ASCII decimal `i64` parser with overflow checking.
#[inline]
pub fn parse_ascii_i64(bytes: &[u8]) -> Option<i64> {
    let mut s = trim_ascii_whitespace(bytes);
    if s.is_empty() {
        return None;
    }

    let neg = match s[0] {
        b'-' => {
            s = &s[1..];
            true
        }
        b'+' => {
            s = &s[1..];
            false
        }
        _ => false,
    };

    if s.is_empty() {
        return None;
    }

    let mut acc: i64 = 0;
    if neg {
        for &b in s {
            if !b.is_ascii_digit() {
                return None;
            }
            let d = (b - b'0') as i64;
            acc = acc.checked_mul(10)?.checked_sub(d)?;
        }
    } else {
        for &b in s {
            if !b.is_ascii_digit() {
                return None;
            }
            let d = (b - b'0') as i64;
            acc = acc.checked_mul(10)?.checked_add(d)?;
        }
    }

    Some(acc)
}

#[inline]
fn read_sysfs_i64_at(dir_fd: i32, filename_nul: &[u8], scratch: &mut [u8; 64]) -> Option<i64> {
    let n = read_sysfs_attr_at(dir_fd, filename_nul, scratch)?;
    parse_ascii_i64(&scratch[..n])
}

/// Reads all 10 sysfs wakeup attributes from `parent_dir_fd/entry_name_nul` directly onto the stack.
pub fn read_wakeup_entry_from_dir(
    parent_dir_fd: i32,
    entry_name_nul: &[u8],
) -> Option<KernelWakeupSample> {
    if parent_dir_fd < 0 {
        return None;
    }

    let entry_fd = openat_retry(
        parent_dir_fd,
        entry_name_nul,
        O_RDONLY | O_CLOEXEC | O_DIRECTORY,
    )?;
    let fd = entry_fd.raw();

    let mut sample = KernelWakeupSample::zeroed();

    let mut name_raw = [0u8; MAX_WAKEUP_NAME_LEN];
    let name_n = read_sysfs_attr_at(fd, b"name\0", &mut name_raw)?;
    let name_trimmed = trim_ascii_whitespace(&name_raw[..name_n]);
    if name_trimmed.is_empty() {
        return None;
    }
    let copy_len = name_trimmed.len().min(MAX_WAKEUP_NAME_LEN);
    sample.name_buf[..copy_len].copy_from_slice(&name_trimmed[..copy_len]);
    sample.name_len = copy_len as u16;

    let mut num_buf = [0u8; 64];
    sample.active_count = read_sysfs_i64_at(fd, b"active_count\0", &mut num_buf)?;
    sample.event_count = read_sysfs_i64_at(fd, b"event_count\0", &mut num_buf)?;
    sample.wakeup_count = read_sysfs_i64_at(fd, b"wakeup_count\0", &mut num_buf)?;
    sample.expire_count = read_sysfs_i64_at(fd, b"expire_count\0", &mut num_buf)?;
    sample.active_time_ms = read_sysfs_i64_at(fd, b"active_time_ms\0", &mut num_buf)?;
    sample.total_time_ms = read_sysfs_i64_at(fd, b"total_time_ms\0", &mut num_buf)?;
    sample.max_time_ms = read_sysfs_i64_at(fd, b"max_time_ms\0", &mut num_buf)?;
    sample.last_change_ms = read_sysfs_i64_at(fd, b"last_change_ms\0", &mut num_buf)?;
    sample.prevent_suspend_time_ms =
        read_sysfs_i64_at(fd, b"prevent_suspend_time_ms\0", &mut num_buf)?;

    sample.is_active = sample.active_time_ms > 0;
    Some(sample)
}

/// Scans an open `/sys/class/wakeup` directory fd using `getdents64` with zero heap allocations.
pub fn scan_wakeup_dir_fd<F: FnMut(&KernelWakeupSample)>(dir_fd: i32, mut cb: F) -> usize {
    if dir_fd < 0 {
        return 0;
    }

    let seek_res = unsafe { lseek(dir_fd, 0 as OffT, SEEK_SET) };
    if seek_res < 0 {
        return 0;
    }

    const DIRENT64_NAME_OFFSET: usize = 19;
    let mut dirent_buf = [0u8; 4096];
    let mut count = 0usize;

    loop {
        let nread = unsafe {
            syscall(
                SYS_GETDENTS64,
                dir_fd as isize,
                dirent_buf.as_mut_ptr() as isize,
                dirent_buf.len() as isize,
            )
        };
        if nread < 0 {
            if is_eintr() {
                continue;
            }
            break;
        }
        if nread == 0 {
            break;
        }

        let total = nread as usize;
        let mut pos = 0usize;
        while pos + DIRENT64_NAME_OFFSET <= total {
            let reclen = u16::from_ne_bytes([dirent_buf[pos + 16], dirent_buf[pos + 17]]) as usize;
            if reclen < DIRENT64_NAME_OFFSET || pos + reclen > total {
                break;
            }

            let name_slice = &dirent_buf[pos + DIRENT64_NAME_OFFSET..pos + reclen];
            if let Some(nul_pos) = name_slice.iter().position(|&b| b == 0) {
                let name_bytes = &name_slice[..nul_pos];
                if name_bytes.starts_with(b"wakeup") {
                    let name_nul = &name_slice[..=nul_pos];
                    if let Some(sample) = read_wakeup_entry_from_dir(dir_fd, name_nul) {
                        cb(&sample);
                        count += 1;
                    }
                }
            }

            pos += reclen;
        }
    }

    count
}

/// Scans a wakeup sysfs directory by path (NUL-terminated or non-NUL-terminated slice).
pub fn scan_wakeup_path<F: FnMut(&KernelWakeupSample)>(path_cstr: &[u8], cb: F) -> usize {
    if path_cstr.is_empty() {
        return 0;
    }

    let mut stack_path = [0u8; 256];
    let path_nul: &[u8] = if let Some(nul_pos) = path_cstr.iter().position(|&b| b == 0) {
        if nul_pos == 0 {
            return 0;
        }
        &path_cstr[..=nul_pos]
    } else {
        if path_cstr.len() >= stack_path.len() {
            return 0;
        }
        stack_path[..path_cstr.len()].copy_from_slice(path_cstr);
        stack_path[path_cstr.len()] = 0;
        &stack_path[..=path_cstr.len()]
    };

    let dir_guard = match openat_retry(AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC | O_DIRECTORY) {
        Some(g) => g,
        None => return 0,
    };

    scan_wakeup_dir_fd(dir_guard.raw(), cb)
}

/// C FFI entry point scanning `path[..path_len]` and writing up to `max_samples` into `out_samples`.
#[no_mangle]
pub extern "C" fn suspend_rs_scan_sysfs_wakeup(
    path: *const u8,
    path_len: usize,
    out_samples: *mut KernelWakeupSample,
    max_samples: usize,
) -> usize {
    if path.is_null() || path_len == 0 || out_samples.is_null() || max_samples == 0 {
        return 0;
    }

    let path_slice = unsafe { std::slice::from_raw_parts(path, path_len) };
    let mut written = 0usize;

    scan_wakeup_path(path_slice, |sample| {
        if written < max_samples {
            unsafe {
                out_samples.add(written).write(*sample);
            }
            written += 1;
        }
    });

    written
}

/// C FFI entry point scanning an already-open `/sys/class/wakeup` directory fd.
#[no_mangle]
pub extern "C" fn suspend_rs_scan_sysfs_wakeup_fd(
    dir_fd: i32,
    out_samples: *mut KernelWakeupSample,
    max_samples: usize,
) -> usize {
    if dir_fd < 0 || out_samples.is_null() || max_samples == 0 {
        return 0;
    }

    let mut written = 0usize;
    scan_wakeup_dir_fd(dir_fd, |sample| {
        if written < max_samples {
            unsafe {
                out_samples.add(written).write(*sample);
            }
            written += 1;
        }
    });

    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_attr(dir: &Path, name: &str, value: &str) {
        fs::write(dir.join(name), value).expect("write mock sysfs attr");
    }

    fn create_full_wakeup_dir(root: &Path, dir_name: &str, ws_name: &str, vals: [i64; 9]) {
        let d = root.join(dir_name);
        fs::create_dir_all(&d).expect("create wakeup subdir");
        write_attr(&d, "name", &format!("{ws_name}\n"));
        write_attr(&d, "active_count", &format!("{}\n", vals[0]));
        write_attr(&d, "event_count", &format!("{}\n", vals[1]));
        write_attr(&d, "wakeup_count", &format!("{}\n", vals[2]));
        write_attr(&d, "expire_count", &format!("{}\n", vals[3]));
        write_attr(&d, "active_time_ms", &format!("{}\n", vals[4]));
        write_attr(&d, "total_time_ms", &format!("{}\n", vals[5]));
        write_attr(&d, "max_time_ms", &format!("{}\n", vals[6]));
        write_attr(&d, "last_change_ms", &format!("{}\n", vals[7]));
        write_attr(&d, "prevent_suspend_time_ms", &format!("{}\n", vals[8]));
    }

    #[test]
    fn test_parse_ascii_i64() {
        assert_eq!(parse_ascii_i64(b"0\n"), Some(0));
        assert_eq!(parse_ascii_i64(b"  123456789 \r\n"), Some(123_456_789));
        assert_eq!(parse_ascii_i64(b"-42\n"), Some(-42));
        assert_eq!(parse_ascii_i64(b"+99"), Some(99));
        assert_eq!(parse_ascii_i64(b"9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_ascii_i64(b"-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_ascii_i64(b"9223372036854775808"), None);
        assert_eq!(parse_ascii_i64(b"-9223372036854775809"), None);
        assert_eq!(parse_ascii_i64(b""), None);
        assert_eq!(parse_ascii_i64(b"   \n"), None);
        assert_eq!(parse_ascii_i64(b"12a4"), None);
    }

    #[test]
    fn test_scan_mock_sysfs_wakeup_and_ffi() {
        let base = PathBuf::from(format!(
            "/tmp/suspend_rs_sysfs_wakeup_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create temp root");
        let _guard = TempDirGuard(base.clone());

        create_full_wakeup_dir(
            &base,
            "wakeup0",
            "qcom_rx_wakelock",
            [12, 34, 5, 1, 250, 9000, 1200, 555_555, 8400],
        );
        create_full_wakeup_dir(
            &base,
            "wakeup1",
            "alarmtimer.0.auto",
            [7, 7, 2, 0, 0, 150, 45, 444_444, 150],
        );

        let broken = base.join("wakeup_broken");
        fs::create_dir_all(&broken).expect("create broken subdir");
        write_attr(&broken, "name", "vanishing_ws\n");
        write_attr(&broken, "active_count", "3\n");

        create_full_wakeup_dir(
            &base,
            "other_device",
            "should_be_ignored",
            [1, 1, 0, 0, 10, 10, 10, 10, 10],
        );

        let path_str = base.to_str().expect("utf8 path");
        let mut collected: Vec<KernelWakeupSample> = Vec::new();
        let count = scan_wakeup_path(path_str.as_bytes(), |s| collected.push(*s));
        assert_eq!(count, 2);
        assert_eq!(collected.len(), 2);

        collected.sort_by(|a, b| a.name_bytes().cmp(b.name_bytes()));
        assert_eq!(collected[0].name_str(), Some("alarmtimer.0.auto"));
        assert!(!collected[0].is_active);
        assert_eq!(collected[1].name_str(), Some("qcom_rx_wakelock"));
        assert!(collected[1].is_active);

        let mut ffi_out = [KernelWakeupSample::default(); 4];
        let ffi_count = suspend_rs_scan_sysfs_wakeup(
            path_str.as_ptr(),
            path_str.len(),
            ffi_out.as_mut_ptr(),
            ffi_out.len(),
        );
        assert_eq!(ffi_count, 2);
        let mut ffi_slice = ffi_out[..ffi_count].to_vec();
        ffi_slice.sort_by(|a, b| a.name_bytes().cmp(b.name_bytes()));
        assert_eq!(ffi_slice, collected);
    }
}
