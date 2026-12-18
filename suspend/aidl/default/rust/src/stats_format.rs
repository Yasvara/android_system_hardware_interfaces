// Copyright (C) 2026 Yasvara OS
//
// Zero-allocation /sys/power/suspend_stats reader and single-buffer
// dumpsys formatter for android.system.suspend-service (libsuspend_rs).
// Zero external crate dependencies (std / core only, Rust Edition 2021).

use core::ffi::{c_char, c_void};
use core::fmt::Write as _;
use core::ptr;
use core::slice;
use core::str;

pub const KERNEL_STAT_STR_LEN: usize = 64;
const MAX_DIR_PATH_LEN: usize = 256;

const O_RDONLY: i32 = 0;
const O_CLOEXEC: i32 = 0o2000000;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_DIRECTORY: i32 = 0o040000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECTORY: i32 = 0o200000;

#[cfg(target_pointer_width = "64")]
type OffT = i64;
#[cfg(target_pointer_width = "32")]
type OffT = i32;

extern "C" {
    fn open(pathname: *const c_char, flags: i32, ...) -> i32;
    fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
    fn pread(fd: i32, buf: *mut c_void, count: usize, offset: OffT) -> isize;
    fn close(fd: i32) -> i32;
}

struct OwnedFd(i32);

impl OwnedFd {
    #[inline]
    fn as_raw(&self) -> i32 {
        self.0
    }
}

impl Drop for OwnedFd {
    #[inline]
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelSuspendStatsC {
    pub success: i32,
    pub fail: i32,
    pub failed_freeze: i32,
    pub failed_prepare: i32,
    pub failed_suspend: i32,
    pub failed_suspend_late: i32,
    pub failed_suspend_noirq: i32,
    pub failed_resume: i32,
    pub failed_resume_early: i32,
    pub failed_resume_noirq: i32,
    pub last_failed_errno: i32,
    pub last_failed_dev: [u8; KERNEL_STAT_STR_LEN],
    pub last_failed_step: [u8; KERNEL_STAT_STR_LEN],
}

impl Default for KernelSuspendStatsC {
    #[inline]
    fn default() -> Self {
        Self {
            success: 0,
            fail: 0,
            failed_freeze: 0,
            failed_prepare: 0,
            failed_suspend: 0,
            failed_suspend_late: 0,
            failed_suspend_noirq: 0,
            failed_resume: 0,
            failed_resume_early: 0,
            failed_resume_noirq: 0,
            last_failed_errno: 0,
            last_failed_dev: [0u8; KERNEL_STAT_STR_LEN],
            last_failed_step: [0u8; KERNEL_STAT_STR_LEN],
        }
    }
}

impl KernelSuspendStatsC {
    #[inline]
    pub fn last_failed_dev_str(&self) -> &str {
        cstr_buf_to_str(&self.last_failed_dev)
    }

    #[inline]
    pub fn last_failed_step_str(&self) -> &str {
        cstr_buf_to_str(&self.last_failed_step)
    }
}

#[inline]
fn cstr_buf_to_str(buf: &[u8; KERNEL_STAT_STR_LEN]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    str::from_utf8(&buf[..len]).unwrap_or("")
}

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if is_ascii_ws(first) {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if is_ascii_ws(last) {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn parse_i32_ascii(raw: &[u8]) -> Option<i32> {
    let bytes = trim_ascii(raw);
    if bytes.is_empty() {
        return None;
    }

    let (neg, digits) = match bytes[0] {
        b'-' => (true, &bytes[1..]),
        b'+' => (false, &bytes[1..]),
        _ => (false, bytes),
    };

    if digits.is_empty() {
        return None;
    }

    let mut acc: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            if is_ascii_ws(b) {
                break;
            }
            return None;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as i64);
        if acc > (i32::MAX as i64) + 1 {
            break;
        }
    }

    let signed = if neg { -acc } else { acc };
    Some(signed.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
}

#[inline]
fn read_stat_file<'a>(dirfd: i32, name_cstr: &[u8], buf: &'a mut [u8; 64]) -> Option<&'a [u8]> {
    debug_assert!(name_cstr.ends_with(b"\0"));
    let fd = unsafe { openat(dirfd, name_cstr.as_ptr().cast::<c_char>(), O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let _guard = OwnedFd(fd);

    let n = unsafe { pread(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len(), 0) };
    if n <= 0 {
        return None;
    }
    Some(&buf[..(n as usize).min(buf.len())])
}

#[inline]
fn read_stat_i32(dirfd: i32, name_cstr: &[u8], buf: &mut [u8; 64]) -> i32 {
    read_stat_file(dirfd, name_cstr, buf)
        .and_then(parse_i32_ascii)
        .unwrap_or(0)
}

#[inline]
fn read_stat_str(
    dirfd: i32,
    name_cstr: &[u8],
    buf: &mut [u8; 64],
    dst: &mut [u8; KERNEL_STAT_STR_LEN],
) {
    dst.fill(0);
    if let Some(raw) = read_stat_file(dirfd, name_cstr, buf) {
        let trimmed = trim_ascii(raw);
        let copy_len = trimmed.len().min(KERNEL_STAT_STR_LEN - 1);
        dst[..copy_len].copy_from_slice(&trimmed[..copy_len]);
        dst[copy_len] = 0;
    }
}

fn read_kernel_suspend_stats_dir_checked(dir_path_cstr: &[u8]) -> Option<KernelSuspendStatsC> {
    if dir_path_cstr.is_empty() {
        return None;
    }

    let mut path_stack = [0u8; MAX_DIR_PATH_LEN];
    let path_ptr = if dir_path_cstr.last() == Some(&0) {
        dir_path_cstr.as_ptr()
    } else {
        if dir_path_cstr.len() >= MAX_DIR_PATH_LEN {
            return None;
        }
        path_stack[..dir_path_cstr.len()].copy_from_slice(dir_path_cstr);
        path_stack[dir_path_cstr.len()] = 0;
        path_stack.as_ptr()
    };

    let dirfd = unsafe { open(path_ptr.cast::<c_char>(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if dirfd < 0 {
        return None;
    }
    let dir_guard = OwnedFd(dirfd);
    let fd = dir_guard.as_raw();

    let mut buf = [0u8; 64];
    let mut stats = KernelSuspendStatsC::default();

    stats.success = read_stat_i32(fd, b"success\0", &mut buf);
    stats.fail = read_stat_i32(fd, b"fail\0", &mut buf);
    stats.failed_freeze = read_stat_i32(fd, b"failed_freeze\0", &mut buf);
    stats.failed_prepare = read_stat_i32(fd, b"failed_prepare\0", &mut buf);
    stats.failed_suspend = read_stat_i32(fd, b"failed_suspend\0", &mut buf);
    stats.failed_suspend_late = read_stat_i32(fd, b"failed_suspend_late\0", &mut buf);
    stats.failed_suspend_noirq = read_stat_i32(fd, b"failed_suspend_noirq\0", &mut buf);
    stats.failed_resume = read_stat_i32(fd, b"failed_resume\0", &mut buf);
    stats.failed_resume_early = read_stat_i32(fd, b"failed_resume_early\0", &mut buf);
    stats.failed_resume_noirq = read_stat_i32(fd, b"failed_resume_noirq\0", &mut buf);
    stats.last_failed_errno = read_stat_i32(fd, b"last_failed_errno\0", &mut buf);
    read_stat_str(fd, b"last_failed_dev\0", &mut buf, &mut stats.last_failed_dev);
    read_stat_str(fd, b"last_failed_step\0", &mut buf, &mut stats.last_failed_step);

    Some(stats)
}

pub fn read_kernel_suspend_stats_dir(dir_path_cstr: &[u8]) -> KernelSuspendStatsC {
    read_kernel_suspend_stats_dir_checked(dir_path_cstr).unwrap_or_default()
}

pub fn format_suspend_stats_summary(stats: &KernelSuspendStatsC, out: &mut String) {
    out.reserve(384);
    let _ = writeln!(out, "----- Suspend Stats -----");
    let _ = writeln!(out, "success: {}", stats.success);
    let _ = writeln!(out, "fail: {}", stats.fail);
    let _ = writeln!(out, "failed_freeze: {}", stats.failed_freeze);
    let _ = writeln!(out, "failed_prepare: {}", stats.failed_prepare);
    let _ = writeln!(out, "failed_suspend: {}", stats.failed_suspend);
    let _ = writeln!(out, "failed_suspend_late: {}", stats.failed_suspend_late);
    let _ = writeln!(out, "failed_suspend_noirq: {}", stats.failed_suspend_noirq);
    let _ = writeln!(out, "failed_resume: {}", stats.failed_resume);
    let _ = writeln!(out, "failed_resume_early: {}", stats.failed_resume_early);
    let _ = writeln!(out, "failed_resume_noirq: {}", stats.failed_resume_noirq);
    let _ = writeln!(out, "last_failed_dev: {}", stats.last_failed_dev_str());
    let _ = writeln!(out, "last_failed_errno: {}", stats.last_failed_errno);
    let _ = writeln!(out, "last_failed_step: {}", stats.last_failed_step_str());
    let _ = writeln!(out, "----- End Suspend Stats -----");
}

pub fn format_wakelock_header(out: &mut String) {
    out.reserve(160);
    let _ = writeln!(
        out,
        "{:<32} {:<8} {:<8} {:<8} {:<12} {:<12} {:<12} {:<12} {:<12} {:<12} {:<20} {:<12}",
        "NAME",
        "PID",
        "TYPE",
        "ACTIVE",
        "ACTIVE COUNT",
        "TOTAL TIME",
        "MAX TIME",
        "EVENT COUNT",
        "WAKEUP COUNT",
        "EXPIRE COUNT",
        "PREVENT SUSPEND TIME",
        "LAST CHANGE"
    );
}

#[allow(clippy::too_many_arguments)]
pub fn format_wakelock_row(
    name: &str,
    pid: i32,
    is_kernel: bool,
    is_active: bool,
    active_count: i64,
    total_time_ms: i64,
    max_time_ms: i64,
    event_count: i64,
    wakeup_count: i64,
    expire_count: i64,
    prevent_suspend_time_ms: i64,
    last_change_ms: i64,
    out: &mut String,
) {
    out.reserve(160);
    let wl_type = if is_kernel { "Kernel" } else { "Native" };
    let active_str = if is_active { "Active" } else { "Inactive" };

    if is_kernel {
        let _ = writeln!(
            out,
            "{:<32} {:<8} {:<8} {:<8} {:<12} {:<12} {:<12} {:<12} {:<12} {:<12} {:<20} {:<12}",
            name,
            "---",
            wl_type,
            active_str,
            active_count,
            total_time_ms,
            max_time_ms,
            event_count,
            wakeup_count,
            expire_count,
            prevent_suspend_time_ms,
            last_change_ms
        );
    } else {
        let _ = writeln!(
            out,
            "{:<32} {:<8} {:<8} {:<8} {:<12} {:<12} {:<12} {:<12} {:<12} {:<12} {:<20} {:<12}",
            name,
            pid,
            wl_type,
            active_str,
            active_count,
            total_time_ms,
            max_time_ms,
            "---",
            "---",
            "---",
            "---",
            last_change_ms
        );
    }
}

pub fn format_wakeup_row(name: &str, count: i64, out: &mut String) {
    out.reserve(name.len() + 32);
    let _ = writeln!(out, "{:<40} {}", name, count);
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_read_kernel_suspend_stats(
    dir_path: *const u8,
    dir_path_len: usize,
    out_stats: *mut KernelSuspendStatsC,
) -> bool {
    if dir_path.is_null() || dir_path_len == 0 || out_stats.is_null() {
        return false;
    }
    let path_slice = slice::from_raw_parts(dir_path, dir_path_len);
    match read_kernel_suspend_stats_dir_checked(path_slice) {
        Some(stats) => {
            ptr::write(out_stats, stats);
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_format_suspend_stats(
    stats: *const KernelSuspendStatsC,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if stats.is_null() {
        return 0;
    }
    let mut formatted = String::with_capacity(384);
    format_suspend_stats_summary(&*stats, &mut formatted);
    let bytes = formatted.as_bytes();

    if out_buf.is_null() || out_cap == 0 {
        return bytes.len();
    }

    let copy_len = bytes.len().min(out_cap - 1);
    ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, copy_len);
    *out_buf.add(copy_len) = 0;
    copy_len
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir()
                .join(format!("suspend_rs_stats_test_{}_{}_{}", tag, pid, seq))
                .join("suspend_stats");
            fs::create_dir_all(&path).expect("failed to create mock suspend_stats dir");
            Self { path }
        }

        fn write_file(&self, name: &str, content: &str) {
            fs::write(self.path.join(name), content).expect("failed to write mock stat file");
        }

        fn path_cstr_bytes(&self) -> Vec<u8> {
            let mut v = self.path.to_string_lossy().as_bytes().to_vec();
            v.push(0);
            v
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if let Some(parent) = self.path.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
    }

    #[test]
    fn test_read_all_13_and_ffi_round_trip() {
        let dir = TempDirGuard::new("all13");
        dir.write_file("success", "128\n");
        dir.write_file("fail", "7\n");
        dir.write_file("failed_freeze", "1\n");
        dir.write_file("failed_prepare", "2\n");
        dir.write_file("failed_suspend", "3\n");
        dir.write_file("failed_suspend_late", "4\n");
        dir.write_file("failed_suspend_noirq", "5\n");
        dir.write_file("failed_resume", "6\n");
        dir.write_file("failed_resume_early", "8\n");
        dir.write_file("failed_resume_noirq", "9\n");
        dir.write_file("last_failed_dev", "  qcom-rpmh-rsc\n");
        dir.write_file("last_failed_errno", "-16\n");
        dir.write_file("last_failed_step", "suspend_noirq\n");

        let path_bytes = dir.path_cstr_bytes();
        let mut stats = KernelSuspendStatsC::default();
        assert!(unsafe {
            suspend_rs_read_kernel_suspend_stats(path_bytes.as_ptr(), path_bytes.len(), &mut stats)
        });
        assert_eq!(stats.success, 128);
        assert_eq!(stats.fail, 7);
        assert_eq!(stats.last_failed_errno, -16);
        assert_eq!(stats.last_failed_dev_str(), "qcom-rpmh-rsc");
        assert_eq!(stats.last_failed_step_str(), "suspend_noirq");

        let required = unsafe { suspend_rs_format_suspend_stats(&stats, ptr::null_mut(), 0) };
        let mut buf = vec![0u8; required + 1];
        let written = unsafe { suspend_rs_format_suspend_stats(&stats, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(written, required);
        assert_eq!(buf[written], 0);
        let text = str::from_utf8(&buf[..written]).unwrap();
        assert!(text.contains("success: 128\n"));
        assert!(text.contains("last_failed_dev: qcom-rpmh-rsc\n"));
    }
}
