//! Zero-allocation, syscall-minimal kernel power I/O layer for `libsuspend_rs`.
//!
//! Replaces AOSP `SystemSuspend.cpp` sysfs helpers (`readWakeupCount`,
//! `writeWakeupCount`, `writeState`, `readLastResumeReason`,
//! `readWakeupReasons`, and `incSuspendCounter`/`decSuspendCounter` wakelock
//! token writes) using single-syscall `pread`/`pwrite` at offset 0.

use core::ffi::c_void;
use core::slice;

pub const SLEEP_STATE_MEM: &[u8] = b"mem";
pub const WAKEUP_COUNT_BUF_LEN: usize = 64;
pub const RESUME_REASON_BUF_LEN: usize = 512;
pub const MAX_RESUME_REASONS: usize = 32;

const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;

const EINTR: i32 = 4;
const EBADF: i32 = 9;
const EBUSY: i32 = 16;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[allow(dead_code)]
extern "C" {
    fn pread(fd: i32, buf: *mut c_void, count: usize, offset: i64) -> isize;
    fn pwrite(fd: i32, buf: *const c_void, count: usize, offset: i64) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut i32;

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    fn __errno_location() -> *mut i32;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendWriteStatus {
    Ok = 0,
    Busy = 1,
    Interrupted = 2,
    InvalidFd = 3,
    IoError = 4,
}

#[inline]
fn last_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        let ptr = __errno();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    unsafe {
        let ptr = __errno_location();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }
}

#[inline]
fn classify_write_result(ret: isize, expected: usize) -> SuspendWriteStatus {
    if ret < 0 {
        return match last_errno() {
            EBUSY => SuspendWriteStatus::Busy,
            EINTR => SuspendWriteStatus::Interrupted,
            EBADF => SuspendWriteStatus::InvalidFd,
            _ => SuspendWriteStatus::IoError,
        };
    }
    if (ret as usize) == expected {
        SuspendWriteStatus::Ok
    } else {
        SuspendWriteStatus::IoError
    }
}

#[inline]
fn pwrite_at_zero(fd: i32, bytes: &[u8]) -> SuspendWriteStatus {
    if fd < 0 {
        return SuspendWriteStatus::InvalidFd;
    }
    if bytes.is_empty() {
        return SuspendWriteStatus::IoError;
    }
    let ret = unsafe { pwrite(fd, bytes.as_ptr().cast::<c_void>(), bytes.len(), 0) };
    classify_write_result(ret, bytes.len())
}

#[inline]
fn is_trim_byte(b: u8) -> bool {
    b == 0 || b.is_ascii_whitespace()
}

pub fn read_wakeup_count_fd(fd: i32, out_buf: &mut [u8; 64]) -> Option<usize> {
    if fd < 0 {
        return None;
    }
    loop {
        let ret = unsafe { pread(fd, out_buf.as_mut_ptr().cast::<c_void>(), out_buf.len(), 0) };
        if ret < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return None;
        }
        let mut len = ret as usize;
        while len > 0 && is_trim_byte(out_buf[len - 1]) {
            len -= 1;
        }
        return if len == 0 { None } else { Some(len) };
    }
}

pub fn write_wakeup_count_fd(fd: i32, count_bytes: &[u8]) -> SuspendWriteStatus {
    pwrite_at_zero(fd, count_bytes)
}

pub fn write_sleep_state_fd(fd: i32, state: &[u8]) -> SuspendWriteStatus {
    pwrite_at_zero(fd, state)
}

pub fn write_wakelock_token_fd(fd: i32, name: &[u8]) -> SuspendWriteStatus {
    pwrite_at_zero(fd, name)
}

pub fn read_last_resume_reason_fd(fd: i32, out_buf: &mut [u8; 512]) -> usize {
    if fd < 0 {
        return 0;
    }
    loop {
        let ret = unsafe { pread(fd, out_buf.as_mut_ptr().cast::<c_void>(), out_buf.len(), 0) };
        if ret < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return 0;
        }
        return ret as usize;
    }
}

pub fn split_resume_reasons<'a>(raw: &'a [u8], out: &mut [&'a [u8]; 32]) -> usize {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let valid = &raw[..end];

    let mut count = 0usize;
    for line in valid.split(|&b| b == b'\n') {
        if count >= out.len() {
            break;
        }
        let mut start = 0usize;
        let mut stop = line.len();
        while start < stop && is_trim_byte(line[start]) {
            start += 1;
        }
        while stop > start && is_trim_byte(line[stop - 1]) {
            stop -= 1;
        }
        if start == stop {
            continue;
        }
        out[count] = &line[start..stop];
        count += 1;
    }
    count
}

#[inline]
fn clock_ms(clk_id: i32) -> i64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { clock_gettime(clk_id, &mut ts) };
    if rc != 0 {
        return -1;
    }
    ts.tv_sec
        .saturating_mul(1_000)
        .saturating_add(ts.tv_nsec / 1_000_000)
}

pub fn clock_boottime_ms() -> i64 {
    clock_ms(CLOCK_BOOTTIME)
}

pub fn clock_monotonic_ms() -> i64 {
    clock_ms(CLOCK_MONOTONIC)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_io_read_wakeup_count(
    fd: i32,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if out_buf.is_null() || out_cap == 0 {
        return -1;
    }
    let mut stack_buf = [0u8; WAKEUP_COUNT_BUF_LEN];
    let len = match read_wakeup_count_fd(fd, &mut stack_buf) {
        Some(n) => n,
        None => return -1,
    };
    if len > out_cap {
        return -1;
    }
    core::ptr::copy_nonoverlapping(stack_buf.as_ptr(), out_buf, len);
    if out_cap > len {
        *out_buf.add(len) = 0;
    }
    len as isize
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_io_write_wakeup_count(
    fd: i32,
    count_bytes: *const u8,
    len: usize,
) -> SuspendWriteStatus {
    if count_bytes.is_null() || len == 0 {
        return SuspendWriteStatus::IoError;
    }
    let data = slice::from_raw_parts(count_bytes, len);
    write_wakeup_count_fd(fd, data)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_io_write_state(
    fd: i32,
    state: *const u8,
    len: usize,
) -> SuspendWriteStatus {
    if state.is_null() || len == 0 {
        return SuspendWriteStatus::IoError;
    }
    let data = slice::from_raw_parts(state, len);
    write_sleep_state_fd(fd, data)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_io_read_resume_reason(
    fd: i32,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let mut stack_buf = [0u8; RESUME_REASON_BUF_LEN];
    let n = read_last_resume_reason_fd(fd, &mut stack_buf);
    if n == 0 {
        return 0;
    }
    let copied = n.min(out_cap);
    core::ptr::copy_nonoverlapping(stack_buf.as_ptr(), out_buf, copied);
    if out_cap > copied {
        *out_buf.add(copied) = 0;
    }
    copied
}

#[no_mangle]
pub extern "C" fn suspend_rs_io_boottime_ms() -> i64 {
    clock_boottime_ms()
}

#[no_mangle]
pub extern "C" fn suspend_rs_io_monotonic_ms() -> i64 {
    clock_monotonic_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFile {
        path: PathBuf,
        file: File,
    }

    impl TempFile {
        fn create(tag: &str, initial: &[u8]) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "suspend_io_{}_{}_{}.tmp",
                tag,
                std::process::id(),
                seq
            ));
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .expect("failed to create temp file");
            if !initial.is_empty() {
                file.write_all(initial).expect("failed to seed temp file");
                file.flush().expect("failed to flush temp file");
            }
            Self { path, file }
        }

        fn fd(&self) -> i32 {
            self.file.as_raw_fd()
        }

        fn read_all(&self) -> Vec<u8> {
            fs::read(&self.path).expect("failed to read temp file")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn test_read_write_and_split_reasons() {
        let tf = TempFile::create("wakeup_count", b"4291\n\0  ");
        let mut buf = [0u8; 64];
        let n = read_wakeup_count_fd(tf.fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"4291");

        let tf_w = TempFile::create("write_wc", b"");
        assert_eq!(write_wakeup_count_fd(tf_w.fd(), b"1337"), SuspendWriteStatus::Ok);
        assert_eq!(tf_w.read_all(), b"1337");

        let state = TempFile::create("state", b"");
        assert_eq!(write_sleep_state_fd(state.fd(), SLEEP_STATE_MEM), SuspendWriteStatus::Ok);
        assert_eq!(state.read_all(), b"mem");

        let raw = b"  192:qcom,glink-smem  \n\nAbort: Pending Wakeup Sources: NETLINK  \n\t244:pmic_rtc\t\n";
        let mut out: [&[u8]; 32] = [&[]; 32];
        let count = split_resume_reasons(raw, &mut out);
        assert_eq!(count, 3);
        assert_eq!(out[0], b"192:qcom,glink-smem");
        assert_eq!(out[1], b"Abort: Pending Wakeup Sources: NETLINK");
        assert_eq!(out[2], b"244:pmic_rtc");

        assert!(clock_boottime_ms() >= 0);
        assert!(clock_monotonic_ms() >= 0);
    }
}
