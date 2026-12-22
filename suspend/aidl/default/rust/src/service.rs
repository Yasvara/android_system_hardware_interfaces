// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// Pure Rust binary entry point for android.system.suspend-service.
// Target: SM8735 (ARMv9.2, NEON/CRC/LSE only — strictly 0 SVE/SVE2).
// Fixes the C++ 1,065-1,345 pinned sysfs wakeup FD leak by scanning
// `/sys/class/wakeup` on demand via `suspend_core::sysfs_wakeup::scan_wakeup_dir_fd`.

use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use android_system_suspend::aidl::android::system::suspend::ISystemSuspend::{
    BnSystemSuspend, ISystemSuspend,
};
use android_system_suspend::aidl::android::system::suspend::IWakeLock::{BnWakeLock, IWakeLock};
use android_system_suspend::aidl::android::system::suspend::WakeLockType::WakeLockType;
use android_system_suspend_control::aidl::android::system::suspend::ISuspendCallback::ISuspendCallback;
use android_system_suspend_control::aidl::android::system::suspend::ISuspendControlService::{
    BnSuspendControlService, ISuspendControlService,
};
use android_system_suspend_control::aidl::android::system::suspend::IWakelockCallback::IWakelockCallback;
use android_system_suspend_control_internal::aidl::android::system::suspend::internal::AggregatedKernelWakelockInfo::AggregatedKernelWakelockInfo;
use android_system_suspend_control_internal::aidl::android::system::suspend::internal::ISuspendControlServiceInternal::{
    BnSuspendControlServiceInternal, ISuspendControlServiceInternal, WAKE_LOCK_INFO_ACTIVE_COUNT,
    WAKE_LOCK_INFO_ACTIVE_TIME, WAKE_LOCK_INFO_ALL_FIELDS, WAKE_LOCK_INFO_EVENT_COUNT,
    WAKE_LOCK_INFO_EXPIRE_COUNT, WAKE_LOCK_INFO_IS_ACTIVE, WAKE_LOCK_INFO_IS_KERNEL_WAKELOCK,
    WAKE_LOCK_INFO_LAST_CHANGE, WAKE_LOCK_INFO_MAX_TIME, WAKE_LOCK_INFO_PID,
    WAKE_LOCK_INFO_PREVENT_SUSPEND_TIME, WAKE_LOCK_INFO_TOTAL_TIME, WAKE_LOCK_INFO_WAKEUP_COUNT,
};
use android_system_suspend_control_internal::aidl::android::system::suspend::internal::SuspendInfo::SuspendInfo;
use android_system_suspend_control_internal::aidl::android::system::suspend::internal::WakeLockInfo::WakeLockInfo;
use android_system_suspend_control_internal::aidl::android::system::suspend::internal::WakeupInfo::WakeupInfo;
use binder::{
    BinderFeatures, DeathRecipient, ExceptionCode, IBinder, Interface, ProcessState, SpIBinder,
    Status, StatusCode, Strong, ThreadState,
};
use suspend_core::backoff::{
    BackoffController, SleepTimeConfigC, DEFAULT_BACKOFF_THRESHOLD_COUNT,
    DEFAULT_BASE_SLEEP_TIME_MS, DEFAULT_FAILED_SUSPEND_BACKOFF_ENABLED, DEFAULT_MAX_SLEEP_TIME_MS,
    DEFAULT_SHORT_SUSPEND_BACKOFF_ENABLED, DEFAULT_SHORT_SUSPEND_THRESHOLD_MS,
    DEFAULT_SLEEP_TIME_SCALE_FACTOR,
};
use suspend_core::control_state::{SuspendCallbackRegistry, WakelockCallbackRegistry};
use suspend_core::histogram::SuspendInfoHistogramEngine;
use suspend_core::stats_format::{
    format_suspend_stats_summary, format_wakelock_header, format_wakelock_row,
    read_kernel_suspend_stats_dir,
};
use suspend_core::suspend_io::{
    clock_boottime_ms, clock_monotonic_ms, read_last_resume_reason_fd, read_wakeup_count_fd,
    split_resume_reasons, write_sleep_state_fd, write_wakeup_count_fd, RESUME_REASON_BUF_LEN,
    SLEEP_STATE_MEM, SuspendWriteStatus, WAKEUP_COUNT_BUF_LEN,
};
use suspend_core::sysfs_wakeup::{scan_wakeup_dir_fd, KernelWakeupSample};
use suspend_core::wakelock_atomic::{AtomicSuspendCounter, AtomicSuspendState};
use suspend_core::wakelock_table::{WakeLockInfoC, WakeLockTable};
use suspend_core::wakeup_list::{WakeupInfoC, WakeupListEngine};

const STATS_CAPACITY: usize = 1000;
const SYS_POWER_WAKEUP_COUNT: &str = "/sys/power/wakeup_count";
const SYS_POWER_STATE: &str = "/sys/power/state";
const SYS_CLASS_WAKEUP: &str = "/sys/class/wakeup";
const SYS_POWER_SUSPEND_STATS: &[u8] = b"/sys/power/suspend_stats\0";
const SYS_KERNEL_WAKEUP_REASONS: &str = "/sys/kernel/wakeup_reasons/last_resume_reason";

const SUSPEND_DURATION_BOUNDS_MS: [i64; 5] = [1000, 2500, 4000, 7000, 12000];
const CONSECUTIVE_BAD_SUSPEND_BOUNDS: [i64; 4] = [2, 4, 7, 11];
const MAX_CALLBACK_SNAPSHOT: usize = 256;

const DUMP_USAGE: &str = "\nUsage: adb shell dumpsys suspend_control_internal [option]\n\n\
   Options:\n\
       --wakelocks        : returns wakelock stats.\n\
       --wakeups          : returns wakeup stats.\n\
       --kernel_suspends  : returns suspend success/error stats from the kernel\n\
       --suspend_controls : returns suspend control stats\n\
       --all or -a        : returns all stats.\n\
       --help or -h       : prints this message.\n\n\
   Note: All stats are returned if no or (an\n\
         invalid) option is specified.\n\n";

struct SuspendFds {
    wakeup_count_fd: i32,
    state_fd: i32,
    wakeup_reasons_fd: i32,
    _owned_files: Vec<File>,
    _blocking_pair: Option<(UnixStream, UnixStream)>,
}

impl SuspendFds {
    fn open_default() -> Self {
        let mut owned_files = Vec::with_capacity(3);
        let wakeup_count = OpenOptions::new()
            .read(true)
            .write(true)
            .open(SYS_POWER_WAKEUP_COUNT)
            .ok();
        let state = OpenOptions::new()
            .read(true)
            .write(true)
            .open(SYS_POWER_STATE)
            .ok();
        let wakeup_reasons = OpenOptions::new()
            .read(true)
            .open(SYS_KERNEL_WAKEUP_REASONS)
            .ok();

        let (wakeup_count_fd, state_fd, blocking_pair) = match (wakeup_count, state) {
            (Some(wc), Some(st)) => {
                let wc_fd = wc.as_raw_fd();
                let st_fd = st.as_raw_fd();
                owned_files.push(wc);
                owned_files.push(st);
                (wc_fd, st_fd, None)
            }
            _ => {
                let (a, b) = UnixStream::pair().expect("failed to create blocking socketpair");
                let a_fd = a.as_raw_fd();
                let b_fd = b.as_raw_fd();
                (a_fd, b_fd, Some((a, b)))
            }
        };

        let wakeup_reasons_fd = match wakeup_reasons {
            Some(wr) => {
                let fd = wr.as_raw_fd();
                owned_files.push(wr);
                fd
            }
            None => -1,
        };

        Self {
            wakeup_count_fd,
            state_fd,
            wakeup_reasons_fd,
            _owned_files: owned_files,
            _blocking_pair: blocking_pair,
        }
    }
}

struct AutosuspendTokenEntry {
    _binder: SpIBinder,
    _death_recipient: DeathRecipient,
}

struct SuspendCallbackEntry {
    callback: Strong<dyn ISuspendCallback>,
    _death_recipient: DeathRecipient,
}

struct WakelockCallbackEntry {
    callback: Strong<dyn IWakelockCallback>,
    _death_recipient: DeathRecipient,
}

struct ControlCallbacks {
    next_token: AtomicU64,
    suspend_registry: Mutex<SuspendCallbackRegistry>,
    suspend_entries: Mutex<HashMap<u64, SuspendCallbackEntry>>,
    wakelock_registry: Mutex<WakelockCallbackRegistry>,
    wakelock_entries: Mutex<HashMap<u64, WakelockCallbackEntry>>,
}

impl ControlCallbacks {
    fn new() -> Self {
        Self {
            next_token: AtomicU64::new(1),
            suspend_registry: Mutex::new(SuspendCallbackRegistry::new()),
            suspend_entries: Mutex::new(HashMap::new()),
            wakelock_registry: Mutex::new(WakelockCallbackRegistry::new()),
            wakelock_entries: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_token(&self) -> u64 {
        self.next_token.fetch_add(1, Ordering::Relaxed)
    }

    fn register_suspend_callback(
        self: &Arc<Self>,
        callback: Strong<dyn ISuspendCallback>,
    ) -> bool {
        let token = self.alloc_token();
        let mut binder_obj = callback.as_binder();
        let weak_self = Arc::downgrade(self);
        let mut recipient = DeathRecipient::new(move || {
            if let Some(cbs) = weak_self.upgrade() {
                cbs.remove_suspend_token(token);
            }
        });

        if binder_obj.is_remote() && binder_obj.link_to_death(&mut recipient).is_err() {
            return false;
        }

        let mut reg = self.suspend_registry.lock().unwrap();
        if !reg.register(token) {
            return false;
        }
        drop(reg);

        self.suspend_entries.lock().unwrap().insert(
            token,
            SuspendCallbackEntry {
                callback,
                _death_recipient: recipient,
            },
        );
        true
    }

    fn remove_suspend_token(&self, token: u64) {
        self.suspend_registry.lock().unwrap().unregister(token);
        self.suspend_entries.lock().unwrap().remove(&token);
    }

    fn register_wakelock_callback(
        self: &Arc<Self>,
        callback: Strong<dyn IWakelockCallback>,
        name: &str,
    ) -> bool {
        if name.is_empty() {
            return false;
        }

        let token = self.alloc_token();
        let mut binder_obj = callback.as_binder();
        let weak_self = Arc::downgrade(self);
        let mut recipient = DeathRecipient::new(move || {
            if let Some(cbs) = weak_self.upgrade() {
                cbs.remove_wakelock_token(token);
            }
        });

        if binder_obj.is_remote() && binder_obj.link_to_death(&mut recipient).is_err() {
            return false;
        }

        let mut reg = self.wakelock_registry.lock().unwrap();
        if !reg.register(token, name.as_bytes()) {
            return false;
        }
        drop(reg);

        self.wakelock_entries.lock().unwrap().insert(
            token,
            WakelockCallbackEntry {
                callback,
                _death_recipient: recipient,
            },
        );
        true
    }

    fn remove_wakelock_token(&self, token: u64) {
        self.wakelock_registry
            .lock()
            .unwrap()
            .unregister_token(token);
        self.wakelock_entries.lock().unwrap().remove(&token);
    }

    fn notify_wakelock(&self, name: &str, is_acquired: bool) {
        let mut tokens = [0u64; MAX_CALLBACK_SNAPSHOT];
        let count = {
            let reg = self.wakelock_registry.lock().unwrap();
            reg.collect_targets(name.as_bytes(), &mut tokens)
        };
        if count == 0 {
            return;
        }

        let targets: Vec<Strong<dyn IWakelockCallback>> = {
            let entries = self.wakelock_entries.lock().unwrap();
            tokens[..count]
                .iter()
                .filter_map(|t| entries.get(t).map(|e| e.callback.clone()))
                .collect()
        };

        for cb in targets {
            if is_acquired {
                let _ = cb.notifyAcquired();
            } else {
                let _ = cb.notifyReleased();
            }
        }
    }

    fn notify_wakeup(&self, success: bool, wakeup_reasons: &[String]) {
        let mut tokens = [0u64; MAX_CALLBACK_SNAPSHOT];
        let count = {
            let reg = self.suspend_registry.lock().unwrap();
            reg.snapshot_tokens(&mut tokens)
        };
        if count == 0 {
            return;
        }

        let targets: Vec<Strong<dyn ISuspendCallback>> = {
            let entries = self.suspend_entries.lock().unwrap();
            tokens[..count]
                .iter()
                .filter_map(|t| entries.get(t).map(|e| e.callback.clone()))
                .collect()
        };

        for cb in targets {
            let _ = cb.notifyWakeup(success, wakeup_reasons);
        }
    }
}

struct SuspendStatsState {
    backoff: BackoffController,
    duration_hist: SuspendInfoHistogramEngine,
    bad_streak_hist: SuspendInfoHistogramEngine,
}

impl SuspendStatsState {
    fn new(cfg: SleepTimeConfigC) -> Self {
        Self {
            backoff: BackoffController::new(cfg),
            duration_hist: SuspendInfoHistogramEngine::new(&SUSPEND_DURATION_BOUNDS_MS),
            bad_streak_hist: SuspendInfoHistogramEngine::new(&CONSECUTIVE_BAD_SUSPEND_BOUNDS),
        }
    }

    fn to_aidl(&self) -> SuspendInfo {
        let info = self.backoff.suspend_info();
        SuspendInfo {
            suspendAttemptCount: info.suspend_attempt_count,
            failedSuspendCount: info.failed_suspend_count,
            shortSuspendCount: info.short_suspend_count,
            suspendTimeMillis: info.suspend_time_ms,
            shortSuspendTimeMillis: info.short_suspend_time_ms,
            suspendOverheadTimeMillis: 0,
            failedSuspendOverheadTimeMillis: info.failed_suspend_time_ms,
            newBackoffCount: info.new_backoff_count,
            backoffContinueCount: info.backoff_continue_count,
            sleepTimeMillis: info.sleep_time_ms,
            suspendDurationMillisBins: self.duration_hist.bin_counts().to_vec(),
            consecutiveBadSuspendBins: self.bad_streak_hist.bin_counts().to_vec(),
            maxBackoffContinuations: 0,
            newBadSuspends: info.new_backoff_count,
            earlyRecoveryBadSuspends: 0,
            breakEvenMillis: 0,
        }
    }
}

struct SystemSuspendCore {
    fds: SuspendFds,
    counter: AtomicSuspendCounter,
    state: AtomicSuspendState,
    counter_lock: Mutex<()>,
    counter_condvar: Condvar,
    autosuspend_tokens: Mutex<HashMap<u64, AutosuspendTokenEntry>>,
    next_autosuspend_token: AtomicU64,
    autosuspend_thread_started: AtomicBool,
    wakelocks: Mutex<WakeLockTable>,
    wakeups: Mutex<WakeupListEngine>,
    stats: Mutex<SuspendStatsState>,
    callbacks: Arc<ControlCallbacks>,
    kernel_wl_duration_ns: AtomicU64,
}

impl SystemSuspendCore {
    fn new(callbacks: Arc<ControlCallbacks>) -> Arc<Self> {
        let cfg = SleepTimeConfigC {
            base_sleep_time_ms: DEFAULT_BASE_SLEEP_TIME_MS,
            max_sleep_time_ms: DEFAULT_MAX_SLEEP_TIME_MS,
            sleep_time_scale_factor: DEFAULT_SLEEP_TIME_SCALE_FACTOR,
            backoff_threshold: DEFAULT_BACKOFF_THRESHOLD_COUNT,
            short_suspend_threshold_ms: DEFAULT_SHORT_SUSPEND_THRESHOLD_MS,
            short_suspend_backoff_enabled: DEFAULT_SHORT_SUSPEND_BACKOFF_ENABLED,
            failed_suspend_backoff_enabled: DEFAULT_FAILED_SUSPEND_BACKOFF_ENABLED,
        };

        Arc::new(Self {
            fds: SuspendFds::open_default(),
            counter: AtomicSuspendCounter::new(),
            state: AtomicSuspendState::new(),
            counter_lock: Mutex::new(()),
            counter_condvar: Condvar::new(),
            autosuspend_tokens: Mutex::new(HashMap::new()),
            next_autosuspend_token: AtomicU64::new(1),
            autosuspend_thread_started: AtomicBool::new(false),
            wakelocks: Mutex::new(WakeLockTable::new(STATS_CAPACITY)),
            wakeups: Mutex::new(WakeupListEngine::new(STATS_CAPACITY)),
            stats: Mutex::new(SuspendStatsState::new(cfg)),
            callbacks,
            kernel_wl_duration_ns: AtomicU64::new(0),
        })
    }

    fn inc_suspend_counter(&self, name: &str) {
        let (_new_count, from_zero) = self.counter.inc_suspend_counter();
        if from_zero {
            let _guard = self.counter_lock.lock().unwrap();
            self.counter_condvar.notify_all();
        }
        self.callbacks.notify_wakelock(name, true);
    }

    fn dec_suspend_counter(&self, name: &str) {
        let (_new_count, reached_zero) = self.counter.dec_suspend_counter();
        if reached_zero {
            let _guard = self.counter_lock.lock().unwrap();
            self.counter_condvar.notify_all();
        }
        self.callbacks.notify_wakelock(name, false);
    }

    fn update_wakelock_acquire(&self, name: &str, pid: i32) {
        let now_ms = clock_monotonic_ms().max(0);
        self.wakelocks
            .lock()
            .unwrap()
            .update_on_acquire(name.as_bytes(), pid, now_ms);
    }

    fn update_wakelock_release(&self, name: &str, pid: i32) {
        let now_ms = clock_monotonic_ms().max(0);
        self.wakelocks
            .lock()
            .unwrap()
            .update_on_release(name.as_bytes(), pid, now_ms);
    }

    fn enable_autosuspend(self: &Arc<Self>, token: &SpIBinder) -> bool {
        let id = self.next_autosuspend_token.fetch_add(1, Ordering::Relaxed);
        let mut token_binder = token.clone();
        let weak_self = Arc::downgrade(self);
        let mut recipient = DeathRecipient::new(move || {
            if let Some(core) = weak_self.upgrade() {
                core.on_autosuspend_token_died(id);
            }
        });

        if token_binder.is_remote() && token_binder.link_to_death(&mut recipient).is_err() {
            return false;
        }

        let mut tokens = self.autosuspend_tokens.lock().unwrap();
        tokens.insert(
            id,
            AutosuspendTokenEntry {
                _binder: token_binder,
                _death_recipient: recipient,
            },
        );
        drop(tokens);

        let _ = self.state.set_autosuspend_enabled(true);
        self.ensure_autosuspend_thread();
        let _guard = self.counter_lock.lock().unwrap();
        self.counter_condvar.notify_all();
        true
    }

    fn on_autosuspend_token_died(&self, id: u64) {
        let empty = {
            let mut tokens = self.autosuspend_tokens.lock().unwrap();
            tokens.remove(&id);
            tokens.is_empty()
        };
        if empty {
            let _ = self.state.set_autosuspend_enabled(false);
            let _guard = self.counter_lock.lock().unwrap();
            self.counter_condvar.notify_all();
        }
    }

    fn ensure_autosuspend_thread(self: &Arc<Self>) {
        if self
            .autosuspend_thread_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let core = Arc::clone(self);
            let _ = thread::Builder::new()
                .name("suspend-loop".to_string())
                .spawn(move || core.autosuspend_loop());
        }
    }

    fn autosuspend_loop(self: Arc<Self>) {
        loop {
            {
                let mut guard = self.counter_lock.lock().unwrap();
                while !self.state.is_autosuspend_enabled() || self.counter.is_suspend_blocked() {
                    guard = self.counter_condvar.wait(guard).unwrap();
                }
            }

            if !self.state.try_enter_preparing() {
                thread::sleep(Duration::from_millis(10));
                continue;
            }

            let mut wakeup_buf = [0u8; WAKEUP_COUNT_BUF_LEN];
            let Some(len) = read_wakeup_count_fd(self.fds.wakeup_count_fd, &mut wakeup_buf) else {
                let _ = self.state.finish_suspend(true);
                thread::sleep(Duration::from_millis(100));
                continue;
            };

            if self.counter.is_suspend_blocked() || !self.state.is_autosuspend_enabled() {
                let _ = self.state.finish_suspend(true);
                continue;
            }

            if write_wakeup_count_fd(self.fds.wakeup_count_fd, &wakeup_buf[..len])
                != SuspendWriteStatus::Ok
            {
                let _ = self.state.finish_suspend(true);
                thread::sleep(Duration::from_millis(50));
                continue;
            }

            if !self.state.try_enter_suspend() {
                let _ = self.state.finish_suspend(true);
                continue;
            }

            let start_boot_ms = clock_boottime_ms();
            let write_status = write_sleep_state_fd(self.fds.state_fd, SLEEP_STATE_MEM);
            let end_boot_ms = clock_boottime_ms();
            let duration_ms = end_boot_ms.saturating_sub(start_boot_ms).max(0);
            let success = write_status == SuspendWriteStatus::Ok;

            let sleep_ms = {
                let mut stats = self.stats.lock().unwrap();
                if success {
                    stats.duration_hist.add_sample(duration_ms);
                }
                let prev_bad = stats.backoff.consecutive_bad_suspends();
                let next_sleep = stats.backoff.update_sleep_time(success, duration_ms);
                if prev_bad > 0 && stats.backoff.consecutive_bad_suspends() == 0 {
                    stats.bad_streak_hist.add_sample(prev_bad as i64);
                }
                next_sleep
            };

            let reasons = self.read_and_record_wakeup_reasons();
            self.callbacks.notify_wakeup(success, &reasons);

            let keep_enabled = !self.autosuspend_tokens.lock().unwrap().is_empty();
            let _ = self.state.finish_suspend(keep_enabled);

            if sleep_ms > 0 {
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        }
    }

    fn force_suspend(&self) -> bool {
        if !self.state.request_force_suspend() {
            return false;
        }
        let start_boot_ms = clock_boottime_ms();
        let success = write_sleep_state_fd(self.fds.state_fd, SLEEP_STATE_MEM)
            == SuspendWriteStatus::Ok;
        let duration_ms = clock_boottime_ms().saturating_sub(start_boot_ms).max(0);

        {
            let mut stats = self.stats.lock().unwrap();
            if success {
                stats.duration_hist.add_sample(duration_ms);
            }
            let _ = stats.backoff.update_sleep_time(success, duration_ms);
        }

        let reasons = self.read_and_record_wakeup_reasons();
        self.callbacks.notify_wakeup(success, &reasons);

        let keep_enabled = !self.autosuspend_tokens.lock().unwrap().is_empty();
        let _ = self.state.finish_suspend(keep_enabled);
        success
    }

    fn read_and_record_wakeup_reasons(&self) -> Vec<String> {
        let mut raw = [0u8; RESUME_REASON_BUF_LEN];
        let n = read_last_resume_reason_fd(self.fds.wakeup_reasons_fd, &mut raw);
        if n == 0 {
            return Vec::new();
        }
        let mut parts: [&[u8]; 32] = [&[]; 32];
        let count = split_resume_reasons(&raw[..n], &mut parts);
        if count == 0 {
            return Vec::new();
        }
        self.wakeups.lock().unwrap().update_batch(&parts[..count]);
        parts[..count]
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect()
    }

    /// Returns userspace + on-demand kernel wakelocks with 0 persistent sysfs FDs.
    fn wakelock_stats_filtered(&self, bitmask: i32) -> Vec<WakeLockInfo> {
        let now_ms = clock_monotonic_ms().max(0);
        let mut raw: Vec<WakeLockInfoC> = Vec::new();
        self.wakelocks.lock().unwrap().snapshot(now_ms, &mut raw);

        let mut out: Vec<WakeLockInfo> = raw
            .into_iter()
            .map(|e| wake_lock_info_from_c(&e, bitmask))
            .collect();

        // On-demand scan of /sys/class/wakeup (0 persistent FDs at steady state).
        if let Ok(dir) = File::open(SYS_CLASS_WAKEUP) {
            let mut total_kernel_ms: u64 = 0;
            scan_wakeup_dir_fd(dir.as_raw_fd(), |sample: &KernelWakeupSample| {
                if sample.total_time_ms > 0 {
                    total_kernel_ms = total_kernel_ms.saturating_add(sample.total_time_ms as u64);
                }
                out.push(wake_lock_info_from_kernel(sample, bitmask));
            });
            self.kernel_wl_duration_ns
                .store(total_kernel_ms.saturating_mul(1_000_000), Ordering::Release);
        }

        out
    }

    fn wakeup_stats(&self) -> Vec<WakeupInfo> {
        let mut raw: Vec<WakeupInfoC> = Vec::new();
        self.wakeups.lock().unwrap().get_wake_stats(&mut raw);
        raw.into_iter()
            .map(|w| WakeupInfo {
                name: String::from_utf8_lossy(w.name_bytes()).into_owned(),
                count: w.count,
            })
            .collect()
    }

    fn suspend_info(&self) -> SuspendInfo {
        self.stats.lock().unwrap().to_aidl()
    }

    fn kernel_wakelock_duration(&self) -> i64 {
        let cached = self.kernel_wl_duration_ns.load(Ordering::Acquire);
        if cached == 0 {
            if let Ok(dir) = File::open(SYS_CLASS_WAKEUP) {
                let mut total_kernel_ms: u64 = 0;
                scan_wakeup_dir_fd(dir.as_raw_fd(), |sample: &KernelWakeupSample| {
                    if sample.total_time_ms > 0 {
                        total_kernel_ms =
                            total_kernel_ms.saturating_add(sample.total_time_ms as u64);
                    }
                });
                let ns = total_kernel_ms.saturating_mul(1_000_000);
                self.kernel_wl_duration_ns.store(ns, Ordering::Release);
                return ns as i64;
            }
        }
        cached as i64
    }
}

fn wake_lock_info_from_kernel(src: &KernelWakeupSample, mask: i32) -> WakeLockInfo {
    WakeLockInfo {
        name: String::from_utf8_lossy(src.name_bytes()).into_owned(),
        activeCount: if (mask & WAKE_LOCK_INFO_ACTIVE_COUNT) != 0 {
            src.active_count
        } else {
            0
        },
        lastChange: if (mask & WAKE_LOCK_INFO_LAST_CHANGE) != 0 {
            src.last_change_ms
        } else {
            0
        },
        maxTime: if (mask & WAKE_LOCK_INFO_MAX_TIME) != 0 {
            src.max_time_ms
        } else {
            0
        },
        totalTime: if (mask & WAKE_LOCK_INFO_TOTAL_TIME) != 0 {
            src.total_time_ms
        } else {
            0
        },
        isActive: (mask & WAKE_LOCK_INFO_IS_ACTIVE) != 0 && src.is_active,
        activeTime: if (mask & WAKE_LOCK_INFO_ACTIVE_TIME) != 0 {
            src.active_time_ms
        } else {
            0
        },
        isKernelWakelock: (mask & WAKE_LOCK_INFO_IS_KERNEL_WAKELOCK) != 0,
        pid: if (mask & WAKE_LOCK_INFO_PID) != 0 {
            -1
        } else {
            0
        },
        eventCount: if (mask & WAKE_LOCK_INFO_EVENT_COUNT) != 0 {
            src.event_count
        } else {
            0
        },
        expireCount: if (mask & WAKE_LOCK_INFO_EXPIRE_COUNT) != 0 {
            src.expire_count
        } else {
            0
        },
        preventSuspendTime: if (mask & WAKE_LOCK_INFO_PREVENT_SUSPEND_TIME) != 0 {
            src.prevent_suspend_time_ms
        } else {
            0
        },
        wakeupCount: if (mask & WAKE_LOCK_INFO_WAKEUP_COUNT) != 0 {
            src.wakeup_count
        } else {
            0
        },
    }
}

fn wake_lock_info_from_c(src: &WakeLockInfoC, mask: i32) -> WakeLockInfo {
    WakeLockInfo {
        name: String::from_utf8_lossy(src.name_bytes()).into_owned(),
        activeCount: if (mask & WAKE_LOCK_INFO_ACTIVE_COUNT) != 0 {
            src.active_count
        } else {
            0
        },
        lastChange: if (mask & WAKE_LOCK_INFO_LAST_CHANGE) != 0 {
            src.last_change
        } else {
            0
        },
        maxTime: if (mask & WAKE_LOCK_INFO_MAX_TIME) != 0 {
            src.max_time
        } else {
            0
        },
        totalTime: if (mask & WAKE_LOCK_INFO_TOTAL_TIME) != 0 {
            src.total_time
        } else {
            0
        },
        isActive: (mask & WAKE_LOCK_INFO_IS_ACTIVE) != 0 && src.is_active,
        activeTime: if (mask & WAKE_LOCK_INFO_ACTIVE_TIME) != 0 {
            src.active_time
        } else {
            0
        },
        isKernelWakelock: (mask & WAKE_LOCK_INFO_IS_KERNEL_WAKELOCK) != 0 && src.is_kernel_wl,
        pid: if (mask & WAKE_LOCK_INFO_PID) != 0 {
            src.pid
        } else {
            0
        },
        eventCount: if (mask & WAKE_LOCK_INFO_EVENT_COUNT) != 0 {
            src.event_count
        } else {
            0
        },
        expireCount: if (mask & WAKE_LOCK_INFO_EXPIRE_COUNT) != 0 {
            src.expire_count
        } else {
            0
        },
        preventSuspendTime: if (mask & WAKE_LOCK_INFO_PREVENT_SUSPEND_TIME) != 0 {
            src.prevent_suspend_time
        } else {
            0
        },
        wakeupCount: if (mask & WAKE_LOCK_INFO_WAKEUP_COUNT) != 0 {
            src.wakeup_count
        } else {
            0
        },
    }
}

pub struct WakeLockHandle {
    core: Arc<SystemSuspendCore>,
    name: String,
    pid: i32,
    released: AtomicBool,
}

impl WakeLockHandle {
    fn new(core: Arc<SystemSuspendCore>, name: String, pid: i32) -> Self {
        core.inc_suspend_counter(&name);
        Self {
            core,
            name,
            pid,
            released: AtomicBool::new(false),
        }
    }

    fn release_once(&self) {
        if self
            .released
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.core.dec_suspend_counter(&self.name);
            self.core.update_wakelock_release(&self.name, self.pid);
        }
    }
}

impl Drop for WakeLockHandle {
    fn drop(&mut self) {
        self.release_once();
    }
}

impl Interface for WakeLockHandle {}

impl IWakeLock for WakeLockHandle {
    fn release(&self) -> binder::Result<()> {
        self.release_once();
        Ok(())
    }
}

pub struct SystemSuspendService {
    core: Arc<SystemSuspendCore>,
}

impl SystemSuspendService {
    fn new(core: Arc<SystemSuspendCore>) -> Self {
        Self { core }
    }
}

impl Interface for SystemSuspendService {}

impl ISystemSuspend for SystemSuspendService {
    fn acquireWakeLock(
        &self,
        _type: WakeLockType,
        name: &str,
    ) -> binder::Result<Strong<dyn IWakeLock>> {
        let pid = ThreadState::get_calling_pid() as i32;
        let handle = WakeLockHandle::new(Arc::clone(&self.core), name.to_string(), pid);
        self.core.update_wakelock_acquire(name, pid);
        Ok(BnWakeLock::new_binder(handle, BinderFeatures::default()))
    }
}

pub struct SuspendControlService {
    callbacks: Arc<ControlCallbacks>,
}

impl SuspendControlService {
    fn new(callbacks: Arc<ControlCallbacks>) -> Self {
        Self { callbacks }
    }
}

impl Interface for SuspendControlService {}

impl ISuspendControlService for SuspendControlService {
    fn registerCallback(&self, callback: &Strong<dyn ISuspendCallback>) -> binder::Result<bool> {
        Ok(self.callbacks.register_suspend_callback(callback.clone()))
    }

    fn registerWakelockCallback(
        &self,
        callback: &Strong<dyn IWakelockCallback>,
        name: &str,
    ) -> binder::Result<bool> {
        Ok(self
            .callbacks
            .register_wakelock_callback(callback.clone(), name))
    }
}

pub struct SuspendControlServiceInternal {
    core: Arc<SystemSuspendCore>,
}

impl SuspendControlServiceInternal {
    fn new(core: Arc<SystemSuspendCore>) -> Self {
        Self { core }
    }
}

impl Interface for SuspendControlServiceInternal {
    fn dump(&self, writer: &mut dyn Write, args: &[&CStr]) -> std::result::Result<(), StatusCode> {
        const OPT_WAKELOCKS: u32 = 1 << 0;
        const OPT_WAKEUPS: u32 = 1 << 1;
        const OPT_KERNEL_SUSPENDS: u32 = 1 << 2;
        const OPT_SUSPEND_CONTROLS: u32 = 1 << 3;
        const OPT_ALL: u32 = u32::MAX;

        let mut opts: u32 = 0;
        for arg in args {
            match arg.to_bytes() {
                b"--wakelocks" => opts |= OPT_WAKELOCKS,
                b"--wakeups" => opts |= OPT_WAKEUPS,
                b"--kernel_suspends" => opts |= OPT_KERNEL_SUSPENDS,
                b"--suspend_controls" => opts |= OPT_SUSPEND_CONTROLS,
                b"-a" | b"--all" => opts = OPT_ALL,
                b"-h" | b"--help" => {
                    let _ = writeln!(writer, "{DUMP_USAGE}");
                    return Ok(());
                }
                _ => {}
            }
        }
        if opts == 0 {
            opts = OPT_ALL;
        }

        if (opts & OPT_WAKELOCKS) != 0 {
            let mut out = String::new();
            out.push('\n');
            format_wakelock_header(&mut out);
            for wl in self.core.wakelock_stats_filtered(WAKE_LOCK_INFO_ALL_FIELDS) {
                format_wakelock_row(
                    &wl.name,
                    wl.pid,
                    wl.isKernelWakelock,
                    wl.isActive,
                    wl.activeCount,
                    wl.totalTime,
                    wl.maxTime,
                    wl.eventCount,
                    wl.wakeupCount,
                    wl.expireCount,
                    wl.preventSuspendTime,
                    wl.lastChange,
                    &mut out,
                );
            }
            let _ = writeln!(writer, "{out}");
            let _ = writeln!(
                writer,
                "\nKernel wakelock total duration: {} ns\n",
                self.core.kernel_wakelock_duration()
            );
        }

        if (opts & OPT_WAKEUPS) != 0 {
            let _ = writeln!(writer, "Wakeups:");
            for w in self.core.wakeup_stats() {
                let _ = writeln!(writer, "WakeupInfo{{name: {}, count: {}}}", w.name, w.count);
            }
            let _ = writeln!(writer);
        }

        if (opts & OPT_KERNEL_SUSPENDS) != 0 {
            let stats = read_kernel_suspend_stats_dir(SYS_POWER_SUSPEND_STATS);
            let mut out = String::new();
            format_suspend_stats_summary(&stats, &mut out);
            let _ = writeln!(writer, "\n{out}\n");
        }

        if (opts & OPT_SUSPEND_CONTROLS) != 0 {
            let info = self.core.suspend_info();
            let _ = writeln!(writer, "Suspend Info:");
            let _ = writeln!(writer, "suspend attempts: {}", info.suspendAttemptCount);
            let _ = writeln!(writer, "failed suspends: {}", info.failedSuspendCount);
            let _ = writeln!(writer, "short suspends: {}", info.shortSuspendCount);
            let _ = writeln!(writer, "total suspend time: {} ms", info.suspendTimeMillis);
            let _ = writeln!(
                writer,
                "short suspend time: {} ms",
                info.shortSuspendTimeMillis
            );
            let _ = writeln!(
                writer,
                "suspend overhead: {} ms",
                info.suspendOverheadTimeMillis
            );
            let _ = writeln!(
                writer,
                "failed suspend overhead: {} ms",
                info.failedSuspendOverheadTimeMillis
            );
            let _ = writeln!(writer, "new backoffs: {}", info.newBackoffCount);
            let _ = writeln!(
                writer,
                "backoff continuations: {}",
                info.backoffContinueCount
            );
            let _ = writeln!(
                writer,
                "total sleep time between suspends: {} ms",
                info.sleepTimeMillis
            );
            let _ = write!(writer, "suspend duration bins: [ ");
            for v in &info.suspendDurationMillisBins {
                let _ = write!(writer, "{v} ");
            }
            let _ = writeln!(writer, "]");
            let _ = write!(writer, "consecutive bad suspend bins: [ ");
            for v in &info.consecutiveBadSuspendBins {
                let _ = write!(writer, "{v} ");
            }
            let _ = writeln!(writer, "]");
            let _ = writeln!(
                writer,
                "max backoff continuations: {}",
                info.maxBackoffContinuations
            );
            let _ = writeln!(writer, "new bad suspends: {}", info.newBadSuspends);
            let _ = writeln!(
                writer,
                "early recovery bad suspends: {}",
                info.earlyRecoveryBadSuspends
            );
            let _ = writeln!(writer, "break even duration: {} ms", info.breakEvenMillis);
            let _ = writeln!(writer);
        }

        Ok(())
    }
}

impl ISuspendControlServiceInternal for SuspendControlServiceInternal {
    fn enableAutosuspend(&self, token: &SpIBinder) -> binder::Result<bool> {
        Ok(self.core.enable_autosuspend(token))
    }

    fn forceSuspend(&self) -> binder::Result<bool> {
        Ok(self.core.force_suspend())
    }

    fn getWakeLockStats(&self) -> binder::Result<Vec<WakeLockInfo>> {
        Ok(self
            .core
            .wakelock_stats_filtered(WAKE_LOCK_INFO_ALL_FIELDS))
    }

    fn getWakeLockStatsFiltered(
        &self,
        wake_lock_info_field_bit_mask: i32,
    ) -> binder::Result<Vec<WakeLockInfo>> {
        Ok(self
            .core
            .wakelock_stats_filtered(wake_lock_info_field_bit_mask))
    }

    fn getWakeupStats(&self) -> binder::Result<Vec<WakeupInfo>> {
        Ok(self.core.wakeup_stats())
    }

    fn getSuspendStats(&self) -> binder::Result<SuspendInfo> {
        Ok(self.core.suspend_info())
    }

    fn getKernelWakelockDurationStats(&self) -> binder::Result<AggregatedKernelWakelockInfo> {
        if self.core.fds.wakeup_count_fd < 0 {
            return Err(Status::new_exception_str(
                ExceptionCode::SERVICE_SPECIFIC,
                Some("KernelWakelockDuration returned no value"),
            ));
        }
        Ok(AggregatedKernelWakelockInfo {
            kernelWakelockDuration: self.core.kernel_wakelock_duration(),
        })
    }
}

fn main() {
    ProcessState::start_thread_pool();

    let callbacks = Arc::new(ControlCallbacks::new());
    let core = SystemSuspendCore::new(Arc::clone(&callbacks));

    let control_service = BnSuspendControlService::new_binder(
        SuspendControlService::new(callbacks),
        BinderFeatures::default(),
    );
    binder::add_service("suspend_control", control_service.as_binder())
        .expect("Unable to register suspend_control service");

    let control_internal = BnSuspendControlServiceInternal::new_binder(
        SuspendControlServiceInternal::new(Arc::clone(&core)),
        BinderFeatures::default(),
    );
    binder::add_service("suspend_control_internal", control_internal.as_binder())
        .expect("Unable to register suspend_control_internal service");

    let suspend_service = BnSystemSuspend::new_binder(
        SystemSuspendService::new(core),
        BinderFeatures::default(),
    );
    binder::add_service(
        "android.system.suspend.ISystemSuspend/default",
        suspend_service.as_binder(),
    )
    .expect("Unable to register ISystemSuspend/default service");

    ProcessState::join_thread_pool();
}
