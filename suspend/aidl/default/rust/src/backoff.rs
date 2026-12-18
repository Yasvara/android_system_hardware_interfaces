// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// Exact Rust parity port of AOSP SystemSuspend::updateSleepTime and SuspendInfo
// backoff accounting (system/hardware/interfaces/suspend/aidl/default).
// Zero external crate dependencies; Rust edition 2021.

#![allow(clippy::missing_safety_doc)]

pub const DEFAULT_BASE_SLEEP_TIME_MS: u64 = 100;
pub const DEFAULT_MAX_SLEEP_TIME_MS: u64 = 60_000;
pub const DEFAULT_SLEEP_TIME_SCALE_FACTOR: f64 = 2.0;
pub const DEFAULT_BACKOFF_THRESHOLD_COUNT: u32 = 0;
pub const DEFAULT_SHORT_SUSPEND_THRESHOLD_MS: u64 = 0;
pub const DEFAULT_SHORT_SUSPEND_BACKOFF_ENABLED: bool = false;
pub const DEFAULT_FAILED_SUSPEND_BACKOFF_ENABLED: bool = true;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SleepTimeConfigC {
    pub base_sleep_time_ms: u64,
    pub max_sleep_time_ms: u64,
    pub sleep_time_scale_factor: f64,
    pub backoff_threshold: u32,
    pub short_suspend_threshold_ms: u64,
    pub short_suspend_backoff_enabled: bool,
    pub failed_suspend_backoff_enabled: bool,
}

impl Default for SleepTimeConfigC {
    #[inline]
    fn default() -> Self {
        Self {
            base_sleep_time_ms: DEFAULT_BASE_SLEEP_TIME_MS,
            max_sleep_time_ms: DEFAULT_MAX_SLEEP_TIME_MS,
            sleep_time_scale_factor: DEFAULT_SLEEP_TIME_SCALE_FACTOR,
            backoff_threshold: DEFAULT_BACKOFF_THRESHOLD_COUNT,
            short_suspend_threshold_ms: DEFAULT_SHORT_SUSPEND_THRESHOLD_MS,
            short_suspend_backoff_enabled: DEFAULT_SHORT_SUSPEND_BACKOFF_ENABLED,
            failed_suspend_backoff_enabled: DEFAULT_FAILED_SUSPEND_BACKOFF_ENABLED,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SuspendInfoC {
    pub suspend_attempt_count: i64,
    pub failed_suspend_count: i64,
    pub short_suspend_count: i64,
    pub suspend_time_ms: i64,
    pub failed_suspend_time_ms: i64,
    pub short_suspend_time_ms: i64,
    pub new_backoff_count: i64,
    pub backoff_continue_count: i64,
    pub sleep_time_ms: i64,
}

#[derive(Clone, Debug)]
pub struct BackoffController {
    cfg: SleepTimeConfigC,
    sleep_time_ms: u64,
    num_consecutive_bad_suspends: u32,
    info: SuspendInfoC,
}

#[inline]
fn scale_and_clamp_ms(current_ms: u64, scale_factor: f64, max_ms: u64) -> u64 {
    if !scale_factor.is_finite() || scale_factor <= 0.0 {
        return 0;
    }
    let scaled = (current_ms as f64) * scale_factor;
    if !scaled.is_finite() || scaled >= (max_ms as f64) {
        return max_ms;
    }
    if scaled <= 0.0 {
        return 0;
    }
    let floor = scaled.floor();
    let frac = scaled - floor;
    let rounded = if frac < 0.5 {
        floor as u64
    } else if frac > 0.5 {
        (floor as u64).saturating_add(1)
    } else {
        let f_int = floor as u64;
        if (f_int & 1) == 0 {
            f_int
        } else {
            f_int.saturating_add(1)
        }
    };
    rounded.min(max_ms)
}

impl BackoffController {
    #[inline]
    pub fn new(cfg: SleepTimeConfigC) -> Self {
        Self {
            sleep_time_ms: cfg.base_sleep_time_ms,
            num_consecutive_bad_suspends: 0,
            info: SuspendInfoC::default(),
            cfg,
        }
    }

    #[inline]
    pub fn update_sleep_time(&mut self, suspend_success: bool, time_in_suspend_ms: i64) -> u64 {
        self.info.suspend_attempt_count = self.info.suspend_attempt_count.saturating_add(1);
        self.info.sleep_time_ms = self
            .info
            .sleep_time_ms
            .saturating_add(self.sleep_time_ms as i64);

        let mut bad_suspend = false;
        if !suspend_success {
            self.info.failed_suspend_count = self.info.failed_suspend_count.saturating_add(1);
            self.info.failed_suspend_time_ms = self
                .info
                .failed_suspend_time_ms
                .saturating_add(time_in_suspend_ms);
            if self.cfg.failed_suspend_backoff_enabled {
                bad_suspend = true;
            }
        } else {
            self.info.suspend_time_ms = self
                .info
                .suspend_time_ms
                .saturating_add(time_in_suspend_ms);
            let is_short =
                (time_in_suspend_ms as i128) < (self.cfg.short_suspend_threshold_ms as i128);
            if is_short {
                self.info.short_suspend_count = self.info.short_suspend_count.saturating_add(1);
                self.info.short_suspend_time_ms = self
                    .info
                    .short_suspend_time_ms
                    .saturating_add(time_in_suspend_ms);
                if self.cfg.short_suspend_backoff_enabled {
                    bad_suspend = true;
                }
            }
        }

        if bad_suspend {
            self.num_consecutive_bad_suspends = self.num_consecutive_bad_suspends.saturating_add(1);
            if self.num_consecutive_bad_suspends > self.cfg.backoff_threshold {
                if self.num_consecutive_bad_suspends
                    == self.cfg.backoff_threshold.saturating_add(1)
                {
                    self.info.new_backoff_count = self.info.new_backoff_count.saturating_add(1);
                } else {
                    self.info.backoff_continue_count =
                        self.info.backoff_continue_count.saturating_add(1);
                }
                self.sleep_time_ms = scale_and_clamp_ms(
                    self.sleep_time_ms,
                    self.cfg.sleep_time_scale_factor,
                    self.cfg.max_sleep_time_ms,
                );
            }
        } else {
            self.num_consecutive_bad_suspends = 0;
            self.sleep_time_ms = self.cfg.base_sleep_time_ms;
        }

        self.sleep_time_ms
    }

    #[inline]
    pub fn current_sleep_time_ms(&self) -> u64 {
        self.sleep_time_ms
    }

    #[inline]
    pub fn consecutive_bad_suspends(&self) -> u32 {
        self.num_consecutive_bad_suspends
    }

    #[inline]
    pub fn suspend_info(&self) -> SuspendInfoC {
        self.info
    }

    #[inline]
    pub fn reset(&mut self) {
        self.sleep_time_ms = self.cfg.base_sleep_time_ms;
        self.num_consecutive_bad_suspends = 0;
        self.info = SuspendInfoC::default();
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_new(
    cfg: *const SleepTimeConfigC,
) -> *mut BackoffController {
    let config = if cfg.is_null() {
        SleepTimeConfigC::default()
    } else {
        *cfg
    };
    Box::into_raw(Box::new(BackoffController::new(config)))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_free(ctrl: *mut BackoffController) {
    if !ctrl.is_null() {
        drop(Box::from_raw(ctrl));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_update(
    ctrl: *mut BackoffController,
    suspend_success: bool,
    time_in_suspend_ms: i64,
) -> u64 {
    if ctrl.is_null() {
        return 0;
    }
    (*ctrl).update_sleep_time(suspend_success, time_in_suspend_ms)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_get_info(
    ctrl: *const BackoffController,
    out: *mut SuspendInfoC,
) -> bool {
    if ctrl.is_null() || out.is_null() {
        return false;
    }
    *out = (*ctrl).suspend_info();
    true
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_get_sleep_ms(ctrl: *const BackoffController) -> u64 {
    if ctrl.is_null() {
        return 0;
    }
    (*ctrl).current_sleep_time_ms()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_backoff_reset(ctrl: *mut BackoffController) {
    if !ctrl.is_null() {
        (*ctrl).reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aosp_test_cfg() -> SleepTimeConfigC {
        SleepTimeConfigC {
            base_sleep_time_ms: 100,
            max_sleep_time_ms: 400,
            sleep_time_scale_factor: 1.9,
            backoff_threshold: 1,
            short_suspend_threshold_ms: 100,
            short_suspend_backoff_enabled: true,
            failed_suspend_backoff_enabled: true,
        }
    }

    #[test]
    fn failed_suspends_trigger_exponential_backoff_after_threshold() {
        let mut cfg = aosp_test_cfg();
        cfg.backoff_threshold = 2;
        cfg.sleep_time_scale_factor = 2.0;
        cfg.max_sleep_time_ms = 1000;
        let mut ctrl = BackoffController::new(cfg);

        assert_eq!(ctrl.update_sleep_time(false, 15), 100);
        assert_eq!(ctrl.update_sleep_time(false, 20), 100);
        assert_eq!(ctrl.update_sleep_time(false, 25), 200);
        assert_eq!(ctrl.update_sleep_time(false, 30), 400);

        let info = ctrl.suspend_info();
        assert_eq!(info.suspend_attempt_count, 4);
        assert_eq!(info.failed_suspend_count, 4);
        assert_eq!(info.failed_suspend_time_ms, 90);
        assert_eq!(info.new_backoff_count, 1);
        assert_eq!(info.backoff_continue_count, 1);
        assert_eq!(info.sleep_time_ms, 500);
    }

    #[test]
    fn short_suspend_and_reset() {
        let mut ctrl = BackoffController::new(aosp_test_cfg());
        assert_eq!(ctrl.update_sleep_time(true, 10), 100);
        assert_eq!(ctrl.update_sleep_time(true, 10), 190);
        assert_eq!(ctrl.update_sleep_time(true, 10), 361);
        assert_eq!(ctrl.update_sleep_time(true, 10), 400);
        assert_eq!(ctrl.update_sleep_time(true, 100), 100);
        assert_eq!(ctrl.consecutive_bad_suspends(), 0);
    }

    #[test]
    fn c_ffi_round_trip() {
        let cfg = aosp_test_cfg();
        unsafe {
            let ctrl = suspend_rs_backoff_new(&cfg);
            assert_eq!(suspend_rs_backoff_get_sleep_ms(ctrl), 100);
            assert_eq!(suspend_rs_backoff_update(ctrl, true, 10), 100);
            assert_eq!(suspend_rs_backoff_update(ctrl, true, 10), 190);
            let mut info = SuspendInfoC::default();
            assert!(suspend_rs_backoff_get_info(ctrl, &mut info));
            assert_eq!(info.new_backoff_count, 1);
            suspend_rs_backoff_reset(ctrl);
            assert_eq!(suspend_rs_backoff_get_sleep_ms(ctrl), 100);
            suspend_rs_backoff_free(ctrl);
        }
    }
}
