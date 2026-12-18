// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// Lock-free wakelock reference counting, autosuspend state machine, and
// snapshot generation clock for `android.system.suspend-service` (`libsuspend_rs`).
//
// Target: Poco F7 (onyx / SM8735, Cortex-A720 + Cortex-X4, ARMv9.2 +lse).

#![allow(clippy::missing_safety_doc)]

use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[repr(align(64))]
pub struct CachePadded<T>(pub T);

impl<T> CachePadded<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: Default> Default for CachePadded<T> {
    #[inline]
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: fmt::Debug> fmt::Debug for CachePadded<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CachePadded").field(&self.0).finish()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SuspendCounterStats {
    pub total_acquires: u64,
    pub total_releases: u64,
    pub zero_transitions: u64,
    pub contention_events: u64,
    pub current_count: u32,
    pub _reserved: u32,
}

pub struct AtomicSuspendCounter {
    count: CachePadded<AtomicU32>,
    total_acquires: CachePadded<AtomicU64>,
    total_releases: CachePadded<AtomicU64>,
    zero_transitions: CachePadded<AtomicU64>,
    contention_events: CachePadded<AtomicU64>,
}

impl AtomicSuspendCounter {
    #[inline]
    pub const fn new() -> Self {
        Self {
            count: CachePadded::new(AtomicU32::new(0)),
            total_acquires: CachePadded::new(AtomicU64::new(0)),
            total_releases: CachePadded::new(AtomicU64::new(0)),
            zero_transitions: CachePadded::new(AtomicU64::new(0)),
            contention_events: CachePadded::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    pub fn inc_suspend_counter(&self) -> (u32, bool) {
        let prev = self.count.0.fetch_add(1, Ordering::AcqRel);
        self.total_acquires.0.fetch_add(1, Ordering::Relaxed);
        (prev.wrapping_add(1), prev == 0)
    }

    #[inline]
    pub fn dec_suspend_counter(&self) -> (u32, bool) {
        let mut cur = self.count.0.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return (0, false);
            }
            let next = cur - 1;
            match self.count.0.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.total_releases.0.fetch_add(1, Ordering::Relaxed);
                    let reached_zero = next == 0;
                    if reached_zero {
                        self.zero_transitions.0.fetch_add(1, Ordering::Relaxed);
                    }
                    return (next, reached_zero);
                }
                Err(observed) => {
                    self.contention_events.0.fetch_add(1, Ordering::Relaxed);
                    cur = observed;
                    core::hint::spin_loop();
                }
            }
        }
    }

    #[inline]
    pub fn current_count(&self) -> u32 {
        self.count.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_suspend_blocked(&self) -> bool {
        self.current_count() > 0
    }

    #[inline]
    pub fn stats(&self) -> SuspendCounterStats {
        SuspendCounterStats {
            total_acquires: self.total_acquires.0.load(Ordering::Relaxed),
            total_releases: self.total_releases.0.load(Ordering::Relaxed),
            zero_transitions: self.zero_transitions.0.load(Ordering::Relaxed),
            contention_events: self.contention_events.0.load(Ordering::Relaxed),
            current_count: self.current_count(),
            _reserved: 0,
        }
    }
}

impl Default for AtomicSuspendCounter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub const STATE_DISABLED: u32 = 0;
pub const STATE_IDLE: u32 = 1;
pub const STATE_PREPARING: u32 = 2;
pub const STATE_SUSPENDING: u32 = 3;
pub const STATE_FORCE_SUSPENDING: u32 = 4;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendState {
    Disabled = STATE_DISABLED,
    Idle = STATE_IDLE,
    Preparing = STATE_PREPARING,
    Suspending = STATE_SUSPENDING,
    ForceSuspending = STATE_FORCE_SUSPENDING,
}

impl SuspendState {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            STATE_DISABLED => Some(Self::Disabled),
            STATE_IDLE => Some(Self::Idle),
            STATE_PREPARING => Some(Self::Preparing),
            STATE_SUSPENDING => Some(Self::Suspending),
            STATE_FORCE_SUSPENDING => Some(Self::ForceSuspending),
            _ => None,
        }
    }
}

pub struct AtomicSuspendState {
    state: CachePadded<AtomicU32>,
}

impl AtomicSuspendState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: CachePadded::new(AtomicU32::new(STATE_DISABLED)),
        }
    }

    #[inline]
    pub fn raw_state(&self) -> u32 {
        self.state.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn state(&self) -> SuspendState {
        SuspendState::from_u32(self.raw_state()).unwrap_or(SuspendState::Disabled)
    }

    #[inline]
    pub fn is_autosuspend_enabled(&self) -> bool {
        self.raw_state() != STATE_DISABLED
    }

    pub fn set_autosuspend_enabled(&self, enabled: bool) -> bool {
        if enabled {
            self.state
                .0
                .compare_exchange(
                    STATE_DISABLED,
                    STATE_IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        } else {
            let mut cur = self.state.0.load(Ordering::Acquire);
            loop {
                match cur {
                    STATE_IDLE | STATE_PREPARING => {
                        match self.state.0.compare_exchange_weak(
                            cur,
                            STATE_DISABLED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => return true,
                            Err(observed) => {
                                cur = observed;
                                core::hint::spin_loop();
                            }
                        }
                    }
                    _ => return false,
                }
            }
        }
    }

    #[inline]
    pub fn try_enter_preparing(&self) -> bool {
        self.state
            .0
            .compare_exchange(
                STATE_IDLE,
                STATE_PREPARING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn try_enter_suspend(&self) -> bool {
        let mut cur = self.state.0.load(Ordering::Acquire);
        loop {
            match cur {
                STATE_IDLE | STATE_PREPARING => {
                    match self.state.0.compare_exchange_weak(
                        cur,
                        STATE_SUSPENDING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(observed) => {
                            cur = observed;
                            core::hint::spin_loop();
                        }
                    }
                }
                _ => return false,
            }
        }
    }

    pub fn request_force_suspend(&self) -> bool {
        let mut cur = self.state.0.load(Ordering::Acquire);
        loop {
            match cur {
                STATE_DISABLED | STATE_IDLE | STATE_PREPARING => {
                    match self.state.0.compare_exchange_weak(
                        cur,
                        STATE_FORCE_SUSPENDING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(observed) => {
                            cur = observed;
                            core::hint::spin_loop();
                        }
                    }
                }
                _ => return false,
            }
        }
    }

    pub fn finish_suspend(&self, reenable_autosuspend: bool) -> bool {
        let target = if reenable_autosuspend {
            STATE_IDLE
        } else {
            STATE_DISABLED
        };
        let mut cur = self.state.0.load(Ordering::Acquire);
        loop {
            match cur {
                STATE_PREPARING | STATE_SUSPENDING | STATE_FORCE_SUSPENDING => {
                    match self.state.0.compare_exchange_weak(
                        cur,
                        target,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(observed) => {
                            cur = observed;
                            core::hint::spin_loop();
                        }
                    }
                }
                _ => return false,
            }
        }
    }
}

impl Default for AtomicSuspendState {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub struct WakelockGenerationClock {
    generation: CachePadded<AtomicU64>,
}

impl WakelockGenerationClock {
    #[inline]
    pub const fn new() -> Self {
        Self {
            generation: CachePadded::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    pub fn current(&self) -> u64 {
        self.generation.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bump(&self) -> u64 {
        self.generation
            .0
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    #[inline]
    pub fn is_consistent(&self, snapshot_gen: u64) -> bool {
        self.current() == snapshot_gen
    }
}

impl Default for WakelockGenerationClock {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[no_mangle]
pub extern "C" fn suspend_rs_counter_new() -> *mut AtomicSuspendCounter {
    Box::into_raw(Box::new(AtomicSuspendCounter::new()))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_free(ptr: *mut AtomicSuspendCounter) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_inc(
    ptr: *const AtomicSuspendCounter,
    out_transitioned_from_zero: *mut bool,
) -> u32 {
    if ptr.is_null() {
        if !out_transitioned_from_zero.is_null() {
            *out_transitioned_from_zero = false;
        }
        return 0;
    }
    let (new_count, from_zero) = (*ptr).inc_suspend_counter();
    if !out_transitioned_from_zero.is_null() {
        *out_transitioned_from_zero = from_zero;
    }
    new_count
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_dec(
    ptr: *const AtomicSuspendCounter,
    out_reached_zero: *mut bool,
) -> u32 {
    if ptr.is_null() {
        if !out_reached_zero.is_null() {
            *out_reached_zero = false;
        }
        return 0;
    }
    let (new_count, reached_zero) = (*ptr).dec_suspend_counter();
    if !out_reached_zero.is_null() {
        *out_reached_zero = reached_zero;
    }
    new_count
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_get(ptr: *const AtomicSuspendCounter) -> u32 {
    if ptr.is_null() {
        return 0;
    }
    (*ptr).current_count()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_is_blocked(ptr: *const AtomicSuspendCounter) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).is_suspend_blocked()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_counter_stats(
    ptr: *const AtomicSuspendCounter,
    out_stats: *mut SuspendCounterStats,
) -> bool {
    if ptr.is_null() || out_stats.is_null() {
        return false;
    }
    *out_stats = (*ptr).stats();
    true
}

#[no_mangle]
pub extern "C" fn suspend_rs_state_new() -> *mut AtomicSuspendState {
    Box::into_raw(Box::new(AtomicSuspendState::new()))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_free(ptr: *mut AtomicSuspendState) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_get(ptr: *const AtomicSuspendState) -> u32 {
    if ptr.is_null() {
        return STATE_DISABLED;
    }
    (*ptr).raw_state()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_set_autosuspend_enabled(
    ptr: *const AtomicSuspendState,
    enabled: bool,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).set_autosuspend_enabled(enabled)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_is_autosuspend_enabled(
    ptr: *const AtomicSuspendState,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).is_autosuspend_enabled()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_try_enter_preparing(
    ptr: *const AtomicSuspendState,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).try_enter_preparing()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_try_enter_suspend(
    ptr: *const AtomicSuspendState,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).try_enter_suspend()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_request_force_suspend(
    ptr: *const AtomicSuspendState,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).request_force_suspend()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_state_finish_suspend(
    ptr: *const AtomicSuspendState,
    reenable_autosuspend: bool,
) -> bool {
    if ptr.is_null() {
        return false;
    }
    (*ptr).finish_suspend(reenable_autosuspend)
}

#[no_mangle]
pub extern "C" fn suspend_rs_clock_new() -> *mut WakelockGenerationClock {
    Box::into_raw(Box::new(WakelockGenerationClock::new()))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_clock_free(ptr: *mut WakelockGenerationClock) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_clock_get(ptr: *const WakelockGenerationClock) -> u64 {
    if ptr.is_null() {
        return 0;
    }
    (*ptr).current()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_clock_bump(ptr: *const WakelockGenerationClock) -> u64 {
    if ptr.is_null() {
        return 0;
    }
    (*ptr).bump()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn cache_line_alignment_is_64_bytes() {
        assert_eq!(core::mem::align_of::<AtomicSuspendCounter>(), 64);
        assert_eq!(core::mem::align_of::<AtomicSuspendState>(), 64);
        assert_eq!(core::mem::align_of::<WakelockGenerationClock>(), 64);
    }

    #[test]
    fn counter_multithreaded_stress_8x10000() {
        const THREADS: usize = 8;
        const CYCLES: usize = 10_000;
        let counter = Arc::new(AtomicSuspendCounter::new());
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let c = Arc::clone(&counter);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..CYCLES {
                    c.inc_suspend_counter();
                    c.dec_suspend_counter();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let s = counter.stats();
        assert_eq!(s.current_count, 0);
        assert_eq!(s.total_acquires, (THREADS * CYCLES) as u64);
        assert_eq!(s.total_releases, (THREADS * CYCLES) as u64);
    }

    #[test]
    fn state_and_ffi_roundtrip() {
        unsafe {
            let c = suspend_rs_counter_new();
            let mut flag = false;
            assert_eq!(suspend_rs_counter_inc(c, &mut flag), 1);
            assert!(flag);
            assert_eq!(suspend_rs_counter_dec(c, &mut flag), 0);
            assert!(flag);
            suspend_rs_counter_free(c);

            let s = suspend_rs_state_new();
            assert!(suspend_rs_state_set_autosuspend_enabled(s, true));
            assert!(suspend_rs_state_try_enter_suspend(s));
            assert!(suspend_rs_state_finish_suspend(s, true));
            assert_eq!(suspend_rs_state_get(s), STATE_IDLE);
            suspend_rs_state_free(s);
        }
    }
}
