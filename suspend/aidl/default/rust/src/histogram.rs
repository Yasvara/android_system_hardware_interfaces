// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// Exact Rust parity implementation of AOSP `SuspendInfoHistogram`
// (`system/hardware/interfaces/suspend/aidl/default/SuspendInfoHistogram.h`)
// with AArch64 NEON (`asimd`) accelerated bin scanning and bucket summation.

#![allow(clippy::missing_safety_doc)]

use core::slice;

/// Exact Rust engine matching `android::system::suspend::V1_0::SuspendInfoHistogram`.
///
/// Given sorted exclusive upper bounds `[b0, b1, ..., b_{k-1}]`, maintains `k + 1` bins:
/// - Bin 0: `sample < b0`
/// - Bin `i` (`1 <= i < k`): `b_{i-1} <= sample < b_i`
/// - Bin `k`: `sample >= b_{k-1}`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspendInfoHistogramEngine {
    upper_bounds: Vec<i64>,
    bin_counts: Vec<i64>,
}

impl SuspendInfoHistogramEngine {
    /// Creates a new histogram from `upper_bounds` (unsorted input is sorted ascending).
    pub fn new(upper_bounds: &[i64]) -> Self {
        let mut sorted = upper_bounds.to_vec();
        sorted.sort_unstable();
        let bin_counts = vec![0i64; sorted.len() + 1];
        Self {
            upper_bounds: sorted,
            bin_counts,
        }
    }

    /// Finds the bin index for `sample` (first `i` where `upper_bounds[i] > sample`).
    #[inline]
    pub fn sample_bin_index(&self, sample: i64) -> usize {
        let bounds = &self.upper_bounds;
        let len = bounds.len();
        let mut i = 0usize;

        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::{vcgtq_s64, vdupq_n_s64, vgetq_lane_u64, vld1q_s64};
            let vsample = vdupq_n_s64(sample);
            while i + 2 <= len {
                let vb = vld1q_s64(bounds.as_ptr().add(i));
                let cmp = vcgtq_s64(vb, vsample);
                if vgetq_lane_u64::<0>(cmp) != 0 {
                    return i;
                }
                if vgetq_lane_u64::<1>(cmp) != 0 {
                    return i + 1;
                }
                i += 2;
            }
        }

        while i < len {
            if bounds[i] > sample {
                return i;
            }
            i += 1;
        }
        len
    }

    /// Records a single sample into its corresponding bin.
    #[inline]
    pub fn add_sample(&mut self, sample: i64) {
        let idx = self.sample_bin_index(sample);
        self.bin_counts[idx] = self.bin_counts[idx].saturating_add(1);
    }

    /// Returns the slice of bin counts (`len == upper_bounds.len() + 1`).
    #[inline]
    pub fn bin_counts(&self) -> &[i64] {
        &self.bin_counts
    }

    /// Returns the total sample count across all bins using AArch64 NEON reduction.
    #[inline]
    pub fn total_count(&self) -> i64 {
        sum_i64_slice(&self.bin_counts)
    }

    /// Resets all bin counts to zero while preserving upper bounds.
    #[inline]
    pub fn reset(&mut self) {
        self.bin_counts.fill(0);
    }
}

/// Sums an `i64` slice using AArch64 NEON `vaddq_s64` + `vaddvq_s64` (with scalar tail/fallback).
#[inline]
pub fn sum_i64_slice(data: &[i64]) -> i64 {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    let mut sum: i64 = unsafe {
        use core::arch::aarch64::{vaddq_s64, vaddvq_s64, vdupq_n_s64, vld1q_s64};
        let mut acc = vdupq_n_s64(0);
        while i + 2 <= data.len() {
            let v = vld1q_s64(data.as_ptr().add(i));
            acc = vaddq_s64(acc, v);
            i += 2;
        }
        vaddvq_s64(acc)
    };

    #[cfg(not(target_arch = "aarch64"))]
    let mut sum: i64 = 0;

    while i < data.len() {
        sum = sum.wrapping_add(data[i]);
        i += 1;
    }
    sum
}

// ============================================================================
// C FFI Exports
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_new(
    upper_bounds: *const i64,
    bounds_len: usize,
) -> *mut SuspendInfoHistogramEngine {
    let slice = if upper_bounds.is_null() || bounds_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(upper_bounds, bounds_len)
    };
    Box::into_raw(Box::new(SuspendInfoHistogramEngine::new(slice)))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_free(hist: *mut SuspendInfoHistogramEngine) {
    if !hist.is_null() {
        drop(Box::from_raw(hist));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_add(
    hist: *mut SuspendInfoHistogramEngine,
    sample: i64,
) {
    if !hist.is_null() {
        (*hist).add_sample(sample);
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_bin_count(
    hist: *const SuspendInfoHistogramEngine,
) -> usize {
    if hist.is_null() {
        return 0;
    }
    (*hist).bin_counts().len()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_total(
    hist: *const SuspendInfoHistogramEngine,
) -> i64 {
    if hist.is_null() {
        return 0;
    }
    (*hist).total_count()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_histogram_copy_buckets(
    hist: *const SuspendInfoHistogramEngine,
    out_buf: *mut i64,
    out_cap: usize,
) -> usize {
    if hist.is_null() || out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let counts = (*hist).bin_counts();
    let n = counts.len().min(out_cap);
    core::ptr::copy_nonoverlapping(counts.as_ptr(), out_buf, n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_sorted_and_unsorted() {
        for bounds in [&[10, 20, 30][..], &[20, 10, 30][..]] {
            let mut hist = SuspendInfoHistogramEngine::new(bounds);
            for s in [5, 9, 15, 25, 28, 28, 29, 35, 40, 100] {
                hist.add_sample(s);
            }
            assert_eq!(hist.bin_counts(), &[2, 1, 4, 3]);
            assert_eq!(hist.total_count(), 10);
        }
    }

    #[test]
    fn test_sample_on_boundary() {
        let mut hist = SuspendInfoHistogramEngine::new(&[10, 15, 20, 25]);
        for s in [10, 10, 20, 15, 15, 15, 25, 25, 25, 25] {
            hist.add_sample(s);
        }
        assert_eq!(hist.bin_counts(), &[0, 2, 3, 1, 4]);
        assert_eq!(hist.total_count(), 10);
    }

    #[test]
    fn test_no_bounds_and_single_bound() {
        let mut h0 = SuspendInfoHistogramEngine::new(&[]);
        h0.add_sample(0);
        h0.add_sample(100);
        h0.add_sample(1000);
        assert_eq!(h0.bin_counts(), &[3]);

        let mut h1 = SuspendInfoHistogramEngine::new(&[10]);
        for s in [5, 1, 9, 3, 10, 100] {
            h1.add_sample(s);
        }
        assert_eq!(h1.bin_counts(), &[4, 2]);
    }

    #[test]
    fn test_ffi_round_trip() {
        let bounds = [1000i64, 2500, 4000, 7000, 12000];
        unsafe {
            let h = suspend_rs_histogram_new(bounds.as_ptr(), bounds.len());
            assert_eq!(suspend_rs_histogram_bin_count(h), 6);
            suspend_rs_histogram_add(h, 500);
            suspend_rs_histogram_add(h, 2500);
            suspend_rs_histogram_add(h, 15000);
            assert_eq!(suspend_rs_histogram_total(h), 3);
            let mut out = [0i64; 6];
            assert_eq!(suspend_rs_histogram_copy_buckets(h, out.as_mut_ptr(), 6), 6);
            assert_eq!(out, [1, 0, 1, 0, 0, 1]);
            suspend_rs_histogram_free(h);
        }
    }
}
