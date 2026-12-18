// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// C/C++ FFI header for libsuspend_rs (android.system.suspend-service Rust core).

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// 1. simd_parse.rs — NEON / HW CRC32C parsing & hashing
// ============================================================================
bool suspend_rs_parse_i64(const uint8_t* ptr, size_t len, int64_t* out);
bool suspend_rs_parse_u64(const uint8_t* ptr, size_t len, uint64_t* out);
uint64_t suspend_rs_hash_bytes(const uint8_t* ptr, size_t len);

// ============================================================================
// 2. wakelock_atomic.rs — ARMv8.1 LSE lock-free counters & state machine
// ============================================================================
typedef struct AtomicSuspendCounter AtomicSuspendCounter;
typedef struct AtomicSuspendState AtomicSuspendState;
typedef struct WakelockGenerationClock WakelockGenerationClock;

typedef struct SuspendCounterStats {
    uint64_t total_acquires;
    uint64_t total_releases;
    uint64_t zero_transitions;
    uint64_t contention_events;
    uint32_t current_count;
    uint32_t _reserved;
} SuspendCounterStats;

AtomicSuspendCounter* suspend_rs_counter_new(void);
void suspend_rs_counter_free(AtomicSuspendCounter* ptr);
uint32_t suspend_rs_counter_inc(const AtomicSuspendCounter* ptr, bool* out_transitioned_from_zero);
uint32_t suspend_rs_counter_dec(const AtomicSuspendCounter* ptr, bool* out_reached_zero);
uint32_t suspend_rs_counter_get(const AtomicSuspendCounter* ptr);
bool suspend_rs_counter_is_blocked(const AtomicSuspendCounter* ptr);
bool suspend_rs_counter_stats(const AtomicSuspendCounter* ptr, SuspendCounterStats* out_stats);

AtomicSuspendState* suspend_rs_state_new(void);
void suspend_rs_state_free(AtomicSuspendState* ptr);
uint32_t suspend_rs_state_get(const AtomicSuspendState* ptr);
bool suspend_rs_state_set_autosuspend_enabled(const AtomicSuspendState* ptr, bool enabled);
bool suspend_rs_state_is_autosuspend_enabled(const AtomicSuspendState* ptr);
bool suspend_rs_state_try_enter_preparing(const AtomicSuspendState* ptr);
bool suspend_rs_state_try_enter_suspend(const AtomicSuspendState* ptr);
bool suspend_rs_state_request_force_suspend(const AtomicSuspendState* ptr);
bool suspend_rs_state_finish_suspend(const AtomicSuspendState* ptr, bool reenable_autosuspend);

WakelockGenerationClock* suspend_rs_clock_new(void);
void suspend_rs_clock_free(WakelockGenerationClock* ptr);
uint64_t suspend_rs_clock_get(const WakelockGenerationClock* ptr);
uint64_t suspend_rs_clock_bump(const WakelockGenerationClock* ptr);

// ============================================================================
// 3. sysfs_wakeup.rs — Zero-alloc /sys/class/wakeup/* scanner
// ============================================================================
typedef struct KernelWakeupSample {
    uint8_t name_buf[128];
    uint16_t name_len;
    int64_t active_count;
    int64_t event_count;
    int64_t wakeup_count;
    int64_t expire_count;
    int64_t active_time_ms;
    int64_t total_time_ms;
    int64_t max_time_ms;
    int64_t last_change_ms;
    int64_t prevent_suspend_time_ms;
    bool is_active;
} KernelWakeupSample;

size_t suspend_rs_scan_sysfs_wakeup(const uint8_t* path, size_t path_len,
                                    KernelWakeupSample* out_samples, size_t max_samples);
size_t suspend_rs_scan_sysfs_wakeup_fd(int32_t dir_fd, KernelWakeupSample* out_samples,
                                       size_t max_samples);

// ============================================================================
// 4. wakelock_table.rs — Arena-backed dual-LRU WakeLockEntryList engine
// ============================================================================
typedef struct WakeLockTable WakeLockTable;

typedef struct WakeLockInfoC {
    uint8_t name[128];
    uint16_t name_len;
    int32_t pid;
    int64_t active_count;
    int64_t last_change;
    int64_t max_time;
    int64_t total_time;
    bool is_active;
    int64_t active_time;
    bool is_kernel_wl;
    int64_t event_count;
    int64_t expire_count;
    int64_t prevent_suspend_time;
    int64_t wakeup_count;
} WakeLockInfoC;

WakeLockTable* suspend_rs_wl_table_new(size_t capacity);
void suspend_rs_wl_table_free(WakeLockTable* table);
void suspend_rs_wl_table_acquire(WakeLockTable* table, const uint8_t* name, size_t name_len,
                                 int32_t pid, int64_t time_now_ms);
void suspend_rs_wl_table_release(WakeLockTable* table, const uint8_t* name, size_t name_len,
                                 int32_t pid, int64_t time_now_ms);
void suspend_rs_wl_table_upsert_kernel(WakeLockTable* table, const uint8_t* name, size_t name_len,
                                       int64_t active_count, int64_t event_count,
                                       int64_t wakeup_count, int64_t expire_count,
                                       int64_t active_time, int64_t total_time, int64_t max_time,
                                       int64_t last_change, int64_t prevent_suspend_time);
size_t suspend_rs_wl_table_snapshot(const WakeLockTable* table, int64_t time_now_ms,
                                    WakeLockInfoC* out_buf, size_t out_cap);
size_t suspend_rs_wl_table_len(const WakeLockTable* table);
uint32_t suspend_rs_wl_table_nr_active_holders(const WakeLockTable* table, const uint8_t* name,
                                               size_t name_len, int32_t pid);
void suspend_rs_wl_table_clear(WakeLockTable* table);

// ============================================================================
// 5. wakeup_list.rs — Arena-backed LRU WakeupList engine
// ============================================================================
typedef struct WakeupListEngine WakeupListEngine;

typedef struct WakeupInfoC {
    uint8_t name[256];
    uint16_t name_len;
    int64_t count;
} WakeupInfoC;

WakeupListEngine* suspend_rs_wakeup_list_new(size_t capacity);
void suspend_rs_wakeup_list_free(WakeupListEngine* ptr);
void suspend_rs_wakeup_list_update(WakeupListEngine* ptr, const uint8_t* name, size_t name_len);
size_t suspend_rs_wakeup_list_len(const WakeupListEngine* ptr);
size_t suspend_rs_wakeup_list_snapshot(const WakeupListEngine* ptr, WakeupInfoC* out_buf,
                                       size_t max_count);

// ============================================================================
// 6. histogram.rs — NEON-accelerated SuspendInfoHistogram engine
// ============================================================================
typedef struct SuspendInfoHistogramEngine SuspendInfoHistogramEngine;

SuspendInfoHistogramEngine* suspend_rs_histogram_new(const int64_t* upper_bounds,
                                                     size_t bounds_len);
void suspend_rs_histogram_free(SuspendInfoHistogramEngine* hist);
void suspend_rs_histogram_add(SuspendInfoHistogramEngine* hist, int64_t sample);
size_t suspend_rs_histogram_bin_count(const SuspendInfoHistogramEngine* hist);
int64_t suspend_rs_histogram_total(const SuspendInfoHistogramEngine* hist);
size_t suspend_rs_histogram_copy_buckets(const SuspendInfoHistogramEngine* hist, int64_t* out_buf,
                                         size_t out_cap);

// ============================================================================
// 7. backoff.rs — Exponential sleep-time backoff & SuspendInfo accounting
// ============================================================================
typedef struct BackoffController BackoffController;

typedef struct SleepTimeConfigC {
    uint64_t base_sleep_time_ms;
    uint64_t max_sleep_time_ms;
    double sleep_time_scale_factor;
    uint32_t backoff_threshold;
    uint64_t short_suspend_threshold_ms;
    bool short_suspend_backoff_enabled;
    bool failed_suspend_backoff_enabled;
} SleepTimeConfigC;

typedef struct SuspendInfoC {
    int64_t suspend_attempt_count;
    int64_t failed_suspend_count;
    int64_t short_suspend_count;
    int64_t suspend_time_ms;
    int64_t failed_suspend_time_ms;
    int64_t short_suspend_time_ms;
    int64_t new_backoff_count;
    int64_t backoff_continue_count;
    int64_t sleep_time_ms;
} SuspendInfoC;

BackoffController* suspend_rs_backoff_new(const SleepTimeConfigC* cfg);
void suspend_rs_backoff_free(BackoffController* ctrl);
uint64_t suspend_rs_backoff_update(BackoffController* ctrl, bool suspend_success,
                                   int64_t time_in_suspend_ms);
bool suspend_rs_backoff_get_info(const BackoffController* ctrl, SuspendInfoC* out);
uint64_t suspend_rs_backoff_get_sleep_ms(const BackoffController* ctrl);
void suspend_rs_backoff_reset(BackoffController* ctrl);

// ============================================================================
// 8. suspend_io.rs — Zero-alloc kernel power sysfs I/O
// ============================================================================
typedef enum SuspendWriteStatus {
    SUSPEND_WRITE_OK = 0,
    SUSPEND_WRITE_BUSY = 1,
    SUSPEND_WRITE_INTERRUPTED = 2,
    SUSPEND_WRITE_INVALID_FD = 3,
    SUSPEND_WRITE_IO_ERROR = 4,
} SuspendWriteStatus;

ssize_t suspend_rs_io_read_wakeup_count(int32_t fd, uint8_t* out_buf, size_t out_cap);
SuspendWriteStatus suspend_rs_io_write_wakeup_count(int32_t fd, const uint8_t* count_bytes,
                                                    size_t len);
SuspendWriteStatus suspend_rs_io_write_state(int32_t fd, const uint8_t* state, size_t len);
size_t suspend_rs_io_read_resume_reason(int32_t fd, uint8_t* out_buf, size_t out_cap);
int64_t suspend_rs_io_boottime_ms(void);
int64_t suspend_rs_io_monotonic_ms(void);

// ============================================================================
// 9. stats_format.rs — Zero-alloc /sys/power/suspend_stats reader & formatter
// ============================================================================
typedef struct KernelSuspendStatsC {
    int32_t success;
    int32_t fail;
    int32_t failed_freeze;
    int32_t failed_prepare;
    int32_t failed_suspend;
    int32_t failed_suspend_late;
    int32_t failed_suspend_noirq;
    int32_t failed_resume;
    int32_t failed_resume_early;
    int32_t failed_resume_noirq;
    int32_t last_failed_errno;
    uint8_t last_failed_dev[64];
    uint8_t last_failed_step[64];
} KernelSuspendStatsC;

bool suspend_rs_read_kernel_suspend_stats(const uint8_t* dir_path, size_t dir_path_len,
                                          KernelSuspendStatsC* out_stats);
size_t suspend_rs_format_suspend_stats(const KernelSuspendStatsC* stats, uint8_t* out_buf,
                                       size_t out_cap);

// ============================================================================
// 10. control_state.rs — Deduplicated callback registries
// ============================================================================
typedef struct WakelockCallbackRegistry WakelockCallbackRegistry;
typedef struct SuspendCallbackRegistry SuspendCallbackRegistry;

WakelockCallbackRegistry* suspend_rs_wl_cb_reg_new(void);
void suspend_rs_wl_cb_reg_free(WakelockCallbackRegistry* reg);
bool suspend_rs_wl_cb_reg_register(WakelockCallbackRegistry* reg, uint64_t token_id,
                                   const uint8_t* name_ptr, size_t name_len);
size_t suspend_rs_wl_cb_reg_unregister(WakelockCallbackRegistry* reg, uint64_t token_id);
size_t suspend_rs_wl_cb_reg_collect(const WakelockCallbackRegistry* reg, const uint8_t* name_ptr,
                                    size_t name_len, uint64_t* out_tokens, size_t out_cap);

SuspendCallbackRegistry* suspend_rs_suspend_cb_reg_new(void);
void suspend_rs_suspend_cb_reg_free(SuspendCallbackRegistry* reg);
bool suspend_rs_suspend_cb_reg_register(SuspendCallbackRegistry* reg, uint64_t token_id);
bool suspend_rs_suspend_cb_reg_unregister(SuspendCallbackRegistry* reg, uint64_t token_id);
size_t suspend_rs_suspend_cb_reg_snapshot(const SuspendCallbackRegistry* reg, uint64_t* out_tokens,
                                          size_t out_cap);

#ifdef __cplusplus
}
#endif
