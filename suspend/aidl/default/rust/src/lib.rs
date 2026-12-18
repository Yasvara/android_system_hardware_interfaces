// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0
//
// libsuspend_rs — Hardware-optimized Rust core for android.system.suspend-service
// Target: Poco F7 (onyx / SM8735, Cortex-A720 + X4, ARMv9.2 +neon,+crc,+lse).

#![allow(clippy::all)]
#![allow(clippy::undocumented_unsafe_blocks)]
#![allow(unsafe_op_in_unsafe_fn)]

pub mod backoff;
pub mod control_state;
pub mod histogram;
pub mod simd_parse;
pub mod stats_format;
pub mod suspend_io;
pub mod sysfs_wakeup;
pub mod wakelock_atomic;
pub mod wakelock_table;
pub mod wakeup_list;
