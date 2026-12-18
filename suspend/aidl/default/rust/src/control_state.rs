// Copyright (C) 2026 Yasvara OS Project
// SPDX-License-Identifier: Apache-2.0
//
// Zero-allocation wakelock and suspend callback registries for
// android.system.suspend-service (libsuspend_rs).

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::slice;

#[derive(Default)]
struct IdentityHasher {
    state: u64,
}

impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.state = hash_wakelock_name(bytes);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = i;
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<IdentityHasher>>;

#[inline]
pub fn hash_wakelock_name(name: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        unsafe { hash_crc32_aarch64(name) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        hash_fnv1a_64(name)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
unsafe fn hash_crc32_aarch64(bytes: &[u8]) -> u64 {
    use core::arch::aarch64::{
        __crc32b, __crc32cb, __crc32cd, __crc32ch, __crc32cw, __crc32d, __crc32h, __crc32w,
    };

    let mut lo: u32 = 0x811c_9dc5;
    let mut hi: u32 = 0x9e37_79b9;
    let mut idx = 0usize;
    let len = bytes.len();

    while idx + 8 <= len {
        let chunk = u64::from_le_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]);
        lo = __crc32cd(lo, chunk);
        hi = __crc32d(hi, chunk);
        idx += 8;
    }
    if idx + 4 <= len {
        let chunk = u32::from_le_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
        ]);
        lo = __crc32cw(lo, chunk);
        hi = __crc32w(hi, chunk);
        idx += 4;
    }
    if idx + 2 <= len {
        let chunk = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
        lo = __crc32ch(lo, chunk);
        hi = __crc32h(hi, chunk);
        idx += 2;
    }
    if idx < len {
        let b = bytes[idx];
        lo = __crc32cb(lo, b);
        hi = __crc32b(hi, b);
    }

    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
#[inline]
fn hash_fnv1a_64(bytes: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

struct NameEntry {
    name: Box<[u8]>,
    tokens: Vec<u64>,
}

pub struct WakelockCallbackRegistry {
    buckets: FastHashMap<u64, Vec<NameEntry>>,
    watched_names: usize,
    total_regs: usize,
}

impl Default for WakelockCallbackRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WakelockCallbackRegistry {
    #[inline]
    pub fn new() -> Self {
        Self {
            buckets: FastHashMap::default(),
            watched_names: 0,
            total_regs: 0,
        }
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buckets: FastHashMap::with_capacity_and_hasher(
                capacity,
                BuildHasherDefault::default(),
            ),
            watched_names: 0,
            total_regs: 0,
        }
    }

    pub fn register(&mut self, token_id: u64, name: &[u8]) -> bool {
        let h = hash_wakelock_name(name);
        let bucket = self.buckets.entry(h).or_default();

        if let Some(entry) = bucket.iter_mut().find(|e| e.name.as_ref() == name) {
            if entry.tokens.contains(&token_id) {
                return false;
            }
            entry.tokens.push(token_id);
            self.total_regs += 1;
            return true;
        }

        bucket.push(NameEntry {
            name: name.to_vec().into_boxed_slice(),
            tokens: vec![token_id],
        });
        self.watched_names += 1;
        self.total_regs += 1;
        true
    }

    pub fn unregister_token(&mut self, token_id: u64) -> usize {
        let mut removed = 0usize;
        let mut empty_names = 0usize;

        self.buckets.retain(|_, bucket| {
            let mut i = 0;
            while i < bucket.len() {
                let entry = &mut bucket[i];
                if let Some(pos) = entry.tokens.iter().position(|&t| t == token_id) {
                    entry.tokens.swap_remove(pos);
                    removed += 1;
                }
                if entry.tokens.is_empty() {
                    bucket.swap_remove(i);
                    empty_names += 1;
                } else {
                    i += 1;
                }
            }
            !bucket.is_empty()
        });

        self.watched_names -= empty_names;
        self.total_regs -= removed;
        removed
    }

    #[inline]
    pub fn collect_targets(&self, name: &[u8], out_tokens: &mut [u64]) -> usize {
        if out_tokens.is_empty() {
            return 0;
        }
        let h = hash_wakelock_name(name);
        let Some(bucket) = self.buckets.get(&h) else {
            return 0;
        };
        let Some(entry) = bucket.iter().find(|e| e.name.as_ref() == name) else {
            return 0;
        };
        let count = entry.tokens.len().min(out_tokens.len());
        out_tokens[..count].copy_from_slice(&entry.tokens[..count]);
        count
    }

    #[inline]
    pub fn watched_names_count(&self) -> usize {
        self.watched_names
    }

    #[inline]
    pub fn total_registrations(&self) -> usize {
        self.total_regs
    }
}

pub struct SuspendCallbackRegistry {
    tokens: Vec<u64>,
}

impl Default for SuspendCallbackRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SuspendCallbackRegistry {
    #[inline]
    pub fn new() -> Self {
        Self { tokens: Vec::new() }
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            tokens: Vec::with_capacity(capacity),
        }
    }

    #[inline]
    pub fn register(&mut self, token_id: u64) -> bool {
        if self.tokens.contains(&token_id) {
            return false;
        }
        self.tokens.push(token_id);
        true
    }

    #[inline]
    pub fn unregister(&mut self, token_id: u64) -> bool {
        if let Some(pos) = self.tokens.iter().position(|&t| t == token_id) {
            self.tokens.remove(pos);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn snapshot_tokens(&self, out: &mut [u64]) -> usize {
        let count = self.tokens.len().min(out.len());
        if count > 0 {
            out[..count].copy_from_slice(&self.tokens[..count]);
        }
        count
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

#[no_mangle]
pub extern "C" fn suspend_rs_wl_cb_reg_new() -> *mut WakelockCallbackRegistry {
    Box::into_raw(Box::new(WakelockCallbackRegistry::new()))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_cb_reg_free(reg: *mut WakelockCallbackRegistry) {
    if !reg.is_null() {
        drop(Box::from_raw(reg));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_cb_reg_register(
    reg: *mut WakelockCallbackRegistry,
    token_id: u64,
    name_ptr: *const u8,
    name_len: usize,
) -> bool {
    if reg.is_null() || (name_len > 0 && name_ptr.is_null()) {
        return false;
    }
    let name = if name_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(name_ptr, name_len)
    };
    (*reg).register(token_id, name)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_cb_reg_unregister(
    reg: *mut WakelockCallbackRegistry,
    token_id: u64,
) -> usize {
    if reg.is_null() {
        return 0;
    }
    (*reg).unregister_token(token_id)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_cb_reg_collect(
    reg: *const WakelockCallbackRegistry,
    name_ptr: *const u8,
    name_len: usize,
    out_tokens: *mut u64,
    out_cap: usize,
) -> usize {
    if reg.is_null() || out_cap == 0 || out_tokens.is_null() || (name_len > 0 && name_ptr.is_null())
    {
        return 0;
    }
    let name = if name_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(name_ptr, name_len)
    };
    let out = slice::from_raw_parts_mut(out_tokens, out_cap);
    (*reg).collect_targets(name, out)
}

#[no_mangle]
pub extern "C" fn suspend_rs_suspend_cb_reg_new() -> *mut SuspendCallbackRegistry {
    Box::into_raw(Box::new(SuspendCallbackRegistry::new()))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_suspend_cb_reg_free(reg: *mut SuspendCallbackRegistry) {
    if !reg.is_null() {
        drop(Box::from_raw(reg));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_suspend_cb_reg_register(
    reg: *mut SuspendCallbackRegistry,
    token_id: u64,
) -> bool {
    if reg.is_null() {
        return false;
    }
    (*reg).register(token_id)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_suspend_cb_reg_unregister(
    reg: *mut SuspendCallbackRegistry,
    token_id: u64,
) -> bool {
    if reg.is_null() {
        return false;
    }
    (*reg).unregister(token_id)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_suspend_cb_reg_snapshot(
    reg: *const SuspendCallbackRegistry,
    out_tokens: *mut u64,
    out_cap: usize,
) -> usize {
    if reg.is_null() || out_cap == 0 || out_tokens.is_null() {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_tokens, out_cap);
    (*reg).snapshot_tokens(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_and_cleanup_and_ffi() {
        let mut reg = WakelockCallbackRegistry::new();
        assert!(reg.register(1, b"wl_a"));
        assert!(!reg.register(1, b"wl_a"));
        assert!(reg.register(1, b"wl_b"));
        assert!(reg.register(2, b"wl_b"));
        assert_eq!(reg.unregister_token(1), 2);
        let mut buf = [0u64; 4];
        assert_eq!(reg.collect_targets(b"wl_b", &mut buf), 1);
        assert_eq!(buf[0], 2);

        unsafe {
            let sreg = suspend_rs_suspend_cb_reg_new();
            assert!(suspend_rs_suspend_cb_reg_register(sreg, 10));
            assert!(!suspend_rs_suspend_cb_reg_register(sreg, 10));
            assert!(suspend_rs_suspend_cb_reg_register(sreg, 20));
            let mut out = [0u64; 4];
            assert_eq!(suspend_rs_suspend_cb_reg_snapshot(sreg, out.as_mut_ptr(), 4), 2);
            assert_eq!(&out[..2], &[10, 20]);
            suspend_rs_suspend_cb_reg_free(sreg);
        }
    }
}
