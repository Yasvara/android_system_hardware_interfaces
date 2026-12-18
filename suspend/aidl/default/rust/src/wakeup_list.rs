//! Arena-backed intrusive LRU wakeup reason tracker for `android.system.suspend-service`.
//!
//! Matches AOSP `WakeupList` semantics (`update`, `getWakeStats`, capacity=0 no-op,
//! `;`-joined multi-reason updates, MRU promotion, and LRU eviction) with zero per-node
//! heap allocations and AArch64 hardware CRC32C hashing (with a bit-identical scalar
//! fallback for `rust_test_host`).

use core::slice;

/// Maximum wakeup reason length in bytes stored per entry.
pub const MAX_WAKEUP_REASON_LEN: usize = 256;

/// Sentinel arena index representing a null link or empty hash slot.
const NONE: u32 = u32::MAX;

/// C-ABI wakeup reason entry matching `WakeupInfo` fields.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeupInfoC {
    pub name: [u8; MAX_WAKEUP_REASON_LEN],
    pub name_len: u16,
    pub count: i64,
}

impl WakeupInfoC {
    /// Returns the valid byte slice of the wakeup reason name.
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(MAX_WAKEUP_REASON_LEN);
        &self.name[..len]
    }
}

impl Default for WakeupInfoC {
    fn default() -> Self {
        Self {
            name: [0u8; MAX_WAKEUP_REASON_LEN],
            name_len: 0,
            count: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct Node {
    name: [u8; MAX_WAKEUP_REASON_LEN],
    name_len: u16,
    count: i64,
    hash: u32,
    prev: u32,
    next: u32,
}

impl Node {
    #[inline]
    fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
fn crc32c(bytes: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0usize;
    let len = bytes.len();

    unsafe {
        while i + 8 <= len {
            let chunk = u64::from_le_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
                bytes[i + 4],
                bytes[i + 5],
                bytes[i + 6],
                bytes[i + 7],
            ]);
            crc = __crc32cd(crc, chunk);
            i += 8;
        }
        if i + 4 <= len {
            let chunk = u32::from_le_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
            ]);
            crc = __crc32cw(crc, chunk);
            i += 4;
        }
        if i + 2 <= len {
            let chunk = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            crc = __crc32ch(crc, chunk);
            i += 2;
        }
        if i < len {
            crc = __crc32cb(crc, bytes[i]);
        }
    }

    !crc
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
#[inline]
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Arena-backed intrusive doubly-linked LRU wakeup reason list.
pub struct WakeupListEngine {
    nodes: Vec<Node>,
    table: Vec<u32>,
    head: u32,
    tail: u32,
    len: usize,
    capacity: usize,
    total_wakeups: u64,
}

impl WakeupListEngine {
    pub fn new(capacity: usize) -> Self {
        let clamped_cap = capacity.min((u32::MAX as usize) - 1);
        if clamped_cap == 0 {
            return Self {
                nodes: Vec::new(),
                table: Vec::new(),
                head: NONE,
                tail: NONE,
                len: 0,
                capacity: 0,
                total_wakeups: 0,
            };
        }

        let table_size = clamped_cap
            .saturating_mul(2)
            .max(16)
            .next_power_of_two();

        Self {
            nodes: Vec::with_capacity(clamped_cap),
            table: vec![NONE; table_size],
            head: NONE,
            tail: NONE,
            len: 0,
            capacity: clamped_cap,
            total_wakeups: 0,
        }
    }

    pub fn update_single(&mut self, reason: &[u8]) {
        self.total_wakeups = self.total_wakeups.saturating_add(1);
        if self.capacity == 0 {
            return;
        }

        let key_len = reason.len().min(MAX_WAKEUP_REASON_LEN);
        let key = &reason[..key_len];
        let hash = crc32c(key);

        if let Some(idx) = self.table_lookup(hash, key) {
            self.nodes[idx as usize].count = self.nodes[idx as usize].count.saturating_add(1);
            if idx != self.head {
                self.unlink(idx);
                self.push_front(idx);
            }
            return;
        }

        let slot_idx = if self.len < self.capacity {
            let idx = self.nodes.len() as u32;
            let mut name = [0u8; MAX_WAKEUP_REASON_LEN];
            name[..key_len].copy_from_slice(key);
            self.nodes.push(Node {
                name,
                name_len: key_len as u16,
                count: 1,
                hash,
                prev: NONE,
                next: NONE,
            });
            self.len += 1;
            idx
        } else {
            let evict_idx = self.tail;
            let evict_hash = self.nodes[evict_idx as usize].hash;
            self.table_remove(evict_hash, evict_idx);
            self.unlink(evict_idx);

            let node = &mut self.nodes[evict_idx as usize];
            node.name.fill(0);
            node.name[..key_len].copy_from_slice(key);
            node.name_len = key_len as u16;
            node.count = 1;
            node.hash = hash;
            evict_idx
        };

        self.push_front(slot_idx);
        self.table_insert(hash, slot_idx);
    }

    pub fn update_batch(&mut self, reasons: &[&[u8]]) {
        if reasons.is_empty() {
            return;
        }
        if reasons.len() == 1 {
            self.update_single(reasons[0]);
            return;
        }

        let mut buf = [0u8; MAX_WAKEUP_REASON_LEN];
        let mut pos = 0usize;

        for (i, &part) in reasons.iter().enumerate() {
            if i > 0 {
                if pos >= MAX_WAKEUP_REASON_LEN {
                    break;
                }
                buf[pos] = b';';
                pos += 1;
            }
            let remaining = MAX_WAKEUP_REASON_LEN - pos;
            if remaining == 0 {
                break;
            }
            let copy_len = part.len().min(remaining);
            buf[pos..pos + copy_len].copy_from_slice(&part[..copy_len]);
            pos += copy_len;
        }

        self.update_single(&buf[..pos]);
    }

    pub fn get_wake_stats(&self, out: &mut Vec<WakeupInfoC>) {
        out.clear();
        out.reserve(self.len);
        let mut cur = self.head;
        while cur != NONE {
            let node = &self.nodes[cur as usize];
            out.push(WakeupInfoC {
                name: node.name,
                name_len: node.name_len,
                count: node.count,
            });
            cur = node.next;
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn total_wakeups(&self) -> u64 {
        self.total_wakeups
    }

    #[inline]
    fn table_mask(&self) -> usize {
        self.table.len() - 1
    }

    #[inline]
    fn table_lookup(&self, hash: u32, key: &[u8]) -> Option<u32> {
        let mask = self.table_mask();
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = self.table[slot];
            if entry == NONE {
                return None;
            }
            let node = &self.nodes[entry as usize];
            if node.hash == hash && node.name_bytes() == key {
                return Some(entry);
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    fn table_insert(&mut self, hash: u32, idx: u32) {
        let mask = self.table_mask();
        let mut slot = (hash as usize) & mask;
        while self.table[slot] != NONE {
            slot = (slot + 1) & mask;
        }
        self.table[slot] = idx;
    }

    #[inline]
    fn table_remove(&mut self, hash: u32, target_idx: u32) {
        let mask = self.table_mask();
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = self.table[slot];
            if entry == NONE {
                return;
            }
            if entry == target_idx {
                break;
            }
            slot = (slot + 1) & mask;
        }

        let mut hole = slot;
        let mut cur = (hole + 1) & mask;
        loop {
            let entry = self.table[cur];
            if entry == NONE {
                self.table[hole] = NONE;
                return;
            }
            let home = (self.nodes[entry as usize].hash as usize) & mask;
            let dist_hole = hole.wrapping_sub(home) & mask;
            let dist_cur = cur.wrapping_sub(home) & mask;
            if dist_hole < dist_cur {
                self.table[hole] = entry;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }

    #[inline]
    fn unlink(&mut self, idx: u32) {
        let prev = self.nodes[idx as usize].prev;
        let next = self.nodes[idx as usize].next;

        if prev != NONE {
            self.nodes[prev as usize].next = next;
        } else {
            self.head = next;
        }

        if next != NONE {
            self.nodes[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }

        self.nodes[idx as usize].prev = NONE;
        self.nodes[idx as usize].next = NONE;
    }

    #[inline]
    fn push_front(&mut self, idx: u32) {
        self.nodes[idx as usize].prev = NONE;
        self.nodes[idx as usize].next = self.head;

        if self.head != NONE {
            self.nodes[self.head as usize].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }
}

#[no_mangle]
pub extern "C" fn suspend_rs_wakeup_list_new(capacity: usize) -> *mut WakeupListEngine {
    Box::into_raw(Box::new(WakeupListEngine::new(capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wakeup_list_free(ptr: *mut WakeupListEngine) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wakeup_list_update(
    ptr: *mut WakeupListEngine,
    name: *const u8,
    name_len: usize,
) {
    if ptr.is_null() {
        return;
    }
    let bytes = if name_len == 0 {
        &[]
    } else if name.is_null() {
        return;
    } else {
        slice::from_raw_parts(name, name_len)
    };
    (*ptr).update_single(bytes);
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wakeup_list_len(ptr: *const WakeupListEngine) -> usize {
    if ptr.is_null() {
        return 0;
    }
    (*ptr).len()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wakeup_list_snapshot(
    ptr: *const WakeupListEngine,
    out_buf: *mut WakeupInfoC,
    max_count: usize,
) -> usize {
    if ptr.is_null() || out_buf.is_null() || max_count == 0 {
        return 0;
    }

    let engine = &*ptr;
    let mut written = 0usize;
    let mut cur = engine.head;

    while cur != NONE && written < max_count {
        let node = &engine.nodes[cur as usize];
        out_buf.add(written).write(WakeupInfoC {
            name: node.name,
            name_len: node.name_len,
            count: node.count,
        });
        written += 1;
        cur = node.next;
    }

    written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats_vec(engine: &WakeupListEngine) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        engine.get_wake_stats(&mut out);
        out.into_iter()
            .map(|w| (String::from_utf8_lossy(w.name_bytes()).into_owned(), w.count))
            .collect()
    }

    #[test]
    fn test_empty_and_zero_capacity() {
        let mut zero = WakeupListEngine::new(0);
        assert_eq!(zero.capacity(), 0);
        assert_eq!(zero.len(), 0);
        zero.update_single(b"a");
        zero.update_batch(&[b"a", b"b"]);
        assert_eq!(zero.len(), 0);
        assert_eq!(zero.total_wakeups(), 2);
    }

    #[test]
    fn test_mru_promotion_and_lru_eviction() {
        let mut list = WakeupListEngine::new(3);
        list.update_single(b"a");
        list.update_single(b"b");
        list.update_single(b"a");
        list.update_single(b"c");
        list.update_single(b"c");
        list.update_single(b"c");
        list.update_single(b"d");
        assert_eq!(
            stats_vec(&list),
            vec![
                ("d".to_string(), 1),
                ("c".to_string(), 3),
                ("a".to_string(), 2),
            ]
        );
    }

    #[test]
    fn test_batch_updates_and_truncation() {
        let mut list = WakeupListEngine::new(4);
        list.update_batch(&[b"a", b"b"]);
        list.update_batch(&[b"a", b"b"]);
        assert_eq!(stats_vec(&list), vec![("a;b".to_string(), 2)]);

        let long_a = vec![b'A'; 400];
        list.update_single(&long_a);
        let mut out = Vec::new();
        list.get_wake_stats(&mut out);
        assert_eq!(out[0].name_len as usize, MAX_WAKEUP_REASON_LEN);
    }

    #[test]
    fn test_many_evictions_and_ffi() {
        let mut list = WakeupListEngine::new(16);
        for i in 0..500u32 {
            let key = format!("wakeup_reason_{}", i);
            list.update_single(key.as_bytes());
        }
        assert_eq!(list.len(), 16);

        unsafe {
            let ptr = suspend_rs_wakeup_list_new(2);
            let r1 = b"pmic_rtc";
            let r2 = b"modem_qmi";
            let r3 = b"wlan_wow";
            suspend_rs_wakeup_list_update(ptr, r1.as_ptr(), r1.len());
            suspend_rs_wakeup_list_update(ptr, r2.as_ptr(), r2.len());
            suspend_rs_wakeup_list_update(ptr, r1.as_ptr(), r1.len());
            suspend_rs_wakeup_list_update(ptr, r3.as_ptr(), r3.len());
            assert_eq!(suspend_rs_wakeup_list_len(ptr), 2);
            let mut buf = [WakeupInfoC::default(); 4];
            let n = suspend_rs_wakeup_list_snapshot(ptr, buf.as_mut_ptr(), buf.len());
            assert_eq!(n, 2);
            assert_eq!(buf[0].name_bytes(), r3);
            assert_eq!(buf[1].name_bytes(), r1);
            assert_eq!(buf[1].count, 2);
            suspend_rs_wakeup_list_free(ptr);
        }
    }
}
