// Copyright 2026 Yasvara OS Project
// SPDX-License-Identifier: Apache-2.0
//
// Arena-backed intrusive doubly-linked LRU + open-addressed CRC32C index
// replacing AOSP `WakeLockEntryList` for `android.system.suspend-service`.

use std::ptr;

pub const MAX_NAME_LEN: usize = 128;
pub const KERNEL_WAKELOCK_PID: i32 = -1;
const NONE: u32 = u32::MAX;
const TOMBSTONE: u32 = u32::MAX - 1;
const MIN_SLOTS: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeLockInfoC {
    pub name: [u8; MAX_NAME_LEN],
    pub name_len: u16,
    pub pid: i32,
    pub active_count: i64,
    pub last_change: i64,
    pub max_time: i64,
    pub total_time: i64,
    pub is_active: bool,
    pub active_time: i64,
    pub is_kernel_wl: bool,
    pub event_count: i64,
    pub expire_count: i64,
    pub prevent_suspend_time: i64,
    pub wakeup_count: i64,
}

impl Default for WakeLockInfoC {
    #[inline]
    fn default() -> Self {
        Self {
            name: [0u8; MAX_NAME_LEN],
            name_len: 0,
            pid: 0,
            active_count: 0,
            last_change: 0,
            max_time: 0,
            total_time: 0,
            is_active: false,
            active_time: 0,
            is_kernel_wl: false,
            event_count: 0,
            expire_count: 0,
            prevent_suspend_time: 0,
            wakeup_count: 0,
        }
    }
}

impl WakeLockInfoC {
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(MAX_NAME_LEN);
        &self.name[..len]
    }
}

#[derive(Clone, Copy, Debug)]
struct Node {
    info: WakeLockInfoC,
    hash: u64,
    active_refs: u32,
    prev: u32,
    next: u32,
    inact_prev: u32,
    inact_next: u32,
    occupied: bool,
}

impl Node {
    #[inline]
    fn empty() -> Self {
        Self {
            info: WakeLockInfoC::default(),
            hash: 0,
            active_refs: 0,
            prev: NONE,
            next: NONE,
            inact_prev: NONE,
            inact_next: NONE,
            occupied: false,
        }
    }

    #[inline]
    fn name_slice(&self) -> &[u8] {
        let len = (self.info.name_len as usize).min(MAX_NAME_LEN);
        &self.info.name[..len]
    }
}

#[inline]
fn hash_key(name: &[u8], pid: i32) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32cw};
        unsafe {
            let mut h1 = __crc32cw(0xffff_ffffu32, pid as u32);
            let mut h2 = __crc32cw(0x9e37_79b9u32, (pid as u32).rotate_left(13));
            let mut chunks = name.chunks_exact(8);
            for chunk in &mut chunks {
                let word = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3],
                    chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                h1 = __crc32cd(h1, word);
                h2 = __crc32cd(h2, word.rotate_left(7));
            }
            for &b in chunks.remainder() {
                h1 = __crc32cb(h1, b);
                h2 = __crc32cb(h2, b ^ 0x5a);
            }
            avalanche64(((h1 as u64) << 32) | (h2 as u64))
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut h = FNV_OFFSET;
        for b in pid.to_le_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
        for &b in name {
            h ^= b as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
        avalanche64(h)
    }
}

#[inline]
fn avalanche64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

#[inline]
fn clamp_name(name: &[u8]) -> &[u8] {
    if name.len() > MAX_NAME_LEN {
        &name[..MAX_NAME_LEN]
    } else {
        name
    }
}

#[inline]
fn copy_name(dst: &mut [u8; MAX_NAME_LEN], src: &[u8]) -> u16 {
    let clamped = clamp_name(src);
    dst[..clamped.len()].copy_from_slice(clamped);
    if clamped.len() < MAX_NAME_LEN {
        dst[clamped.len()..].fill(0);
    }
    clamped.len() as u16
}

pub struct WakeLockTable {
    capacity: usize,
    nodes: Vec<Node>,
    free_head: u32,
    head: u32,
    tail: u32,
    inact_head: u32,
    inact_tail: u32,
    slots: Vec<u32>,
    len: usize,
    tombstones: usize,
    active_entries: usize,
}

impl WakeLockTable {
    pub fn new(capacity: usize) -> Self {
        let initial_slots = capacity
            .saturating_mul(2)
            .max(MIN_SLOTS)
            .next_power_of_two();
        Self {
            capacity,
            nodes: Vec::with_capacity(capacity.min(1024)),
            free_head: NONE,
            head: NONE,
            tail: NONE,
            inact_head: NONE,
            inact_tail: NONE,
            slots: vec![NONE; initial_slots],
            len: 0,
            tombstones: 0,
            active_entries: 0,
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
    pub fn active_count(&self) -> usize {
        self.active_entries
    }

    #[inline]
    pub fn nr_active_holders(&self, name: &[u8], pid: i32) -> u32 {
        let cname = clamp_name(name);
        let hash = hash_key(cname, pid);
        match self.find_node(cname, pid, hash) {
            Some(idx) => self.nodes[idx as usize].active_refs,
            None => 0,
        }
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_head = NONE;
        self.head = NONE;
        self.tail = NONE;
        self.inact_head = NONE;
        self.inact_tail = NONE;
        self.slots.fill(NONE);
        self.len = 0;
        self.tombstones = 0;
        self.active_entries = 0;
    }

    pub fn update_on_acquire(&mut self, name: &[u8], pid: i32, time_now_ms: i64) {
        if self.capacity == 0 {
            return;
        }
        let cname = clamp_name(name);
        let hash = hash_key(cname, pid);

        if let Some(idx) = self.find_node(cname, pid, hash) {
            self.mru_move_to_front(idx);
            let was_active = self.nodes[idx as usize].info.is_active;
            if was_active {
                let node = &mut self.nodes[idx as usize];
                node.info.active_count = node.info.active_count.saturating_add(1);
                node.active_refs = node.active_refs.saturating_add(1);
            } else {
                self.inact_unlink(idx);
                let node = &mut self.nodes[idx as usize];
                node.info.is_active = true;
                node.info.active_time = 0;
                node.info.active_count = node.info.active_count.saturating_add(1);
                node.info.last_change = time_now_ms;
                node.active_refs = 1;
                self.active_entries += 1;
            }
            return;
        }

        self.evict_if_full();
        let idx = self.alloc_node();
        {
            let node = &mut self.nodes[idx as usize];
            node.info = WakeLockInfoC::default();
            node.info.name_len = copy_name(&mut node.info.name, cname);
            node.info.pid = pid;
            node.info.active_count = 1;
            node.info.last_change = time_now_ms;
            node.info.is_active = true;
            node.info.is_kernel_wl = false;
            node.hash = hash;
            node.active_refs = 1;
            node.occupied = true;
        }
        self.mru_push_front(idx);
        self.index_insert(idx, hash);
        self.len += 1;
        self.active_entries += 1;
    }

    pub fn update_on_release(&mut self, name: &[u8], pid: i32, time_now_ms: i64) {
        let cname = clamp_name(name);
        let hash = hash_key(cname, pid);

        let idx = match self.find_node(cname, pid, hash) {
            Some(i) => i,
            None => return,
        };

        if !self.nodes[idx as usize].info.is_active {
            return;
        }

        self.mru_move_to_front(idx);

        if self.nodes[idx as usize].active_refs > 1 {
            self.nodes[idx as usize].active_refs -= 1;
            return;
        }

        {
            let node = &mut self.nodes[idx as usize];
            node.active_refs = 0;
            let time_diff = time_now_ms.saturating_sub(node.info.last_change).max(0);
            node.info.total_time = node.info.total_time.saturating_add(time_diff);
            if time_diff > node.info.max_time {
                node.info.max_time = time_diff;
            }
            node.info.active_time = 0;
            node.info.is_active = false;
            node.info.last_change = time_now_ms;
        }
        self.active_entries = self.active_entries.saturating_sub(1);
        self.inact_push_front(idx);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_kernel_stat(
        &mut self,
        name: &[u8],
        active_count: i64,
        event_count: i64,
        wakeup_count: i64,
        expire_count: i64,
        active_time: i64,
        total_time: i64,
        max_time: i64,
        last_change: i64,
        prevent_suspend_time: i64,
    ) {
        if self.capacity == 0 {
            return;
        }
        let cname = clamp_name(name);
        let hash = hash_key(cname, KERNEL_WAKELOCK_PID);
        let is_active = active_time > 0;

        if let Some(idx) = self.find_node(cname, KERNEL_WAKELOCK_PID, hash) {
            let was_active = self.nodes[idx as usize].info.is_active;
            {
                let info = &mut self.nodes[idx as usize].info;
                info.active_count = active_count;
                info.event_count = event_count;
                info.wakeup_count = wakeup_count;
                info.expire_count = expire_count;
                info.active_time = active_time;
                info.total_time = total_time;
                info.max_time = max_time;
                info.last_change = last_change;
                info.prevent_suspend_time = prevent_suspend_time;
                info.is_active = is_active;
                info.is_kernel_wl = true;
                info.pid = KERNEL_WAKELOCK_PID;
            }
            self.mru_move_to_front(idx);
            match (was_active, is_active) {
                (true, false) => {
                    self.active_entries = self.active_entries.saturating_sub(1);
                    self.inact_push_front(idx);
                }
                (false, true) => {
                    self.inact_unlink(idx);
                    self.active_entries += 1;
                }
                (false, false) => {
                    self.inact_move_to_front(idx);
                }
                (true, true) => {}
            }
            return;
        }

        self.evict_if_full();
        let idx = self.alloc_node();
        {
            let node = &mut self.nodes[idx as usize];
            node.info = WakeLockInfoC::default();
            node.info.name_len = copy_name(&mut node.info.name, cname);
            node.info.pid = KERNEL_WAKELOCK_PID;
            node.info.active_count = active_count;
            node.info.event_count = event_count;
            node.info.wakeup_count = wakeup_count;
            node.info.expire_count = expire_count;
            node.info.active_time = active_time;
            node.info.total_time = total_time;
            node.info.max_time = max_time;
            node.info.last_change = last_change;
            node.info.prevent_suspend_time = prevent_suspend_time;
            node.info.is_active = is_active;
            node.info.is_kernel_wl = true;
            node.hash = hash;
            node.active_refs = 0;
            node.occupied = true;
        }
        self.mru_push_front(idx);
        if is_active {
            self.active_entries += 1;
        } else {
            self.inact_push_front(idx);
        }
        self.index_insert(idx, hash);
        self.len += 1;
    }

    pub fn snapshot(&self, time_now_ms: i64, out: &mut Vec<WakeLockInfoC>) {
        out.clear();
        out.reserve(self.len);
        let mut cur = self.head;
        while cur != NONE {
            let node = &self.nodes[cur as usize];
            out.push(Self::materialize_entry(&node.info, time_now_ms));
            cur = node.next;
        }
    }

    #[inline]
    fn materialize_entry(info: &WakeLockInfoC, time_now_ms: i64) -> WakeLockInfoC {
        let mut entry = *info;
        if !entry.is_kernel_wl && entry.is_active {
            let delta = time_now_ms.saturating_sub(entry.last_change).max(0);
            entry.active_time = delta;
            entry.total_time = entry.total_time.saturating_add(delta);
            if delta > entry.max_time {
                entry.max_time = delta;
            }
        }
        entry
    }

    #[inline]
    fn evict_if_full(&mut self) {
        while self.len >= self.capacity {
            let victim = self.inact_tail;
            if victim == NONE {
                break;
            }
            self.evict_node(victim);
        }
    }

    fn evict_node(&mut self, idx: u32) {
        let hash = self.nodes[idx as usize].hash;
        self.index_remove(idx, hash);
        self.mru_unlink(idx);
        self.inact_unlink(idx);
        self.free_node(idx);
        self.len -= 1;
    }

    #[inline]
    fn alloc_node(&mut self) -> u32 {
        if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = self.nodes[idx as usize].next;
            let node = &mut self.nodes[idx as usize];
            node.prev = NONE;
            node.next = NONE;
            node.inact_prev = NONE;
            node.inact_next = NONE;
            idx
        } else {
            let idx = self.nodes.len() as u32;
            self.nodes.push(Node::empty());
            idx
        }
    }

    #[inline]
    fn free_node(&mut self, idx: u32) {
        let node = &mut self.nodes[idx as usize];
        node.occupied = false;
        node.active_refs = 0;
        node.prev = NONE;
        node.inact_prev = NONE;
        node.inact_next = NONE;
        node.next = self.free_head;
        self.free_head = idx;
    }

    #[inline]
    fn mru_push_front(&mut self, idx: u32) {
        let old_head = self.head;
        self.nodes[idx as usize].prev = NONE;
        self.nodes[idx as usize].next = old_head;
        if old_head != NONE {
            self.nodes[old_head as usize].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    #[inline]
    fn mru_unlink(&mut self, idx: u32) {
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
    fn mru_move_to_front(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        self.mru_unlink(idx);
        self.mru_push_front(idx);
    }

    #[inline]
    fn inact_push_front(&mut self, idx: u32) {
        let old_head = self.inact_head;
        self.nodes[idx as usize].inact_prev = NONE;
        self.nodes[idx as usize].inact_next = old_head;
        if old_head != NONE {
            self.nodes[old_head as usize].inact_prev = idx;
        } else {
            self.inact_tail = idx;
        }
        self.inact_head = idx;
    }

    #[inline]
    fn inact_unlink(&mut self, idx: u32) {
        let prev = self.nodes[idx as usize].inact_prev;
        let next = self.nodes[idx as usize].inact_next;
        if prev != NONE {
            self.nodes[prev as usize].inact_next = next;
        } else if self.inact_head == idx {
            self.inact_head = next;
        }
        if next != NONE {
            self.nodes[next as usize].inact_prev = prev;
        } else if self.inact_tail == idx {
            self.inact_tail = prev;
        }
        self.nodes[idx as usize].inact_prev = NONE;
        self.nodes[idx as usize].inact_next = NONE;
    }

    #[inline]
    fn inact_move_to_front(&mut self, idx: u32) {
        if self.inact_head == idx {
            return;
        }
        self.inact_unlink(idx);
        self.inact_push_front(idx);
    }

    #[inline]
    fn find_node(&self, cname: &[u8], pid: i32, hash: u64) -> Option<u32> {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot == NONE {
                return None;
            }
            if slot != TOMBSTONE {
                let node = &self.nodes[slot as usize];
                if node.hash == hash && node.info.pid == pid && node.name_slice() == cname {
                    return Some(slot);
                }
            }
            pos = (pos + 1) & mask;
        }
    }

    fn index_insert(&mut self, idx: u32, hash: u64) {
        if (self.len + self.tombstones + 1) * 10 >= self.slots.len() * 7 {
            let new_cap = if (self.len + 1) * 10 >= self.slots.len() * 7 {
                self.slots.len() * 2
            } else {
                self.slots.len()
            };
            self.rehash(new_cap);
        }
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot == NONE {
                self.slots[pos] = idx;
                return;
            }
            if slot == TOMBSTONE {
                self.slots[pos] = idx;
                self.tombstones -= 1;
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn index_remove(&mut self, idx: u32, hash: u64) {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot == NONE {
                return;
            }
            if slot == idx {
                self.slots[pos] = TOMBSTONE;
                self.tombstones += 1;
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn rehash(&mut self, new_cap: usize) {
        let mut new_slots = vec![NONE; new_cap];
        let mask = new_cap - 1;
        let mut cur = self.head;
        while cur != NONE {
            let node = &self.nodes[cur as usize];
            let mut pos = (node.hash as usize) & mask;
            while new_slots[pos] != NONE {
                pos = (pos + 1) & mask;
            }
            new_slots[pos] = cur;
            cur = node.next;
        }
        self.slots = new_slots;
        self.tombstones = 0;
    }
}

#[inline]
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    }
}

#[no_mangle]
pub extern "C" fn suspend_rs_wl_table_new(capacity: usize) -> *mut WakeLockTable {
    Box::into_raw(Box::new(WakeLockTable::new(capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_free(table: *mut WakeLockTable) {
    if !table.is_null() {
        drop(Box::from_raw(table));
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_acquire(
    table: *mut WakeLockTable,
    name: *const u8,
    name_len: usize,
    pid: i32,
    time_now_ms: i64,
) {
    if table.is_null() {
        return;
    }
    (*table).update_on_acquire(slice_from_raw(name, name_len), pid, time_now_ms);
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_release(
    table: *mut WakeLockTable,
    name: *const u8,
    name_len: usize,
    pid: i32,
    time_now_ms: i64,
) {
    if table.is_null() {
        return;
    }
    (*table).update_on_release(slice_from_raw(name, name_len), pid, time_now_ms);
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_upsert_kernel(
    table: *mut WakeLockTable,
    name: *const u8,
    name_len: usize,
    active_count: i64,
    event_count: i64,
    wakeup_count: i64,
    expire_count: i64,
    active_time: i64,
    total_time: i64,
    max_time: i64,
    last_change: i64,
    prevent_suspend_time: i64,
) {
    if table.is_null() {
        return;
    }
    (*table).upsert_kernel_stat(
        slice_from_raw(name, name_len),
        active_count,
        event_count,
        wakeup_count,
        expire_count,
        active_time,
        total_time,
        max_time,
        last_change,
        prevent_suspend_time,
    );
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_snapshot(
    table: *const WakeLockTable,
    time_now_ms: i64,
    out_buf: *mut WakeLockInfoC,
    out_cap: usize,
) -> usize {
    if table.is_null() || out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let tbl = &*table;
    let mut written = 0usize;
    let mut cur = tbl.head;
    while cur != NONE && written < out_cap {
        let node = &tbl.nodes[cur as usize];
        let entry = WakeLockTable::materialize_entry(&node.info, time_now_ms);
        ptr::write(out_buf.add(written), entry);
        written += 1;
        cur = node.next;
    }
    written
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_len(table: *const WakeLockTable) -> usize {
    if table.is_null() {
        return 0;
    }
    (*table).len()
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_nr_active_holders(
    table: *const WakeLockTable,
    name: *const u8,
    name_len: usize,
    pid: i32,
) -> u32 {
    if table.is_null() {
        return 0;
    }
    (*table).nr_active_holders(slice_from_raw(name, name_len), pid)
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_wl_table_clear(table: *mut WakeLockTable) {
    if !table.is_null() {
        (*table).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lifecycle_eviction_and_ffi() {
        let mut t = WakeLockTable::new(2);
        t.update_on_acquire(b"active_wl", 100, 1000);
        t.update_on_acquire(b"temp_wl", 100, 1010);
        t.update_on_release(b"temp_wl", 100, 1060);
        // Inserting a 3rd evicts inactive `temp_wl`, keeps active `active_wl`.
        t.update_on_acquire(b"new_wl", 200, 1100);
        assert_eq!(t.len(), 2);
        assert_eq!(t.active_count(), 2);

        let mut snap = Vec::new();
        t.snapshot(1200, &mut snap);
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].name_bytes(), b"new_wl");
        assert_eq!(snap[0].active_time, 100);
        assert_eq!(snap[1].name_bytes(), b"active_wl");
        assert_eq!(snap[1].active_time, 200);

        unsafe {
            let ptr = suspend_rs_wl_table_new(4);
            suspend_rs_wl_table_acquire(ptr, b"k".as_ptr(), 1, 42, 500);
            assert_eq!(suspend_rs_wl_table_nr_active_holders(ptr, b"k".as_ptr(), 1, 42), 1);
            suspend_rs_wl_table_release(ptr, b"k".as_ptr(), 1, 42, 650);
            assert_eq!(suspend_rs_wl_table_nr_active_holders(ptr, b"k".as_ptr(), 1, 42), 0);
            let mut out = [WakeLockInfoC::default(); 2];
            assert_eq!(suspend_rs_wl_table_snapshot(ptr, 700, out.as_mut_ptr(), 2), 1);
            assert_eq!(out[0].total_time, 150);
            assert_eq!(out[0].max_time, 150);
            suspend_rs_wl_table_free(ptr);
        }
    }
}
