//! Zero-allocation SIMD & hardware-CRC32 parsing/hashing primitives for
//! `android.system.suspend-service` (`libsuspend_rs`, Yasvara OS 17).
//!
//! Target: Poco F7 (SM8735, Cortex-A720 + Cortex-X4, ARMv9.2 `+neon,+crc`).
//! Portable scalar + Castagnoli CRC32C table fallbacks guarantee bit-exact
//! behavior for `x86_64` host tests (`rust_test_host`).

#![allow(clippy::missing_safety_doc)]

use core::iter::FusedIterator;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_POLY: u32 = 0x82F6_3B78;

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline(always)]
fn crc32c_sw_u8(crc: u32, v: u8) -> u32 {
    (crc >> 8) ^ CRC32C_TABLE[((crc ^ (v as u32)) & 0xFF) as usize]
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline(always)]
fn crc32c_sw_u16(crc: u32, v: u16) -> u32 {
    let b = v.to_le_bytes();
    let crc = crc32c_sw_u8(crc, b[0]);
    crc32c_sw_u8(crc, b[1])
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline(always)]
fn crc32c_sw_u32(crc: u32, v: u32) -> u32 {
    let b = v.to_le_bytes();
    let crc = crc32c_sw_u8(crc, b[0]);
    let crc = crc32c_sw_u8(crc, b[1]);
    let crc = crc32c_sw_u8(crc, b[2]);
    crc32c_sw_u8(crc, b[3])
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline(always)]
fn crc32c_sw_u64(crc: u32, v: u64) -> u32 {
    let b = v.to_le_bytes();
    let crc = crc32c_sw_u8(crc, b[0]);
    let crc = crc32c_sw_u8(crc, b[1]);
    let crc = crc32c_sw_u8(crc, b[2]);
    let crc = crc32c_sw_u8(crc, b[3]);
    let crc = crc32c_sw_u8(crc, b[4]);
    let crc = crc32c_sw_u8(crc, b[5]);
    let crc = crc32c_sw_u8(crc, b[6]);
    crc32c_sw_u8(crc, b[7])
}

#[inline(always)]
fn crc32c_u8(crc: u32, v: u8) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        __crc32cb(crc, v)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_sw_u8(crc, v)
    }
}

#[inline(always)]
fn crc32c_u16(crc: u32, v: u16) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        __crc32ch(crc, v)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_sw_u16(crc, v)
    }
}

#[inline(always)]
fn crc32c_u32(crc: u32, v: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        __crc32cw(crc, v)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_sw_u32(crc, v)
    }
}

#[inline(always)]
fn crc32c_u64(crc: u32, v: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        __crc32cd(crc, v)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_sw_u64(crc, v)
    }
}

#[inline]
pub fn fast_hash_bytes(data: &[u8]) -> u64 {
    let mut c0: u32 = 0xFFFF_FFFF;
    let mut c1: u32 = 0x9E37_79B9;

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let w = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3],
            chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        c0 = crc32c_u64(c0, w);
        c1 = crc32c_u64(c1, w.rotate_left(32));
    }

    let mut rem = chunks.remainder();
    if rem.len() >= 4 {
        let w = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        c0 = crc32c_u32(c0, w);
        c1 = crc32c_u32(c1, w.rotate_left(16));
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        let w = u16::from_le_bytes([rem[0], rem[1]]);
        c0 = crc32c_u16(c0, w);
        c1 = crc32c_u16(c1, w.rotate_left(8));
        rem = &rem[2..];
    }
    if let Some(&b) = rem.first() {
        c0 = crc32c_u8(c0, b);
        c1 = crc32c_u8(c1, b.rotate_left(4));
    }

    let len = data.len() as u64;
    c0 = crc32c_u64(c0, len);
    c1 = crc32c_u64(c1, len ^ 0x517C_C1B7_2722_0A95);

    (((!c1) as u64) << 32) | ((!c0) as u64)
}

#[inline]
pub fn fast_hash_key_pair(name: &[u8], pid: i32) -> u64 {
    let base = fast_hash_bytes(name);
    let lo = base as u32;
    let hi = (base >> 32) as u32;
    let pid_u = pid as u32;

    let c0 = crc32c_u32(crc32c_u8(lo, 0xFF), pid_u);
    let c1 = crc32c_u32(crc32c_u8(hi, 0xA5), pid_u.rotate_left(17));
    ((c1 as u64) << 32) | (c0 as u64)
}

#[inline(always)]
const fn is_ascii_ws(b: u8) -> bool {
    b == b' ' || (b >= 0x09 && b <= 0x0D)
}

#[inline(always)]
const fn is_nul_or_ascii_ws(b: u8) -> bool {
    b == 0 || is_ascii_ws(b)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_movemask(mask: uint8x16_t) -> u16 {
    const BIT_MASK: [u8; 16] = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    ];
    let bits = vandq_u8(mask, vld1q_u8(BIT_MASK.as_ptr()));
    let lo = vaddv_u8(vget_low_u8(bits)) as u16;
    let hi = vaddv_u8(vget_high_u8(bits)) as u16;
    lo | (hi << 8)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_is_ws(v: uint8x16_t) -> uint8x16_t {
    let is_space = vceqq_u8(v, vdupq_n_u8(b' '));
    let ge_tab = vcgeq_u8(v, vdupq_n_u8(0x09));
    let le_cr = vcleq_u8(v, vdupq_n_u8(0x0D));
    vorrq_u8(is_space, vandq_u8(ge_tab, le_cr))
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_is_digit(v: uint8x16_t) -> uint8x16_t {
    vandq_u8(
        vcgeq_u8(v, vdupq_n_u8(b'0')),
        vcleq_u8(v, vdupq_n_u8(b'9')),
    )
}

#[inline]
fn validate_all_digits(bytes: &[u8]) -> bool {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        while i + 16 <= bytes.len() {
            let v = vld1q_u8(bytes.as_ptr().add(i));
            if vminvq_u8(neon_is_digit(v)) != 0xFF {
                return false;
            }
            i += 16;
        }
    }

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn skip_leading_zeros(bytes: &[u8]) -> usize {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let vzero = vdupq_n_u8(b'0');
        while i + 16 <= bytes.len() {
            let v = vld1q_u8(bytes.as_ptr().add(i));
            let non_zero = vmvnq_u8(vceqq_u8(v, vzero));
            if vmaxvq_u8(non_zero) != 0 {
                return i + neon_movemask(non_zero).trailing_zeros() as usize;
            }
            i += 16;
        }
    }

    while i < bytes.len() && bytes[i] == b'0' {
        i += 1;
    }
    i
}

#[inline]
fn skip_leading_ws(buf: &[u8]) -> usize {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        while i + 16 <= buf.len() {
            let v = vld1q_u8(buf.as_ptr().add(i));
            let non_ws = vmvnq_u8(neon_is_ws(v));
            if vmaxvq_u8(non_ws) != 0 {
                return i + neon_movemask(non_ws).trailing_zeros() as usize;
            }
            i += 16;
        }
    }

    while i < buf.len() && is_ascii_ws(buf[i]) {
        i += 1;
    }
    i
}

#[inline]
fn find_first_ws(buf: &[u8]) -> usize {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        while i + 16 <= buf.len() {
            let v = vld1q_u8(buf.as_ptr().add(i));
            let ws = neon_is_ws(v);
            if vmaxvq_u8(ws) != 0 {
                return i + neon_movemask(ws).trailing_zeros() as usize;
            }
            i += 16;
        }
    }

    while i < buf.len() && !is_ascii_ws(buf[i]) {
        i += 1;
    }
    i
}

#[inline]
pub fn find_byte_simd(haystack: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let vneedle = vdupq_n_u8(needle);
        while i + 16 <= haystack.len() {
            let v = vld1q_u8(haystack.as_ptr().add(i));
            let eq = vceqq_u8(v, vneedle);
            if vmaxvq_u8(eq) != 0 {
                return Some(i + neon_movemask(eq).trailing_zeros() as usize);
            }
            i += 16;
        }
    }

    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn trim_ascii_slice(buf: &[u8]) -> &[u8] {
    let start = skip_leading_ws(buf);
    if start == buf.len() {
        return &[];
    }

    let mut end = buf.len();

    #[cfg(target_arch = "aarch64")]
    unsafe {
        while end - start >= 16 {
            let v = vld1q_u8(buf.as_ptr().add(end - 16));
            let non_ws = vmvnq_u8(neon_is_ws(v));
            if vmaxvq_u8(non_ws) != 0 {
                let mask = neon_movemask(non_ws);
                end -= mask.leading_zeros() as usize;
                return &buf[start..end];
            }
            end -= 16;
        }
    }

    while end > start && is_ascii_ws(buf[end - 1]) {
        end -= 1;
    }
    &buf[start..end]
}

#[inline]
pub fn strip_trailing_nul_and_ws(buf: &[u8]) -> &[u8] {
    let mut end = buf.len();

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let vnul = vdupq_n_u8(0);
        while end >= 16 {
            let v = vld1q_u8(buf.as_ptr().add(end - 16));
            let skip = vorrq_u8(vceqq_u8(v, vnul), neon_is_ws(v));
            let keep = vmvnq_u8(skip);
            if vmaxvq_u8(keep) != 0 {
                let mask = neon_movemask(keep);
                end -= mask.leading_zeros() as usize;
                return &buf[..end];
            }
            end -= 16;
        }
    }

    while end > 0 && is_nul_or_ascii_ws(buf[end - 1]) {
        end -= 1;
    }
    &buf[..end]
}

#[inline]
fn parse_digits_u64(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !validate_all_digits(digits) {
        return None;
    }

    let nz = skip_leading_zeros(digits);
    let sig = &digits[nz..];
    if sig.is_empty() {
        return Some(0);
    }
    if sig.len() > 20 {
        return None;
    }

    let mut acc: u64 = 0;
    if sig.len() <= 19 {
        for &b in sig {
            acc = acc * 10 + (b - b'0') as u64;
        }
        Some(acc)
    } else {
        for &b in &sig[..19] {
            acc = acc * 10 + (b - b'0') as u64;
        }
        acc.checked_mul(10)?.checked_add((sig[19] - b'0') as u64)
    }
}

#[inline]
pub fn parse_u64_fast(buf: &[u8]) -> Option<u64> {
    let trimmed = trim_ascii_slice(buf);
    parse_digits_u64(trimmed)
}

#[inline]
pub fn parse_i64_fast(buf: &[u8]) -> Option<i64> {
    let trimmed = trim_ascii_slice(buf);
    let (neg, digits) = match trimmed.first() {
        Some(&b'-') => (true, &trimmed[1..]),
        Some(_) => (false, trimmed),
        None => return None,
    };

    let mag = parse_digits_u64(digits)?;
    if neg {
        const I64_MIN_ABS: u64 = (i64::MAX as u64) + 1;
        if mag <= I64_MIN_ABS {
            Some(mag.wrapping_neg() as i64)
        } else {
            None
        }
    } else if mag <= i64::MAX as u64 {
        Some(mag as i64)
    } else {
        None
    }
}

#[inline]
pub fn parse_wakeup_dir_id(name: &[u8]) -> Option<u32> {
    const PREFIX: &[u8] = b"wakeup";
    if name.len() <= PREFIX.len() || &name[..PREFIX.len()] != PREFIX {
        return None;
    }

    let digits = &name[PREFIX.len()..];
    if !validate_all_digits(digits) {
        return None;
    }

    let nz = skip_leading_zeros(digits);
    let sig = &digits[nz..];
    if sig.is_empty() {
        return Some(0);
    }
    if sig.len() > 10 {
        return None;
    }

    let mut acc: u32 = 0;
    for &b in sig {
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(acc)
}

#[derive(Debug, Clone, Copy)]
pub struct TokenIter<'a> {
    rem: &'a [u8],
}

impl<'a> TokenIter<'a> {
    #[inline]
    pub fn new(input: &'a [u8]) -> Self {
        let rem = match find_byte_simd(input, 0) {
            Some(nul_pos) => &input[..nul_pos],
            None => input,
        };
        Self { rem }
    }

    #[inline]
    pub fn remainder(&self) -> &'a [u8] {
        self.rem
    }
}

impl<'a> Iterator for TokenIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let start = skip_leading_ws(self.rem);
        if start == self.rem.len() {
            self.rem = &[];
            return None;
        }
        let rest = &self.rem[start..];
        let end = find_first_ws(rest);
        let token = &rest[..end];
        self.rem = &rest[end..];
        Some(token)
    }
}

impl<'a> FusedIterator for TokenIter<'a> {}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_parse_i64(
    ptr: *const u8,
    len: usize,
    out: *mut i64,
) -> bool {
    if out.is_null() || (ptr.is_null() && len != 0) {
        return false;
    }
    let slice = if len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    };
    match parse_i64_fast(slice) {
        Some(v) => {
            *out = v;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_parse_u64(
    ptr: *const u8,
    len: usize,
    out: *mut u64,
) -> bool {
    if out.is_null() || (ptr.is_null() && len != 0) {
        return false;
    }
    let slice = if len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    };
    match parse_u64_fast(slice) {
        Some(v) => {
            *out = v;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn suspend_rs_hash_bytes(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() {
        if len == 0 {
            return fast_hash_bytes(&[]);
        }
        return 0;
    }
    let slice = core::slice::from_raw_parts(ptr, len);
    fast_hash_bytes(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_i64_and_u64() {
        assert_eq!(parse_i64_fast(b""), None);
        assert_eq!(parse_i64_fast(b"  -123456789 \t"), Some(-123456789));
        assert_eq!(parse_i64_fast(b"9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_i64_fast(b"-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_i64_fast(b"9223372036854775808"), None);
        assert_eq!(parse_u64_fast(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_u64_fast(b"18446744073709551616"), None);
    }

    #[test]
    fn test_neon_long_strings_and_tokens() {
        let s64 = b"                00000000000000000000000012345678                ";
        assert_eq!(parse_u64_fast(s64), Some(12345678));
        assert_eq!(parse_wakeup_dir_id(b"wakeup0"), Some(0));
        assert_eq!(parse_wakeup_dir_id(b"wakeup99999"), Some(99999));
        assert_eq!(parse_wakeup_dir_id(b"wakeup"), None);

        let wl = b"  PowerManagerService.WakeLocks\tradio-interface\n\0garbage";
        let mut it = TokenIter::new(wl);
        assert_eq!(it.next(), Some(&b"PowerManagerService.WakeLocks"[..]));
        assert_eq!(it.next(), Some(&b"radio-interface"[..]));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn test_crc32_and_ffi() {
        assert_eq!(
            fast_hash_bytes(b"PowerManagerService.WakeLocks"),
            fast_hash_bytes(b"PowerManagerService.WakeLocks")
        );
        assert_ne!(fast_hash_key_pair(b"foo1", 2), fast_hash_key_pair(b"foo", 12));
        unsafe {
            let mut v = 0i64;
            assert!(suspend_rs_parse_i64(b"-42\n".as_ptr(), 4, &mut v));
            assert_eq!(v, -42);
            let mut u = 0u64;
            assert!(suspend_rs_parse_u64(b"999".as_ptr(), 3, &mut u));
            assert_eq!(u, 999);
            assert_eq!(
                suspend_rs_hash_bytes(b"abc".as_ptr(), 3),
                fast_hash_bytes(b"abc")
            );
        }
    }
}
