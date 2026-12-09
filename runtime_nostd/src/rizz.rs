//! `#![no_std]` `alloc`-backed bounded template registry and context renderer (`rizz`).

extern crate alloc;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::AtomicBool;

use crate::allocator::hr_malloc;

#[repr(C)]
pub struct HrRizzResult {
    pub tag: i64,
    pub payload: i64,
}

#[derive(Clone)]
struct RizzTemplate {
    defaults: BTreeMap<String, String>,
    body: String,
}

#[derive(Clone)]
enum RizzSlot {
    Empty,
    Template(RizzTemplate),
    Context(BTreeMap<String, String>),
}

static RIZZ_LOCK: AtomicBool = AtomicBool::new(false);
static mut RIZZ_SLOTS: Vec<RizzSlot> = Vec::new();

struct RizzGuard(u64);

impl RizzGuard {
    #[inline]
    fn acquire() -> Self {
        Self(unsafe { crate::paging::irq_spin_lock(&RIZZ_LOCK) })
    }
}

impl Drop for RizzGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            crate::paging::irq_spin_unlock(&RIZZ_LOCK, self.0);
        }
    }
}

unsafe fn c_str_to_str<'a>(ptr: *const u8) -> &'a str {
    if ptr.is_null() {
        return "";
    }
    let len = libhr_common::str::c_strlen(ptr);
    let bytes = core::slice::from_raw_parts(ptr, len);
    let Ok(text) = core::str::from_utf8(bytes) else {
        return "";
    };
    text
}

unsafe fn alloc_nul_string(bytes: &[u8]) -> *mut u8 {
    let Some(alloc_len) = bytes.len().checked_add(1) else {
        return core::ptr::null_mut();
    };
    let out = hr_malloc(alloc_len);
    if out.is_null() {
        return core::ptr::null_mut();
    }
    if !bytes.is_empty() {
        libhr_common::mem::c_memcpy(out, bytes.as_ptr(), bytes.len());
    }
    *out.add(bytes.len()) = 0;
    out
}

unsafe fn alloc_slot(item: RizzSlot) -> i64 {
    let _guard = RizzGuard::acquire();
    let slots = crate::static_mut(&raw mut RIZZ_SLOTS);
    for (idx, slot) in slots.iter_mut().enumerate() {
        if matches!(slot, RizzSlot::Empty) {
            *slot = item;
            return (idx as i64) + 1;
        }
    }
    if let Err(_oom) = slots.try_reserve(1) {
        return 0;
    }
    slots.push(item);
    slots.len() as i64
}

#[inline]
fn strip_leading_line_ending(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("\r\n") {
        rest
    } else if let Some(rest) = s.strip_prefix('\n') {
        rest
    } else {
        s
    }
}

fn parse_frontmatter_and_body(raw: &str) -> RizzTemplate {
    let trimmed = raw.trim_start_matches([' ', '\t', '\r', '\n']);
    let mut defaults = BTreeMap::new();

    if let Some(after_open) = trimmed.strip_prefix("---") {
        let rest_open = strip_leading_line_ending(after_open);
        if let Some(close_idx) = rest_open.find("\n---") {
            let fm = &rest_open[..close_idx];
            parse_frontmatter_defaults(fm, &mut defaults);
            let after_close = &rest_open[close_idx + 4..];
            let body = strip_leading_line_ending(after_close);
            return RizzTemplate {
                defaults,
                body: String::from(body),
            };
        } else if let Some(after_empty) = rest_open.strip_prefix("---") {
            let body = strip_leading_line_ending(after_empty);
            return RizzTemplate {
                defaults,
                body: String::from(body),
            };
        }
    }

    RizzTemplate {
        defaults,
        body: String::from(raw),
    }
}

fn parse_frontmatter_defaults(frontmatter: &str, defaults: &mut BTreeMap<String, String>) {
    let mut in_params = false;
    for line in frontmatter.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("params:") {
            in_params = true;
            continue;
        }
        if trimmed.starts_with("types:") {
            in_params = false;
            continue;
        }
        if in_params {
            if let Some(def) = trimmed.strip_prefix("- ") {
                if let Some((lhs, rhs)) = def.split_once(":=") {
                    if let Some((name, _ty)) = lhs.split_once('=') {
                        let key = name.trim();
                        let val = rhs.trim().trim_matches('\'').trim_matches('"');
                        if !key.is_empty() {
                            defaults.insert(String::from(key), String::from(val));
                        }
                    }
                }
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                in_params = false;
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('\'').trim_matches('"');
            if !key.is_empty() && !val.is_empty() {
                defaults.insert(String::from(key), String::from(val));
            }
        }
    }
}

fn render_body(tmpl: &RizzTemplate, ctx: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Err(_oom) = out.try_reserve(tmpl.body.len().saturating_add(32)) {
        return out;
    }
    let mut cursor = tmpl.body.as_str();

    while let Some(open_pos) = cursor.find("{{") {
        let prefix = &cursor.as_bytes()[..open_pos];
        if let Err(_oom) = out.try_reserve(prefix.len()) {
            return out;
        }
        out.extend_from_slice(prefix);
        let after_open = &cursor[open_pos + 2..];
        let Some(close_pos) = after_open.find("}}") else {
            let tail = &cursor.as_bytes()[open_pos..];
            match out.try_reserve(tail.len()) {
                Ok(()) => out.extend_from_slice(tail),
                Err(_oom) => return out,
            }
            cursor = "";
            break;
        };
        let key = after_open[..close_pos].trim();
        if let Some(val) = ctx.get(key).or_else(|| tmpl.defaults.get(key)) {
            if let Err(_oom) = out.try_reserve(val.len()) {
                return out;
            }
            out.extend_from_slice(val.as_bytes());
        }
        cursor = &after_open[close_pos + 2..];
    }
    if !cursor.is_empty() {
        let rem = cursor.as_bytes();
        match out.try_reserve(rem.len()) {
            Ok(()) => out.extend_from_slice(rem),
            Err(_oom) => return out,
        }
    }
    out
}

unsafe fn set_ctx_kv(ctx_handle: i64, key: &str, value: String) -> bool {
    if ctx_handle <= 0 || key.is_empty() {
        return false;
    }
    let mut key_owned = String::new();
    if let Err(_oom) = key_owned.try_reserve_exact(key.len()) {
        return false;
    }
    key_owned.push_str(key);
    let idx = (ctx_handle - 1) as usize;
    let old_val = {
        let _guard = RizzGuard::acquire();
        if let Some(RizzSlot::Context(ref mut map)) =
            crate::static_mut(&raw mut RIZZ_SLOTS).get_mut(idx)
        {
            map.insert(key_owned, value)
        } else {
            return false;
        }
    };
    drop(old_val);
    true
}

fn format_rizz_int(val: i64) -> String {
    let mut buf = [0u8; 32];
    let digits = libhr_common::str::format_i64_into(val, &mut buf);
    match core::str::from_utf8(digits) {
        Ok(text) => String::from(text),
        Err(_utf8_err) => String::from("0"),
    }
}

unsafe fn hr_rizz_conceive(source: *const u8) -> i64 {
    if source.is_null() {
        return 0;
    }
    let tmpl = parse_frontmatter_and_body(c_str_to_str(source));
    alloc_slot(RizzSlot::Template(tmpl))
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_ayo(source: *const u8) -> HrRizzResult {
    let handle = hr_rizz_conceive(source);
    if handle > 0 {
        HrRizzResult {
            tag: 1,
            payload: handle,
        }
    } else {
        let err = alloc_nul_string(b"rizz template registry full or null source");
        HrRizzResult {
            tag: 0,
            payload: err as i64,
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_blank() -> i64 {
    alloc_slot(RizzSlot::Context(BTreeMap::new()))
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_blank_full(tmpl_handle: i64) -> i64 {
    if tmpl_handle <= 0 {
        return 0;
    }
    let idx = (tmpl_handle - 1) as usize;
    let defaults = {
        let _guard = RizzGuard::acquire();
        match crate::static_ref(&raw const RIZZ_SLOTS).get(idx) {
            Some(RizzSlot::Template(t)) => t.defaults.clone(),
            _ => return 0,
        }
    };
    alloc_slot(RizzSlot::Context(defaults))
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_put_on_str(ctx: i64, key: *const u8, val: *const u8) -> i64 {
    if key.is_null() {
        return -1;
    }
    let k = c_str_to_str(key);
    let v = String::from(c_str_to_str(val));
    if set_ctx_kv(ctx, k, v) {
        0
    } else {
        -1
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_put_on_int(ctx: i64, key: *const u8, val: i64) -> i64 {
    if key.is_null() {
        return -1;
    }
    let k = c_str_to_str(key);
    let v = format_rizz_int(val);
    if set_ctx_kv(ctx, k, v) {
        0
    } else {
        -1
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_put_on_bool(ctx: i64, key: *const u8, val: i64) -> i64 {
    if key.is_null() {
        return -1;
    }
    let k = c_str_to_str(key);
    let v = String::from(if val != 0 { "love" } else { "nah" });
    if set_ctx_kv(ctx, k, v) {
        0
    } else {
        -1
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_put_on(ctx: i64, key: *const u8, val: i64) -> i64 {
    hr_rizz_put_on_int(ctx, key, val)
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_flex(tmpl: i64, ctx: i64) -> *mut u8 {
    if tmpl <= 0 || ctx <= 0 {
        return alloc_nul_string(b"");
    }
    let t_idx = (tmpl - 1) as usize;
    let c_idx = (ctx - 1) as usize;
    let rendered = {
        let _guard = RizzGuard::acquire();
        let slots = crate::static_ref(&raw const RIZZ_SLOTS);
        let Some(RizzSlot::Template(ref t)) = slots.get(t_idx) else {
            return alloc_nul_string(b"");
        };
        let Some(RizzSlot::Context(ref c)) = slots.get(c_idx) else {
            return alloc_nul_string(b"");
        };
        render_body(t, c)
    };
    alloc_nul_string(&rendered)
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_flex_raw(tmpl: i64, ctx: i64) -> *mut u8 {
    hr_rizz_flex(tmpl, ctx)
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_rizz_dump(handle: i64) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let _guard = RizzGuard::acquire();
    if let Some(slot) = crate::static_mut(&raw mut RIZZ_SLOTS).get_mut(idx) {
        *slot = RizzSlot::Empty;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rizz_frontmatter_strip_and_key_rendering() {
        let tmpl_src = "---\nparams:\n  - user = str := Guest\n  - role = str\n---\nHello {{ user }} ({{role}})!";
        let tmpl = parse_frontmatter_and_body(tmpl_src);
        let mut ctx = BTreeMap::new();
        ctx.insert(String::from("role"), String::from("Admin"));
        let out = render_body(&tmpl, &ctx);
        assert_eq!(out, b"Hello Guest (Admin)!");

        ctx.insert(String::from("user"), String::from("Operator"));
        let out2 = render_body(&tmpl, &ctx);
        assert_eq!(out2, b"Hello Operator (Admin)!");
    }

    #[test]
    fn test_typed_rizz_put_on_str_int_bool_and_safe_unmapped_int() {
        unsafe {
            let tmpl_res = hr_rizz_ayo(
                c"---\nparams:\n  - name = str\n  - port = int\n  - ok = bool\n  - raw = int\n---\n{{ name }}:{{ port }}:{{ ok }}:{{ raw }}"
                    .as_ptr()
                    .cast(),
            );
            assert_eq!(tmpl_res.tag, 1);
            let ctx = hr_rizz_blank();
            assert!(ctx > 0);
            assert_eq!(
                hr_rizz_put_on_str(ctx, c"name".as_ptr().cast(), c"kernel".as_ptr().cast()),
                0
            );
            assert_eq!(hr_rizz_put_on_int(ctx, c"port".as_ptr().cast(), 8080), 0);
            assert_eq!(hr_rizz_put_on_bool(ctx, c"ok".as_ptr().cast(), 1), 0);
            // Unmapped pointer-range integer (0x2000 = 8192) must NEVER be dereferenced!
            assert_eq!(hr_rizz_put_on(ctx, c"raw".as_ptr().cast(), 0x2000), 0);

            let rendered = hr_rizz_flex(tmpl_res.payload, ctx);
            assert!(!rendered.is_null());
            assert_eq!(c_str_to_str(rendered), "kernel:8080:love:8192");
            crate::c_runtime::hr_str_free(rendered);
            hr_rizz_dump(ctx);
            hr_rizz_dump(tmpl_res.payload);
        }
    }
}
