//! IRQ-safe Dynamic HashMap registry cloning returned strings under lock, with free-list slot reuse.

use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;

use super::{array_from_owned_strs, hr_array_new_int, hr_array_push_int, NO_FREE_SLOT};
use crate::{
    c_runtime::{hr_str_cmp, hr_str_dup, hr_str_free},
    paging::{irq_spin_lock, irq_spin_unlock},
};

static EMPTY_HASHMAP_CSTR: [u8; 1] = [0];

#[derive(Clone, Copy)]
enum MapKeyKind {
    Empty,
    Str(*mut u8),
    Int(i64),
}

#[derive(Clone, Copy)]
enum MapValKind {
    Empty,
    Str(*mut u8),
    Word(i64),
}

struct MapEntry {
    entries: Vec<(MapKeyKind, MapValKind)>,
    active: bool,
    next_free: usize,
}

impl MapEntry {
    const fn empty() -> Self {
        Self {
            entries: Vec::new(),
            active: false,
            next_free: NO_FREE_SLOT,
        }
    }
}

static mut HASHMAP_REGISTRY: Vec<MapEntry> = Vec::new();
static mut HASHMAP_FREE_HEAD: usize = NO_FREE_SLOT;
static HASHMAP_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
unsafe fn free_map_key(k: MapKeyKind) {
    if let MapKeyKind::Str(ptr) = k {
        if !ptr.is_null() {
            hr_str_free(ptr);
        }
    }
}

#[inline]
unsafe fn free_map_val(v: MapValKind) {
    if let MapValKind::Str(ptr) = v {
        if !ptr.is_null() {
            hr_str_free(ptr);
        }
    }
}

#[inline]
unsafe fn key_matches_str(slot: MapKeyKind, target: *const u8) -> bool {
    match slot {
        MapKeyKind::Str(ptr) => !ptr.is_null() && hr_str_cmp(ptr.cast_const(), target),
        _ => false,
    }
}

#[inline]
fn key_matches_int(slot: MapKeyKind, target: i64) -> bool {
    matches!(slot, MapKeyKind::Int(k) if k == target)
}

unsafe fn hashmap_upsert_str_key(handle: i64, key: *const u8, new_val: MapValKind) {
    if handle <= 0 || key.is_null() {
        free_map_val(new_val);
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        free_map_val(new_val);
        return;
    }
    let entry = &mut reg[idx];
    for (k, v) in &mut entry.entries {
        if key_matches_str(*k, key) {
            let old_val = *v;
            *v = new_val;
            irq_spin_unlock(&HASHMAP_LOCK, flags);
            free_map_val(old_val);
            return;
        }
    }
    if let Err(_oom) = entry.entries.try_reserve(1) {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        free_map_val(new_val);
        return;
    }
    let key_copy = hr_str_dup(key);
    if key_copy.is_null() {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        free_map_val(new_val);
        return;
    }
    entry.entries.push((MapKeyKind::Str(key_copy), new_val));
    irq_spin_unlock(&HASHMAP_LOCK, flags);
}

unsafe fn hashmap_upsert_int_key(handle: i64, key: i64, new_val: MapValKind) {
    if handle <= 0 {
        free_map_val(new_val);
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        free_map_val(new_val);
        return;
    }
    let entry = &mut reg[idx];
    for (k, v) in &mut entry.entries {
        if key_matches_int(*k, key) {
            let old_val = *v;
            *v = new_val;
            irq_spin_unlock(&HASHMAP_LOCK, flags);
            free_map_val(old_val);
            return;
        }
    }
    if let Err(_oom) = entry.entries.try_reserve(1) {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        free_map_val(new_val);
        return;
    }
    entry.entries.push((MapKeyKind::Int(key), new_val));
    irq_spin_unlock(&HASHMAP_LOCK, flags);
}

unsafe fn dup_val_to_map_str(val: *const u8) -> Option<MapValKind> {
    let val_src = if val.is_null() {
        EMPTY_HASHMAP_CSTR.as_ptr()
    } else {
        val
    };
    let val_copy = hr_str_dup(val_src);
    (!val_copy.is_null()).then_some(MapValKind::Str(val_copy))
}

/// Allocates a new dynamic HashMap handle, reusing freed slots in `O(1)` or growing on heap.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_new() -> i64 {
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    let idx = if HASHMAP_FREE_HEAD != NO_FREE_SLOT {
        let reused = HASHMAP_FREE_HEAD;
        HASHMAP_FREE_HEAD = reg[reused].next_free;
        reg[reused].entries.clear();
        reg[reused].active = true;
        reg[reused].next_free = NO_FREE_SLOT;
        reused
    } else {
        if let Err(_oom) = reg.try_reserve(1) {
            irq_spin_unlock(&HASHMAP_LOCK, flags);
            return 0;
        }
        let fresh = reg.len();
        let mut entry = MapEntry::empty();
        entry.active = true;
        reg.push(entry);
        fresh
    };
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    (idx as i64) + 1
}

/// Frees all keys/values of HashMap `handle` and returns the slot to `HASHMAP_FREE_HEAD`.
///
/// # Safety
/// `handle` must not be accessed after `hr_hashmap_free(handle)`.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_free(handle: i64) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;

    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    let old_entries = if idx < reg.len() && reg[idx].active {
        let entry = &mut reg[idx];
        let taken = core::mem::take(&mut entry.entries);
        entry.active = false;
        entry.next_free = HASHMAP_FREE_HEAD;
        HASHMAP_FREE_HEAD = idx;
        taken
    } else {
        Vec::new()
    };
    irq_spin_unlock(&HASHMAP_LOCK, flags);

    for (k, v) in old_entries {
        free_map_key(k);
        free_map_val(v);
    }
}

/// Inserts a deep-copied `(key, val)` string pair into `handle`.
///
/// # Safety
/// `key` and `val` must be null or valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_insert(handle: i64, key: *const u8, val: *const u8) {
    if handle <= 0 || key.is_null() {
        return;
    }
    if let Some(mv) = dup_val_to_map_str(val) {
        hashmap_upsert_str_key(handle, key, mv);
    }
}

/// Inserts `(str key, i64 word)` into `handle`.
///
/// # Safety
/// `key` must be null or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_insert_word(handle: i64, key: *const u8, val: i64) {
    hashmap_upsert_str_key(handle, key, MapValKind::Word(val));
}

/// Inserts `(i64 key, str val)` into `handle`.
///
/// # Safety
/// `val` must be null or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_insert_int_str(handle: i64, key: i64, val: *const u8) {
    if handle <= 0 {
        return;
    }
    if let Some(mv) = dup_val_to_map_str(val) {
        hashmap_upsert_int_key(handle, key, mv);
    }
}

/// Inserts `(i64 key, i64 val)` into `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_insert_int_word(handle: i64, key: i64, val: i64) {
    hashmap_upsert_int_key(handle, key, MapValKind::Word(val));
}

/// Clones a matching string value WHILE holding IRQ-safe `HASHMAP_LOCK` so concurrent
/// `insert`/`remove`/`clear` operations can never trigger a use-after-free on returned strings.
unsafe fn hashmap_clone_str_locked(handle: i64, pred: impl Fn(MapKeyKind) -> bool) -> *const u8 {
    if handle <= 0 {
        return EMPTY_HASHMAP_CSTR.as_ptr();
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    let mut cloned: *mut u8 = core::ptr::null_mut();
    if idx < reg.len() && reg[idx].active {
        for &(k, v) in &reg[idx].entries {
            if pred(k) {
                if let MapValKind::Str(p) = v {
                    if !p.is_null() {
                        cloned = hr_str_dup(p.cast_const());
                    }
                }
                break;
            }
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    if cloned.is_null() {
        EMPTY_HASHMAP_CSTR.as_ptr()
    } else {
        cloned.cast_const()
    }
}

unsafe fn hashmap_get_word_locked(handle: i64, pred: impl Fn(MapKeyKind) -> bool) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    let mut out = 0i64;
    if idx < reg.len() && reg[idx].active {
        for &(k, v) in &reg[idx].entries {
            if pred(k) {
                out = match v {
                    MapValKind::Word(w) => w,
                    MapValKind::Str(p) if !p.is_null() => hr_str_dup(p.cast_const()) as i64,
                    _ => 0,
                };
                break;
            }
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    out
}

unsafe fn hashmap_contains_locked(handle: i64, pred: impl Fn(MapKeyKind) -> bool) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    let mut found = false;
    if idx < reg.len() && reg[idx].active {
        for &(key, _) in &reg[idx].entries {
            if pred(key) {
                found = true;
                break;
            }
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    i64::from(found)
}

unsafe fn hashmap_remove_by(handle: i64, pred: impl Fn(MapKeyKind) -> bool) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let mut removed_k = MapKeyKind::Empty;
    let mut removed_v = MapValKind::Empty;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    if idx < reg.len() && reg[idx].active {
        let entry = &mut reg[idx];
        if let Some(pos) = entry.entries.iter().position(|&(k, _)| pred(k)) {
            let (k, v) = entry.entries.remove(pos);
            removed_k = k;
            removed_v = v;
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    free_map_key(removed_k);
    free_map_val(removed_v);
}

/// Deep-copies all string keys or values WHILE holding `HASHMAP_LOCK` (zero post-unlock UAF).
unsafe fn hashmap_collect_str_array(handle: i64, from_keys: bool) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let mut owned_dups: Vec<*mut u8> = Vec::new();

    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    if let Err(_oom) = owned_dups.try_reserve(entry.entries.len()) {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        return 0;
    }
    for &(k, v) in &entry.entries {
        let maybe_ptr = if from_keys {
            match k {
                MapKeyKind::Str(p) if !p.is_null() => Some(p.cast_const()),
                _ => None,
            }
        } else {
            match v {
                MapValKind::Str(p) if !p.is_null() => Some(p.cast_const()),
                _ => None,
            }
        };
        if let Some(p) = maybe_ptr {
            owned_dups.push(hr_str_dup(p));
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);

    array_from_owned_strs(owned_dups)
}

unsafe fn hashmap_collect_word_array(handle: i64, from_keys: bool) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let mut temp: Vec<i64> = Vec::new();

    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    if let Err(_oom) = temp.try_reserve(entry.entries.len()) {
        irq_spin_unlock(&HASHMAP_LOCK, flags);
        return 0;
    }
    for &(k, v) in &entry.entries {
        let maybe_word = if from_keys {
            match k {
                MapKeyKind::Int(n) => Some(n),
                _ => None,
            }
        } else {
            match v {
                MapValKind::Word(w) => Some(w),
                _ => None,
            }
        };
        if let Some(w) = maybe_word {
            temp.push(w);
        }
    }
    irq_spin_unlock(&HASHMAP_LOCK, flags);

    let arr = hr_array_new_int();
    if arr == 0 {
        return 0;
    }
    for w in temp {
        hr_array_push_int(arr, w);
    }
    arr
}

/// Returns a freshly cloned string value for `key` (cloned under IRQ-safe `HASHMAP_LOCK`), or `""`.
///
/// # Safety
/// `key` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_get(handle: i64, key: *const u8) -> *const u8 {
    if key.is_null() {
        return EMPTY_HASHMAP_CSTR.as_ptr();
    }
    hashmap_clone_str_locked(handle, |k| key_matches_str(k, key))
}

/// Returns the word value associated with `key` (or `0` on miss).
///
/// # Safety
/// `key` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_get_word(handle: i64, key: *const u8) -> i64 {
    if key.is_null() {
        return 0;
    }
    hashmap_get_word_locked(handle, |k| key_matches_str(k, key))
}

/// Returns a freshly cloned string value for integer `key` (cloned under `HASHMAP_LOCK`), or `""`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_get_int_str(handle: i64, key: i64) -> *const u8 {
    hashmap_clone_str_locked(handle, |k| key_matches_int(k, key))
}

/// Returns the word value associated with integer `key` (or `0` on miss).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_get_int_word(handle: i64, key: i64) -> i64 {
    hashmap_get_word_locked(handle, |k| key_matches_int(k, key))
}

/// Returns `1` iff `handle` contains string `key`.
///
/// # Safety
/// `key` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_contains(handle: i64, key: *const u8) -> i64 {
    if key.is_null() {
        return 0;
    }
    hashmap_contains_locked(handle, |k| key_matches_str(k, key))
}

/// Returns `1` iff `handle` contains integer `key`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_contains_int(handle: i64, key: i64) -> i64 {
    hashmap_contains_locked(handle, |k| key_matches_int(k, key))
}

/// Removes string `key` from `handle` if present.
///
/// # Safety
/// `key` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_remove(handle: i64, key: *const u8) {
    if !key.is_null() {
        hashmap_remove_by(handle, |k| key_matches_str(k, key));
    }
}

/// Removes integer `key` from `handle` if present.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_remove_int(handle: i64, key: i64) {
    hashmap_remove_by(handle, |k| key_matches_int(k, key));
}

/// Removes and frees all key/value pairs in `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_clear(handle: i64) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &mut *(&raw mut HASHMAP_REGISTRY);
    let old_entries = if idx < reg.len() && reg[idx].active {
        core::mem::take(&mut reg[idx].entries)
    } else {
        Vec::new()
    };
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    for (k, v) in old_entries {
        free_map_key(k);
        free_map_val(v);
    }
}

/// Returns the number of entries in `handle` (or `0` if invalid).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_len(handle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&HASHMAP_LOCK);
    let reg = &*(&raw const HASHMAP_REGISTRY);
    let len = if idx < reg.len() && reg[idx].active {
        reg[idx].entries.len() as i64
    } else {
        0
    };
    irq_spin_unlock(&HASHMAP_LOCK, flags);
    len
}

/// Returns a new string array containing deep copies of all string keys in `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_keys(handle: i64) -> i64 {
    hashmap_collect_str_array(handle, true)
}

/// Returns a new integer array containing all integer keys in `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_keys_word(handle: i64) -> i64 {
    hashmap_collect_word_array(handle, true)
}

/// Returns a new string array containing deep copies of all string values in `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_values(handle: i64) -> i64 {
    hashmap_collect_str_array(handle, false)
}

/// Returns a new integer array containing all integer/word values in `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_hashmap_values_word(handle: i64) -> i64 {
    hashmap_collect_word_array(handle, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_types::{
        hr_array_contains_int, hr_array_contains_str, hr_array_free, hr_array_from_ints,
        hr_array_get_str, hr_array_is_int, hr_array_len, hr_array_new_int, hr_array_new_str,
        hr_array_pop_str, hr_array_push_int, hr_array_push_str, hr_array_try_pop_int,
        hr_int_array_slice, hr_struct_free, hr_struct_get_field, hr_struct_new,
        hr_struct_set_field, hr_thread_will_spawn, HrTaggedResult,
    };

    #[test]
    fn test_hashmap_clone_under_lock_survives_overwrite_and_remove() {
        let _guard = crate::allocator::ALLOC_ACCOUNTING_TEST_LOCK
            .lock()
            .expect("alloc accounting test lock");
        unsafe {
            let map = hr_hashmap_new();
            assert!(map > 0);

            let mut key_buf = *b"header\0";
            let mut val_buf = *b"initial\0";
            hr_hashmap_insert(map, key_buf.as_ptr(), val_buf.as_ptr());
            key_buf.copy_from_slice(b"xxxxxx\0");
            val_buf.copy_from_slice(b"trashed\0");

            let got = hr_hashmap_get(map, c"header".as_ptr().cast());
            assert!(hr_str_cmp(got, c"initial".as_ptr().cast()));

            // Overwrite and remove the key: previously retrieved cloned pointer remains valid!
            hr_hashmap_insert(map, c"header".as_ptr().cast(), c"updated".as_ptr().cast());
            let got2 = hr_hashmap_get(map, c"header".as_ptr().cast());
            hr_hashmap_remove(map, c"header".as_ptr().cast());
            assert!(hr_str_cmp(got, c"initial".as_ptr().cast()));
            assert!(hr_str_cmp(got2, c"updated".as_ptr().cast()));
            hr_str_free(got.cast_mut());
            hr_str_free(got2.cast_mut());

            for miss in [
                hr_hashmap_get(map, c"missing".as_ptr().cast()),
                hr_hashmap_get(0, c"header".as_ptr().cast()),
                hr_hashmap_get(map, core::ptr::null()),
            ] {
                assert!(!miss.is_null() && *miss == 0);
            }
            hr_hashmap_free(map);
        }
    }

    #[test]
    fn test_tagged_array_prevents_int_as_ptr_deref_slot_reuse_and_codegen_ffi() {
        let _guard = crate::allocator::ALLOC_ACCOUNTING_TEST_LOCK
            .lock()
            .expect("alloc accounting test lock");
        unsafe {
            hr_thread_will_spawn();
            let int_arr = hr_array_new_int();
            assert!(int_arr > 0);
            assert_eq!(hr_array_is_int(int_arr), 1);
            let slice = hr_int_array_slice(int_arr);
            assert!(slice.ptr.is_null() && slice.len == 0);

            // Push hostile invalid pointer integers — `contains_str` / `get_str` / `pop_str`
            // MUST NOT dereference them!
            hr_array_push_int(int_arr, 0xDEAD);
            hr_array_push_int(int_arr, 0x0000_0001);
            assert_eq!(
                hr_array_contains_str(int_arr, c"boom".as_ptr().cast()),
                0,
                "int array must never dereference integer elements as *const u8"
            );
            assert!(hr_array_get_str(int_arr, 0).is_null());
            assert!(hr_array_pop_str(int_arr).is_null());
            assert_eq!(hr_array_contains_int(int_arr, 0xDEAD), 1);
            hr_array_free(int_arr);

            // String array works cleanly and reports is_int == 0.
            let str_arr = hr_array_new_str();
            assert_eq!(hr_array_is_int(str_arr), 0);
            hr_array_push_str(str_arr, c"alpha".as_ptr().cast());
            hr_array_push_str(str_arr, c"beta".as_ptr().cast());
            assert_eq!(hr_array_contains_str(str_arr, c"beta".as_ptr().cast()), 1);
            assert_eq!(hr_array_contains_int(str_arr, 0), 0);
            hr_array_free(str_arr);

            // hr_array_from_ints + hr_array_try_pop_int exact contract.
            let elems: [i64; 3] = [10, -20, 30];
            let built = hr_array_from_ints(elems.as_ptr(), elems.len() as i64);
            assert_eq!(hr_array_len(built), 3);
            assert_eq!(
                hr_array_try_pop_int(built),
                HrTaggedResult {
                    tag: 1,
                    payload: 30
                }
            );
            assert_eq!(
                hr_array_try_pop_int(built),
                HrTaggedResult {
                    tag: 1,
                    payload: -20
                }
            );
            assert_eq!(
                hr_array_try_pop_int(built),
                HrTaggedResult {
                    tag: 1,
                    payload: 10
                }
            );
            assert_eq!(
                hr_array_try_pop_int(built),
                HrTaggedResult { tag: 0, payload: 0 }
            );
            assert_eq!(
                hr_array_try_pop_int(-5),
                HrTaggedResult { tag: 0, payload: 0 }
            );
            hr_array_free(built);

            // Allocate and free 200 arrays, structs, and hashmaps (> MAX capacity!) to prove reuse.
            for iter in 0..200i64 {
                let a = hr_array_new_int();
                assert!(a > 0, "array slot reuse failed at iter {iter}");
                hr_array_push_int(a, iter);
                hr_array_free(a);

                let s = hr_struct_new();
                assert!(s > 0, "struct slot reuse failed at iter {iter}");
                hr_struct_set_field(s, c"k".as_ptr().cast(), iter);
                assert_eq!(hr_struct_get_field(s, c"k".as_ptr().cast()), iter);
                hr_struct_free(s);

                let m = hr_hashmap_new();
                assert!(m > 0, "hashmap slot reuse failed at iter {iter}");
                hr_hashmap_insert_int_word(m, iter, iter * 2);
                hr_hashmap_free(m);
            }

            // Allocate 96 simultaneous live structs/arrays/hashmaps and > 80 keys/fields (beyond old 64/32/16 caps).
            let mut live_arrays = Vec::new();
            let mut live_structs = Vec::new();
            let mut live_maps = Vec::new();
            for i in 0..96i64 {
                let a = hr_array_new_int();
                assert!(a > 0, "dynamic array growth failed at live slot {i}");
                hr_array_push_int(a, i);
                live_arrays.push(a);

                let s = hr_struct_new();
                assert!(s > 0, "dynamic struct growth failed at live slot {i}");
                live_structs.push(s);

                let m = hr_hashmap_new();
                assert!(m > 0, "dynamic hashmap growth failed at live slot {i}");
                live_maps.push(m);
            }
            for k in 0..96i64 {
                hr_hashmap_insert_int_word(live_maps[0], k, k * 3);
                let mut fname = [b'f', b'0' + ((k / 10) as u8), b'0' + ((k % 10) as u8), 0];
                hr_struct_set_field(live_structs[0], fname.as_ptr(), k * 5);
                fname[0] = b'x';
                let lookup = [b'f', b'0' + ((k / 10) as u8), b'0' + ((k % 10) as u8), 0];
                assert_ne!(fname, lookup);
                assert_eq!(hr_struct_get_field(live_structs[0], lookup.as_ptr()), k * 5);
            }
            assert_eq!(hr_hashmap_len(live_maps[0]), 96);
            assert_eq!(hr_hashmap_get_int_word(live_maps[0], 95), 285);
            for a in live_arrays {
                hr_array_free(a);
            }
            for s in live_structs {
                hr_struct_free(s);
            }
            for m in live_maps {
                hr_hashmap_free(m);
            }
        }
    }

    #[test]
    fn test_hashmap_keys_and_values_owned_str_arrays_free_without_leaking() {
        let _guard = crate::allocator::ALLOC_ACCOUNTING_TEST_LOCK
            .lock()
            .expect("alloc accounting test lock");
        unsafe {
            let map = hr_hashmap_new();
            assert!(map > 0);
            hr_hashmap_insert(
                map,
                c"alpha_key".as_ptr().cast(),
                c"value_one".as_ptr().cast(),
            );
            hr_hashmap_insert(
                map,
                c"beta_key".as_ptr().cast(),
                c"value_two".as_ptr().cast(),
            );
            hr_hashmap_insert(
                map,
                c"gamma_key".as_ptr().cast(),
                c"value_three".as_ptr().cast(),
            );

            let used_before = crate::allocator::hr_alloc_used();

            let keys = hr_hashmap_keys(map);
            let vals = hr_hashmap_values(map);
            assert!(keys > 0 && vals > 0);
            assert_eq!(hr_array_len(keys), 3);
            assert_eq!(hr_array_len(vals), 3);
            assert_eq!(hr_array_contains_str(keys, c"beta_key".as_ptr().cast()), 1);
            assert_eq!(
                hr_array_contains_str(vals, c"value_three".as_ptr().cast()),
                1
            );
            assert!(crate::allocator::hr_alloc_used() > used_before);

            // Mutate owned string array with .rodata literals (push/set/pop/clear) before freeing.
            hr_array_push_str(keys, c"delta_key".as_ptr().cast());
            crate::runtime_types::hr_array_set_str(keys, 0, c"replaced_key".as_ptr().cast());
            let popped = hr_array_pop_str(keys);
            assert!(!popped.is_null());
            assert!(hr_str_cmp(
                popped.cast_const(),
                c"delta_key".as_ptr().cast()
            ));
            hr_str_free(popped);
            crate::runtime_types::hr_array_clear(keys);
            assert_eq!(hr_array_len(keys), 0);

            hr_array_free(keys);
            hr_array_free(vals);
            assert_eq!(
                crate::allocator::hr_alloc_used(),
                used_before,
                "freeing hashmap keys/values arrays must release every duplicated string"
            );

            hr_hashmap_free(map);
        }
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", unix))]
    fn test_r3_b_nostd_jit_symbols_word_and_int_hashmap_without_sigsegv() {
        extern "C" {
            fn mmap(
                addr: *mut u8,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut u8;
            fn munmap(addr: *mut u8, len: usize) -> i32;
            fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
        }
        unsafe {
            crate::symbols::hr_jit_init_symbols();
            let src = b"\
cook main || ~> d-_-b {uwu}\n\
    jk hm_sw ~> {| {{k}}: 42 |} >_<\n\
    hm_sw's insert {{k2}} / 58 // >_<\n\
    hm_sw's insert {{k}} / 15 // >_<\n\
    hm_sw's remove {{k2}} // >_<\n\
    fr [d-_-b] wvals ~> hm_sw's values // >_<\n\
    jk hm_is ~> {| 7: {{seven}}, 9: {{nine}} |} >_<\n\
    hm_is' remove 9 // >_<\n\
    fr d-_-b slen ~> #(hm_is@7) +_+ (hm_is' contains 7 // ~~~> d-_-b) >_<\n\
    jk hm_iw ~> {| 3: 30, 4: 40 |} >_<\n\
    fr [d-_-b] iks ~> hm_iw's keys // >_<\n\
    fr d-_-b ksum ~> iks@0 +_+ iks@1 +_+ hm_iw@4 >_<\n\
    hm_iw's clear // >_<\n\
    jk [d-_-b] arr ~> [1, 2, 3] >_<\n\
    arr's clear // >_<\n\
    cooked wvals@0 +_+ slen +_+ ksum +_+ #hm_iw +_+ #arr >_<\n\
{owo}\n";
            let len = 65536usize;
            let buf = mmap(core::ptr::null_mut(), len, 3, 0x22, -1, 0);
            assert!(!buf.is_null() && buf as isize != -1);
            let compiled_len = hr_codegen_cl::hr_jit_compile(
                src.as_ptr() as i64,
                src.len() as i64,
                buf as i64,
                len as i64,
            );
            assert!(
                compiled_len > 0,
                "hr_jit_compile with runtime_nostd symbols must succeed"
            );
            mprotect(buf, len, 5);
            let entry: extern "C" fn() -> i64 = core::mem::transmute(buf);
            let res = entry();
            munmap(buf, len);
            assert_eq!(res, 68);
        }
    }
}
