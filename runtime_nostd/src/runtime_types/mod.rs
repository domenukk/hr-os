//! IRQ-safe Dynamic Struct, Tagged Array (`ArrayElemKind`), and HashMap registries for HR-Lang,
//! with free-list slot reuse, overflow-checked growth, and compiler codegen parity FFI exports.

use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;

use crate::{
    allocator::{hr_free, hr_malloc, hr_realloc},
    c_runtime::{hr_str_cmp, hr_str_dup, hr_str_free},
    hw_io::hr_oob_panic,
    paging::{irq_spin_lock, irq_spin_unlock},
};

mod hashmap;
pub use hashmap::*;

// ─── Compiler Codegen Parity ABI Types ───────────────────────────────────────

/// Raw integer-slice descriptor returned by [`hr_int_array_slice`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HrIntSlice {
    pub ptr: *mut i64,
    pub len: i64,
}

/// Two-word tagged `Option<i64>`/`Result` ABI return (`tag == 0` -> `None`, `tag == 1` -> `Some(payload)`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HrTaggedResult {
    pub tag: i64,
    pub payload: i64,
}

// ─── Struct Registry (IRQ-Safe Dynamic Vec + Free-List Slot Reuse) ───────────

#[derive(Clone, Copy)]
struct FieldEntry {
    name_ptr: *mut u8,
    value: i64,
}

struct StructEntry {
    fields: Vec<FieldEntry>,
    active: bool,
    next_free: usize,
}

const NO_FREE_SLOT: usize = usize::MAX;

impl StructEntry {
    const fn empty() -> Self {
        Self {
            fields: Vec::new(),
            active: false,
            next_free: NO_FREE_SLOT,
        }
    }
}

static mut STRUCT_REGISTRY: Vec<StructEntry> = Vec::new();
static mut STRUCT_FREE_HEAD: usize = NO_FREE_SLOT;
static STRUCT_LOCK: AtomicBool = AtomicBool::new(false);

/// Creates a dynamic struct entry, reusing freed slots in `O(1)` or growing the registry on heap.
/// Returns a 1-indexed handle, or `0` on out-of-memory.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_struct_create(_num_fields: i64) -> i64 {
    let flags = irq_spin_lock(&STRUCT_LOCK);
    let reg = &mut *(&raw mut STRUCT_REGISTRY);
    let idx = if STRUCT_FREE_HEAD != NO_FREE_SLOT {
        let reused = STRUCT_FREE_HEAD;
        STRUCT_FREE_HEAD = reg[reused].next_free;
        reg[reused].fields.clear();
        reg[reused].active = true;
        reg[reused].next_free = NO_FREE_SLOT;
        reused
    } else {
        if let Err(_oom) = reg.try_reserve(1) {
            irq_spin_unlock(&STRUCT_LOCK, flags);
            return 0;
        }
        let fresh = reg.len();
        let mut entry = StructEntry::empty();
        entry.active = true;
        reg.push(entry);
        fresh
    };
    irq_spin_unlock(&STRUCT_LOCK, flags);
    (idx as i64) + 1
}

/// Allocates a new dynamic struct handle with unbounded field growth.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_struct_new() -> i64 {
    hr_struct_create(0)
}

/// Frees dynamic struct `handle`, releasing owned field-name strings and pushing the slot onto
/// `STRUCT_FREE_HEAD` for immediate `O(1)` reuse.
///
/// # Safety
/// `handle` must be `<= 0` or a handle returned by [`hr_struct_create`] / [`hr_struct_new`].
#[no_mangle]
pub unsafe extern "C" fn hr_struct_free(handle: i64) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;

    let flags = irq_spin_lock(&STRUCT_LOCK);
    let reg = &mut *(&raw mut STRUCT_REGISTRY);
    let owned_fields = if idx < reg.len() && reg[idx].active {
        let entry = &mut reg[idx];
        let taken = core::mem::take(&mut entry.fields);
        entry.active = false;
        entry.next_free = STRUCT_FREE_HEAD;
        STRUCT_FREE_HEAD = idx;
        taken
    } else {
        Vec::new()
    };
    irq_spin_unlock(&STRUCT_LOCK, flags);

    for field in owned_fields {
        if !field.name_ptr.is_null() {
            hr_str_free(field.name_ptr);
        }
    }
}

/// Sets or overwrites a named integer field on struct `handle` (deep-copying `field_name`).
///
/// # Safety
/// `field_name` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_struct_set_field(handle: i64, field_name: *const u8, value: i64) {
    if handle <= 0 || field_name.is_null() {
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&STRUCT_LOCK);
    let reg = &mut *(&raw mut STRUCT_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&STRUCT_LOCK, flags);
        return;
    }
    let entry = &mut reg[idx];
    for field in &mut entry.fields {
        if hr_str_cmp(field.name_ptr.cast_const(), field_name) {
            field.value = value;
            irq_spin_unlock(&STRUCT_LOCK, flags);
            return;
        }
    }
    if let Err(_oom) = entry.fields.try_reserve(1) {
        irq_spin_unlock(&STRUCT_LOCK, flags);
        return;
    }
    let dup_name = hr_str_dup(field_name);
    if dup_name.is_null() {
        irq_spin_unlock(&STRUCT_LOCK, flags);
        return;
    }
    entry.fields.push(FieldEntry {
        name_ptr: dup_name,
        value,
    });
    irq_spin_unlock(&STRUCT_LOCK, flags);
}

/// Reads a named integer field from struct `handle`, returning `0` if absent or invalid.
///
/// # Safety
/// `field_name` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_struct_get_field(handle: i64, field_name: *const u8) -> i64 {
    if handle <= 0 || field_name.is_null() {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&STRUCT_LOCK);
    let reg = &*(&raw const STRUCT_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&STRUCT_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    let mut out = 0i64;
    for field in &entry.fields {
        if hr_str_cmp(field.name_ptr.cast_const(), field_name) {
            out = field.value;
            break;
        }
    }
    irq_spin_unlock(&STRUCT_LOCK, flags);
    out
}

// ─── Tagged Array Registry (IRQ-Safe Dynamic Vec + Checked Growth + Free-List Reuse) ─────

const INITIAL_ARRAY_CAP: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ArrayElemKind {
    Int,
    Str,
}

struct ArrayEntry {
    data_ptr: *mut i64,
    len: usize,
    cap: usize,
    kind: ArrayElemKind,
    owns_strings: bool,
    active: bool,
    next_free: usize,
}

const EMPTY_ARRAY: ArrayEntry = ArrayEntry {
    data_ptr: core::ptr::null_mut(),
    len: 0,
    cap: 0,
    kind: ArrayElemKind::Int,
    owns_strings: false,
    active: false,
    next_free: NO_FREE_SLOT,
};

static mut ARRAY_REGISTRY: Vec<ArrayEntry> = Vec::new();
static mut ARRAY_FREE_HEAD: usize = NO_FREE_SLOT;
static ARRAY_LOCK: AtomicBool = AtomicBool::new(false);
static EMPTY_STR_SENTINEL: [u8; 1] = [0];

#[inline]
unsafe fn free_owned_str_if_heap(ptr: *mut u8) {
    if !ptr.is_null() && ptr.cast_const() != EMPTY_STR_SENTINEL.as_ptr() {
        hr_str_free(ptr);
    }
}

unsafe fn alloc_typed_array(kind: ArrayElemKind, initial_cap: usize, owns_strings: bool) -> i64 {
    let cap = initial_cap.max(INITIAL_ARRAY_CAP);
    let Some(alloc_bytes) = cap.checked_mul(core::mem::size_of::<i64>()) else {
        return 0;
    };
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    let idx = if ARRAY_FREE_HEAD != NO_FREE_SLOT {
        let reused = ARRAY_FREE_HEAD;
        ARRAY_FREE_HEAD = reg[reused].next_free;
        reused
    } else {
        if let Err(_oom) = reg.try_reserve(1) {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return 0;
        }
        let fresh = reg.len();
        reg.push(EMPTY_ARRAY);
        fresh
    };

    let data_ptr = hr_malloc(alloc_bytes) as *mut i64;
    if data_ptr.is_null() {
        reg[idx] = EMPTY_ARRAY;
        reg[idx].next_free = ARRAY_FREE_HEAD;
        ARRAY_FREE_HEAD = idx;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return 0;
    }
    reg[idx] = ArrayEntry {
        data_ptr,
        len: 0,
        cap,
        kind,
        owns_strings,
        active: true,
        next_free: NO_FREE_SLOT,
    };
    irq_spin_unlock(&ARRAY_LOCK, flags);
    (idx as i64) + 1
}

/// Constructs an `ArrayElemKind::Str` array taking ownership of heap-duplicated C strings
/// (freeing them automatically on `hr_array_free`, `hr_array_clear`, or allocation failure).
pub(super) unsafe fn array_from_owned_strs(owned_dups: Vec<*mut u8>) -> i64 {
    let count = owned_dups.len();
    let handle = alloc_typed_array(ArrayElemKind::Str, count, true);
    if handle <= 0 {
        for ptr in owned_dups {
            free_owned_str_if_heap(ptr);
        }
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx < reg.len() && reg[idx].active && reg[idx].cap >= count {
        let dst = reg[idx].data_ptr;
        for (i, ptr) in owned_dups.into_iter().enumerate() {
            let stored = if ptr.is_null() {
                EMPTY_STR_SENTINEL.as_ptr() as usize as i64
            } else {
                ptr as usize as i64
            };
            *dst.add(i) = stored;
        }
        reg[idx].len = count;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return handle;
    }
    irq_spin_unlock(&ARRAY_LOCK, flags);
    for ptr in owned_dups {
        free_owned_str_if_heap(ptr);
    }
    hr_array_free(handle);
    0
}

/// Allocates a new integer-tagged dynamic array (`ArrayElemKind::Int`).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_new_int() -> i64 {
    alloc_typed_array(ArrayElemKind::Int, INITIAL_ARRAY_CAP, false)
}

/// Allocates a new string-pointer-tagged dynamic array (`ArrayElemKind::Str`).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_new_str() -> i64 {
    alloc_typed_array(ArrayElemKind::Str, INITIAL_ARRAY_CAP, false)
}

/// Returns the current element count of array `handle` (or `0` if invalid/freed).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_len(handle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    let len = if idx < reg.len() && reg[idx].active {
        reg[idx].len as i64
    } else {
        0
    };
    irq_spin_unlock(&ARRAY_LOCK, flags);
    len
}

/// Grows `entry` capacity with strict `checked_mul` overflow bounds (bounded only by available RAM).
unsafe fn array_grow(entry: &mut ArrayEntry) -> bool {
    let base_cap = entry.cap.max(INITIAL_ARRAY_CAP);
    let Some(new_cap) = base_cap.checked_mul(2) else {
        return false;
    };
    let Some(new_bytes) = new_cap.checked_mul(core::mem::size_of::<i64>()) else {
        return false;
    };
    let new_ptr = hr_realloc(entry.data_ptr as *mut u8, new_bytes) as *mut i64;
    if new_ptr.is_null() {
        return false;
    }
    entry.data_ptr = new_ptr;
    entry.cap = new_cap;
    true
}

unsafe fn array_push_typed(handle: i64, val: i64, expected_kind: Option<ArrayElemKind>) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return;
    }
    let entry = &mut reg[idx];
    if let Some(req) = expected_kind {
        if entry.kind != req {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return;
        }
    }
    if entry.len >= entry.cap && !array_grow(entry) {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return;
    }
    *entry.data_ptr.add(entry.len) = val;
    entry.len += 1;
    irq_spin_unlock(&ARRAY_LOCK, flags);
}

/// Appends integer `val` to an `ArrayElemKind::Int` array.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_push_int(handle: i64, val: i64) {
    array_push_typed(handle, val, Some(ArrayElemKind::Int));
}

/// Appends NUL-terminated string pointer `val` (or `""` if null) to an `ArrayElemKind::Str` array.
/// Deep-copies `val` when the target array owns its string elements.
///
/// # Safety
/// When non-null, `val` must point to a valid NUL-terminated C string that outlives borrowed arrays.
#[no_mangle]
pub unsafe extern "C" fn hr_array_push_str(handle: i64, val: *const u8) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != ArrayElemKind::Str {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return;
    }
    let entry = &mut reg[idx];
    let mut owned_dup: *mut u8 = core::ptr::null_mut();
    let stored_ptr = if val.is_null() || val == EMPTY_STR_SENTINEL.as_ptr() {
        EMPTY_STR_SENTINEL.as_ptr()
    } else if entry.owns_strings {
        owned_dup = hr_str_dup(val);
        if owned_dup.is_null() {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return;
        }
        owned_dup.cast_const()
    } else {
        val
    };
    if entry.len >= entry.cap && !array_grow(entry) {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        free_owned_str_if_heap(owned_dup);
        return;
    }
    *entry.data_ptr.add(entry.len) = stored_ptr as usize as i64;
    entry.len += 1;
    irq_spin_unlock(&ARRAY_LOCK, flags);
}

/// Returns a raw integer-slice descriptor (returns empty `{ null, 0 }` on lock-guarded registry
/// so callers use indexed/pop accessors safely without unlocked aliasing).
#[cfg_attr(target_os = "none", no_mangle)]
pub extern "C" fn hr_int_array_slice(_handle: i64) -> HrIntSlice {
    HrIntSlice {
        ptr: core::ptr::null_mut(),
        len: 0,
    }
}

/// Constructs a new `ArrayElemKind::Int` array populated with `len` elements copied from `ptr`
/// when `len > 0 && !ptr.is_null()`. Returns `0` on allocation failure or oversized `len`.
///
/// # Safety
/// When `len > 0` and `ptr` is non-null, `ptr` must be valid for reads of `len` `i64` elements.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_array_from_ints(ptr: *const i64, len: i64) -> i64 {
    if len <= 0 || ptr.is_null() {
        return hr_array_new_int();
    }
    let count = len as usize;
    if count.checked_mul(core::mem::size_of::<i64>()).is_none() {
        return 0;
    }
    let handle = alloc_typed_array(ArrayElemKind::Int, count, false);
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx < reg.len() && reg[idx].active && reg[idx].cap >= count {
        let dst = reg[idx].data_ptr;
        for i in 0..count {
            core::ptr::write(dst.add(i), core::ptr::read_unaligned(ptr.add(i)));
        }
        reg[idx].len = count;
    }
    irq_spin_unlock(&ARRAY_LOCK, flags);
    handle
}

/// Pops the trailing integer from `handle`, returning `{ 1, val }` on success or `{ 0, 0 }` when
/// `handle` is invalid, empty, or not an `ArrayElemKind::Int` array.
#[cfg_attr(target_os = "none", no_mangle)]
pub extern "C" fn hr_array_try_pop_int(handle: i64) -> HrTaggedResult {
    if handle <= 0 {
        return HrTaggedResult { tag: 0, payload: 0 };
    }
    let idx = (handle - 1) as usize;
    unsafe {
        let flags = irq_spin_lock(&ARRAY_LOCK);
        let reg = &mut *(&raw mut ARRAY_REGISTRY);
        if idx >= reg.len()
            || !reg[idx].active
            || reg[idx].kind != ArrayElemKind::Int
            || reg[idx].len == 0
        {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return HrTaggedResult { tag: 0, payload: 0 };
        }
        let entry = &mut reg[idx];
        entry.len -= 1;
        let val = *entry.data_ptr.add(entry.len);
        irq_spin_unlock(&ARRAY_LOCK, flags);
        HrTaggedResult {
            tag: 1,
            payload: val,
        }
    }
}

/// Compiler codegen pre-thread-spawn synchronization hook (no-op on `#![no_std]` runtime).
#[cfg_attr(target_os = "none", no_mangle)]
pub extern "C" fn hr_thread_will_spawn() {}

/// Pops the trailing integer from `handle` (returns `0` if empty/invalid).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_pop_int(handle: i64) -> i64 {
    hr_array_try_pop_int(handle).payload
}

/// Pops the trailing string pointer from an `ArrayElemKind::Str` array (returns null on empty or
/// non-string arrays so integer elements are NEVER masqueraded as `*mut u8`).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_pop_str(handle: i64) -> *mut u8 {
    if handle <= 0 {
        return core::ptr::null_mut();
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx >= reg.len()
        || !reg[idx].active
        || reg[idx].kind != ArrayElemKind::Str
        || reg[idx].len == 0
    {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return core::ptr::null_mut();
    }
    let entry = &mut reg[idx];
    entry.len -= 1;
    let val = *entry.data_ptr.add(entry.len) as usize as *mut u8;
    irq_spin_unlock(&ARRAY_LOCK, flags);
    val
}

/// Reads element `index` of array `handle` (panicking via `hr_oob_panic` on out-of-bounds).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_get_int(handle: i64, index: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    if index < 0 || (index as usize) >= entry.len {
        let len = entry.len as i64;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        hr_oob_panic(index, len);
    }
    let val = *entry.data_ptr.add(index as usize);
    irq_spin_unlock(&ARRAY_LOCK, flags);
    val
}

/// Alias of [`hr_array_get_int`].
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_get_i64(handle: i64, index: i64) -> i64 {
    hr_array_get_int(handle, index)
}

/// Reads string element `index` from an `ArrayElemKind::Str` array; returns null if `handle` is an
/// integer array so raw integers are never returned as dereferenceable pointers.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_get_str(handle: i64, index: i64) -> *mut u8 {
    if handle <= 0 {
        return core::ptr::null_mut();
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != ArrayElemKind::Str {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return core::ptr::null_mut();
    }
    let entry = &reg[idx];
    if index < 0 || (index as usize) >= entry.len {
        let len = entry.len as i64;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        hr_oob_panic(index, len);
    }
    let ptr = *entry.data_ptr.add(index as usize) as usize as *mut u8;
    irq_spin_unlock(&ARRAY_LOCK, flags);
    ptr
}

unsafe fn array_set_typed(handle: i64, index: i64, val: i64, expected_kind: ArrayElemKind) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != expected_kind {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return;
    }
    let entry = &reg[idx];
    if index < 0 || (index as usize) >= entry.len {
        let len = entry.len as i64;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        hr_oob_panic(index, len);
    }
    *entry.data_ptr.add(index as usize) = val;
    irq_spin_unlock(&ARRAY_LOCK, flags);
}

/// Overwrites element `index` of an `ArrayElemKind::Int` array.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_set_int(handle: i64, index: i64, val: i64) {
    array_set_typed(handle, index, val, ArrayElemKind::Int);
}

/// Alias of [`hr_array_set_int`].
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_set_i64(handle: i64, index: i64, val: i64) {
    hr_array_set_int(handle, index, val);
}

/// Overwrites element `index` of an `ArrayElemKind::Str` array.
/// Deep-copies `val` and releases the overwritten element when the array owns its strings.
///
/// # Safety
/// When non-null, `val` must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_array_set_str(handle: i64, index: i64, val: *const u8) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let mut old_owned: *mut u8 = core::ptr::null_mut();
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != ArrayElemKind::Str {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return;
    }
    let entry = &reg[idx];
    if index < 0 || (index as usize) >= entry.len {
        let len = entry.len as i64;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        hr_oob_panic(index, len);
    }
    let stored_ptr = if val.is_null() || val == EMPTY_STR_SENTINEL.as_ptr() {
        EMPTY_STR_SENTINEL.as_ptr()
    } else if entry.owns_strings {
        let dup = hr_str_dup(val);
        if dup.is_null() {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return;
        }
        dup.cast_const()
    } else {
        val
    };
    let slot = entry.data_ptr.add(index as usize);
    if entry.owns_strings {
        old_owned = (*slot) as usize as *mut u8;
    }
    *slot = stored_ptr as usize as i64;
    irq_spin_unlock(&ARRAY_LOCK, flags);
    free_owned_str_if_heap(old_owned);
}

/// Frees backing storage (and any owned string elements) for array `handle` and returns its
/// registry slot to `ARRAY_FREE_HEAD`.
///
/// # Safety
/// `handle` must not be accessed after `hr_array_free(handle)`.
#[no_mangle]
pub unsafe extern "C" fn hr_array_free(handle: i64) {
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    let mut old_buf: *mut i64 = core::ptr::null_mut();
    let mut old_len: usize = 0;
    let mut owns_strings = false;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &mut *(&raw mut ARRAY_REGISTRY);
    if idx < reg.len() && reg[idx].active {
        old_buf = reg[idx].data_ptr;
        old_len = reg[idx].len;
        owns_strings = reg[idx].owns_strings;
        reg[idx] = EMPTY_ARRAY;
        reg[idx].next_free = ARRAY_FREE_HEAD;
        ARRAY_FREE_HEAD = idx;
    }
    irq_spin_unlock(&ARRAY_LOCK, flags);
    if !old_buf.is_null() {
        if owns_strings {
            for i in 0..old_len {
                let ptr = (*old_buf.add(i)) as usize as *mut u8;
                free_owned_str_if_heap(ptr);
            }
        }
        hr_free(old_buf as *mut u8);
    }
}

/// Resets array `handle`'s length to `0` while retaining its allocated backing buffer and
/// releasing any owned string elements.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_clear(handle: i64) {
    const CLEAR_BATCH_LEN: usize = 32;
    if handle <= 0 {
        return;
    }
    let idx = (handle - 1) as usize;
    loop {
        let mut batch = [core::ptr::null_mut::<u8>(); CLEAR_BATCH_LEN];
        let mut batch_count = 0usize;
        let flags = irq_spin_lock(&ARRAY_LOCK);
        let reg = &mut *(&raw mut ARRAY_REGISTRY);
        if idx >= reg.len() || !reg[idx].active {
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return;
        }
        let entry = &mut reg[idx];
        if !entry.owns_strings {
            entry.len = 0;
            irq_spin_unlock(&ARRAY_LOCK, flags);
            return;
        }
        while entry.len > 0 && batch_count < CLEAR_BATCH_LEN {
            entry.len -= 1;
            batch[batch_count] = (*entry.data_ptr.add(entry.len)) as usize as *mut u8;
            batch_count += 1;
        }
        let remaining = entry.len;
        irq_spin_unlock(&ARRAY_LOCK, flags);
        for &ptr in batch.iter().take(batch_count) {
            free_owned_str_if_heap(ptr);
        }
        if remaining == 0 {
            return;
        }
    }
}

/// Returns `1` iff `handle` is a live `ArrayElemKind::Int` array containing `needle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_contains_int(handle: i64, needle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != ArrayElemKind::Int {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    let mut found = 0i64;
    for i in 0..entry.len {
        if *entry.data_ptr.add(i) == needle {
            found = 1;
            break;
        }
    }
    irq_spin_unlock(&ARRAY_LOCK, flags);
    found
}

/// Returns `1` iff `handle` is a live `ArrayElemKind::Str` array containing a string equal to
/// `needle`. Rejects `ArrayElemKind::Int` arrays immediately so integer elements are NEVER
/// dereferenced as `*const u8` pointers!
///
/// # Safety
/// `needle` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_array_contains_str(handle: i64, needle: *const u8) -> i64 {
    if handle <= 0 || needle.is_null() {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    if idx >= reg.len() || !reg[idx].active || reg[idx].kind != ArrayElemKind::Str {
        irq_spin_unlock(&ARRAY_LOCK, flags);
        return 0;
    }
    let entry = &reg[idx];
    let mut found = 0i64;
    for i in 0..entry.len {
        let elem_ptr = *entry.data_ptr.add(i) as usize as *const u8;
        if !elem_ptr.is_null() && hr_str_cmp(elem_ptr, needle) {
            found = 1;
            break;
        }
    }
    irq_spin_unlock(&ARRAY_LOCK, flags);
    found
}

/// Returns `1` iff `handle` is a live `ArrayElemKind::Int` array (`0` for string/invalid handles).
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_array_is_int(handle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    let is_int = idx < reg.len() && reg[idx].active && reg[idx].kind == ArrayElemKind::Int;
    irq_spin_unlock(&ARRAY_LOCK, flags);
    i64::from(is_int)
}

/// Returns `1` iff `handle` is a live array/tuple slot.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_is_tuple(handle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let idx = (handle - 1) as usize;
    let flags = irq_spin_lock(&ARRAY_LOCK);
    let reg = &*(&raw const ARRAY_REGISTRY);
    let is_active = idx < reg.len() && reg[idx].active;
    irq_spin_unlock(&ARRAY_LOCK, flags);
    i64::from(is_active)
}

/// Reads element `index` of tuple `handle`.
///
/// # Safety
/// Safe to invoke from kernel or JIT context.
#[no_mangle]
pub unsafe extern "C" fn hr_tuple_get(handle: i64, index: i64) -> i64 {
    hr_array_get_int(handle, index)
}
