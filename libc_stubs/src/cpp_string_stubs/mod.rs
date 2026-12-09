//! C++ std::string, iostream, locale, and container stubs for bare-metal.

pub(crate) const NPOS: usize = usize::MAX;

// ==========================================================================
// CppString layout matching std::__cxx11::basic_string<char>
// ==========================================================================

#[repr(C)]
pub struct CppString {
    pub(crate) _m_local_buf_ptr: *mut u8,
    pub(crate) _m_length: usize,
    pub(crate) _m_local_buf: [u8; 16],
}

pub(crate) unsafe fn cpp_str_data(this: *mut CppString) -> *mut u8 {
    (*this)._m_local_buf_ptr
}
pub(crate) unsafe fn cpp_str_len(this: *const CppString) -> usize {
    (*this)._m_length
}
pub(crate) unsafe fn cpp_str_local_buf(this: *mut CppString) -> *mut u8 {
    (*this)._m_local_buf.as_mut_ptr()
}
pub(crate) unsafe fn cpp_str_is_local(this: *mut CppString) -> bool {
    (*this)._m_local_buf_ptr == cpp_str_local_buf(this)
}
pub(crate) unsafe fn cpp_str_capacity(this: *mut CppString) -> usize {
    if cpp_str_is_local(this) {
        15
    } else {
        *((&raw mut (*this)._m_local_buf) as *const usize)
    }
}

pub(crate) unsafe fn cpp_str_init_empty(this: *mut CppString) {
    (*this)._m_local_buf_ptr = cpp_str_local_buf(this);
    (*this)._m_length = 0;
    (*this)._m_local_buf[0] = 0;
}

pub(crate) unsafe fn cpp_str_assign_buf(this: *mut CppString, src: *const u8, len: usize) {
    let cap = cpp_str_capacity(this);
    if len > cap {
        let new_cap = len;
        let ptr = crate::memory::bump_alloc(new_cap + 1, 16);
        if ptr.is_null() {
            return;
        }
        (*this)._m_local_buf_ptr = ptr;
        *((&raw mut (*this)._m_local_buf) as *mut usize) = new_cap;
    }
    let dst = cpp_str_data(this);
    if !src.is_null() && len > 0 {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
    *dst.add(len) = 0;
    (*this)._m_length = len;
}

// ==========================================================================
// std::__cxx11::basic_string find functions
// ==========================================================================

/// find(char const*, pos, n)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEPKcmm"]
pub unsafe extern "C" fn string_find_substr(
    this: *const CppString,
    s: *const u8,
    pos: usize,
    n: usize,
) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    if n == 0 {
        return if pos <= len { pos } else { NPOS };
    }
    if pos + n > len {
        return NPOS;
    }
    let mut i = pos;
    while i + n <= len {
        let mut found = true;
        for j in 0..n {
            if *data.add(i + j) != *s.add(j) {
                found = false;
                break;
            }
        }
        if found {
            return i;
        }
        i += 1;
    }
    NPOS
}

/// find(char, pos)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEcm"]
pub unsafe extern "C" fn string_find_char(this: *const CppString, c: u8, pos: usize) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    let mut i = pos;
    while i < len {
        if *data.add(i) == c {
            return i;
        }
        i += 1;
    }
    NPOS
}

/// find_first_not_of(char const*, pos, n)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17find_first_not_ofEPKcmm"]
pub unsafe extern "C" fn string_find_first_not_of(
    this: *const CppString,
    s: *const u8,
    pos: usize,
    n: usize,
) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    let mut i = pos;
    while i < len {
        let c = *data.add(i);
        let mut in_set = false;
        for j in 0..n {
            if *s.add(j) == c {
                in_set = true;
                break;
            }
        }
        if !in_set {
            return i;
        }
        i += 1;
    }
    NPOS
}

/// find_first_of(char const*, pos, n)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13find_first_ofEPKcmm"]
pub unsafe extern "C" fn string_find_first_of(
    this: *const CppString,
    s: *const u8,
    pos: usize,
    n: usize,
) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    let mut i = pos;
    while i < len {
        let c = *data.add(i);
        for j in 0..n {
            if *s.add(j) == c {
                return i;
            }
        }
        i += 1;
    }
    NPOS
}

/// find_last_not_of(char const*, pos, n)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16find_last_not_ofEPKcmm"]
pub unsafe extern "C" fn string_find_last_not_of(
    this: *const CppString,
    s: *const u8,
    pos: usize,
    n: usize,
) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    let end = if pos < len { pos + 1 } else { len };
    let mut i = end;
    while i > 0 {
        i -= 1;
        let c = *data.add(i);
        let mut in_set = false;
        for j in 0..n {
            if *s.add(j) == c {
                in_set = true;
                break;
            }
        }
        if !in_set {
            return i;
        }
    }
    NPOS
}

/// find_last_of(char const*, pos, n)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12find_last_ofEPKcmm"]
pub unsafe extern "C" fn string_find_last_of(
    this: *const CppString,
    s: *const u8,
    pos: usize,
    n: usize,
) -> usize {
    let len = cpp_str_len(this);
    let data = (*this)._m_local_buf_ptr;
    let end = if pos < len { pos + 1 } else { len };
    let mut i = end;
    while i > 0 {
        i -= 1;
        let c = *data.add(i);
        for j in 0..n {
            if *s.add(j) == c {
                return i;
            }
        }
    }
    NPOS
}

// ==========================================================================
// std::__cxx11::basic_string mutation functions
// ==========================================================================

/// _M_append(char const*, n)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm"]
pub unsafe extern "C" fn string_m_append(this: *mut CppString, s: *const u8, n: usize) {
    let old_len = cpp_str_len(this);
    let new_len = old_len + n;
    let cap = cpp_str_capacity(this);
    if new_len > cap {
        let new_cap = new_len * 2;
        let new_buf = crate::memory::bump_alloc(new_cap + 1, 16);
        if new_buf.is_null() {
            return;
        }
        let old_data = cpp_str_data(this);
        core::ptr::copy_nonoverlapping(old_data, new_buf, old_len);
        (*this)._m_local_buf_ptr = new_buf;
        *((&raw mut (*this)._m_local_buf) as *mut usize) = new_cap;
    }
    let dst = cpp_str_data(this).add(old_len);
    core::ptr::copy_nonoverlapping(s, dst, n);
    (*this)._m_length = new_len;
    *cpp_str_data(this).add(new_len) = 0;
}

/// _M_assign(const& other)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_assignERKS4_"]
pub unsafe extern "C" fn string_m_assign(this: *mut CppString, other: *const CppString) {
    let src = (*other)._m_local_buf_ptr;
    let len = cpp_str_len(other);
    cpp_str_assign_buf(this, src, len);
}

/// _M_construct(n, c)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_M_constructEmc"]
pub unsafe extern "C" fn string_m_construct_fill(this: *mut CppString, n: usize, c: u8) {
    cpp_str_init_empty(this);
    if n == 0 {
        return;
    }
    if n > 15 {
        let ptr = crate::memory::bump_alloc(n + 1, 16);
        if ptr.is_null() {
            return;
        }
        (*this)._m_local_buf_ptr = ptr;
        *((&raw mut (*this)._m_local_buf) as *mut usize) = n;
    }
    let dst = cpp_str_data(this);
    core::ptr::write_bytes(dst, c, n);
    *dst.add(n) = 0;
    (*this)._m_length = n;
}

/// _M_create(capacity_ref, old_capacity)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm"]
pub unsafe extern "C" fn string_m_create(
    _this: *mut CppString,
    capacity: *mut usize,
    _old_capacity: usize,
) -> *mut u8 {
    let cap = *capacity;
    let new_cap = if cap < 16 { 16 } else { cap };
    *capacity = new_cap;
    let ptr = crate::memory::bump_alloc(new_cap + 1, 16);
    if ptr.is_null() {
        crate::serial_log(b"string::_M_create: OOM -- halting");
        crate::cpu_halt();
    }
    ptr
}

/// _M_erase(pos, n)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8_M_eraseEmm"]
pub unsafe extern "C" fn string_m_erase(this: *mut CppString, pos: usize, n: usize) {
    let len = cpp_str_len(this);
    if pos >= len {
        return;
    }
    let erase_n = if pos + n > len { len - pos } else { n };
    let data = cpp_str_data(this);
    let tail = len - pos - erase_n;
    if tail > 0 {
        core::ptr::copy(data.add(pos + erase_n), data.add(pos), tail);
    }
    (*this)._m_length = len - erase_n;
    *data.add(len - erase_n) = 0;
}

/// _M_mutate(pos, len1, s, len2)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm"]
pub unsafe extern "C" fn string_m_mutate(
    this: *mut CppString,
    pos: usize,
    len1: usize,
    s: *const u8,
    len2: usize,
) {
    let old_len = cpp_str_len(this);
    let new_len = old_len - len1 + len2;
    let cap = cpp_str_capacity(this);
    if new_len > cap {
        let new_cap = new_len * 2;
        let new_buf = crate::memory::bump_alloc(new_cap + 1, 16);
        if new_buf.is_null() {
            return;
        }
        let old_data = cpp_str_data(this);
        if pos > 0 {
            core::ptr::copy_nonoverlapping(old_data, new_buf, pos);
        }
        let tail = old_len - pos - len1;
        if tail > 0 {
            core::ptr::copy_nonoverlapping(old_data.add(pos + len1), new_buf.add(pos + len2), tail);
        }
        (*this)._m_local_buf_ptr = new_buf;
        *((&raw mut (*this)._m_local_buf) as *mut usize) = new_cap;
    } else {
        let data = cpp_str_data(this);
        let tail = old_len - pos - len1;
        if tail > 0 && len1 != len2 {
            core::ptr::copy(data.add(pos + len1), data.add(pos + len2), tail);
        }
    }
    if !s.is_null() && len2 > 0 {
        core::ptr::copy_nonoverlapping(s, cpp_str_data(this).add(pos), len2);
    }
    (*this)._m_length = new_len;
    *cpp_str_data(this).add(new_len) = 0;
}

/// _M_replace_aux(pos, n1, n2, c)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE14_M_replace_auxEmmmc"]
pub unsafe extern "C" fn string_m_replace_aux(
    this: *mut CppString,
    pos: usize,
    n1: usize,
    n2: usize,
    c: u8,
) {
    string_m_mutate(this, pos, n1, core::ptr::null(), 0);
    let old_len = cpp_str_len(this);
    let new_len = old_len + n2;
    let cap = cpp_str_capacity(this);
    if new_len > cap {
        let new_cap = new_len * 2;
        let nb = crate::memory::bump_alloc(new_cap + 1, 16);
        if nb.is_null() {
            return;
        }
        let od = cpp_str_data(this);
        core::ptr::copy_nonoverlapping(od, nb, old_len);
        (*this)._m_local_buf_ptr = nb;
        *((&raw mut (*this)._m_local_buf) as *mut usize) = new_cap;
    }
    let data = cpp_str_data(this);
    let tail = old_len - pos;
    if tail > 0 {
        core::ptr::copy(data.add(pos), data.add(pos + n2), tail);
    }
    core::ptr::write_bytes(data.add(pos), c, n2);
    (*this)._m_length = new_len;
    *data.add(new_len) = 0;
}

/// _M_replace(pos, n1, s, n2)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_replaceEmmPKcm"]
pub unsafe extern "C" fn string_m_replace(
    this: *mut CppString,
    pos: usize,
    n1: usize,
    s: *const u8,
    n2: usize,
) {
    string_m_mutate(this, pos, n1, s, n2);
}

/// append(const& other)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendERKS4_"]
pub unsafe extern "C" fn string_append(
    this: *mut CppString,
    other: *const CppString,
) -> *mut CppString {
    let src = (*other)._m_local_buf_ptr;
    let len = cpp_str_len(other);
    string_m_append(this, src, len);
    this
}

/// ctor(char const*, n, alloc) — C1 complete constructor
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1EPKcmRKS3_"]
pub unsafe extern "C" fn string_ctor_cstr_n(
    this: *mut CppString,
    s: *const u8,
    n: usize,
    _alloc: *const u8,
) {
    cpp_str_init_empty(this);
    cpp_str_assign_buf(this, s, n);
}

/// ctor(char const*, n, alloc) — C2 base constructor
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2EPKcmRKS3_"]
pub unsafe extern "C" fn string_ctor_cstr_n_c2(
    this: *mut CppString,
    s: *const u8,
    n: usize,
    _alloc: *const u8,
) {
    cpp_str_init_empty(this);
    cpp_str_assign_buf(this, s, n);
}

/// operator+=(char const*)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEpLEPKc"]
pub unsafe extern "C" fn string_plus_eq_cstr(this: *mut CppString, s: *const u8) -> *mut CppString {
    let len = crate::string::c_strlen(s);
    string_m_append(this, s, len);
    this
}

/// operator=(char const*)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEaSEPKc"]
pub unsafe extern "C" fn string_assign_cstr(this: *mut CppString, s: *const u8) -> *mut CppString {
    let len = crate::string::c_strlen(s);
    cpp_str_assign_buf(this, s, len);
    this
}

/// operator=(&&) move
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEaSEOS4_"]
pub unsafe extern "C" fn string_assign_move(
    this: *mut CppString,
    other: *mut CppString,
) -> *mut CppString {
    if this == other {
        return this;
    }
    if cpp_str_is_local(other) {
        let len = cpp_str_len(other);
        cpp_str_assign_buf(this, cpp_str_data(other), len);
    } else {
        (*this)._m_local_buf_ptr = (*other)._m_local_buf_ptr;
        (*this)._m_length = (*other)._m_length;
        (*this)._m_local_buf = (*other)._m_local_buf;
        cpp_str_init_empty(other);
    }
    this
}

/// reserve(n)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7reserveEm"]
pub unsafe extern "C" fn string_reserve(this: *mut CppString, n: usize) {
    let cap = cpp_str_capacity(this);
    if n <= cap {
        return;
    }
    let new_buf = crate::memory::bump_alloc(n + 1, 16);
    if new_buf.is_null() {
        return;
    }
    let len = cpp_str_len(this);
    core::ptr::copy_nonoverlapping(cpp_str_data(this), new_buf, len + 1);
    (*this)._m_local_buf_ptr = new_buf;
    *((&raw mut (*this)._m_local_buf) as *mut usize) = n;
}

/// resize(n, c)
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6resizeEmc"]
pub unsafe extern "C" fn string_resize(this: *mut CppString, n: usize, c: u8) {
    let len = cpp_str_len(this);
    if n <= len {
        (*this)._m_length = n;
        *cpp_str_data(this).add(n) = 0;
    } else {
        let extra = n - len;
        string_reserve(this, n);
        core::ptr::write_bytes(cpp_str_data(this).add(len), c, extra);
        (*this)._m_length = n;
        *cpp_str_data(this).add(n) = 0;
    }
}

/// rfind(c, pos)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE5rfindEcm"]
pub unsafe extern "C" fn string_rfind_char(this: *const CppString, c: u8, pos: usize) -> usize {
    let len = cpp_str_len(this);
    if len == 0 {
        return NPOS;
    }
    let data = (*this)._m_local_buf_ptr;
    let start = if pos < len { pos } else { len - 1 };
    let mut i = start + 1;
    while i > 0 {
        i -= 1;
        if *data.add(i) == c {
            return i;
        }
    }
    NPOS
}

/// substr(pos, n) — returns by hidden pointer (sret)
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6substrEmm"]
pub unsafe extern "C" fn string_substr(
    ret: *mut CppString,
    this: *const CppString,
    pos: usize,
    n: usize,
) {
    cpp_str_init_empty(ret);
    let len = cpp_str_len(this);
    if pos >= len {
        return;
    }
    let actual_n = if n > len - pos { len - pos } else { n };
    let src = (*this)._m_local_buf_ptr.add(pos);
    cpp_str_assign_buf(ret, src, actual_n);
}

// ==========================================================================
// _Hash_bytes and hash policy
// ==========================================================================

/// `std::_Hash_bytes` — FNV-1a hash
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZSt11_Hash_bytesPKvmm"]
pub unsafe extern "C" fn hash_bytes(ptr: *const u8, len: usize, seed: usize) -> usize {
    let mut hash: usize = seed ^ 0xcbf29ce484222325;
    for i in 0..len {
        hash ^= *ptr.add(i) as usize;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[repr(C)]
pub struct RehashResult {
    pub need_rehash: bool,
    pub next_bkt: usize,
}

mod prime_list;
use prime_list::PRIME_LIST;

/// Prime rehash policy _M_next_bkt (const)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt8__detail20_Prime_rehash_policy11_M_next_bktEm"]
pub unsafe extern "C" fn prime_rehash_next_bkt(_this: *const u8, n: usize) -> usize {
    match PRIME_LIST.binary_search(&n) {
        Ok(idx) => PRIME_LIST[idx],
        Err(insert_idx) => {
            if insert_idx < PRIME_LIST.len() {
                PRIME_LIST[insert_idx]
            } else if n.is_multiple_of(2) {
                n + 1
            } else {
                n
            }
        }
    }
}

/// Prime rehash policy _M_need_rehash
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt8__detail20_Prime_rehash_policy14_M_need_rehashEmmm"]
pub unsafe extern "C" fn prime_rehash_need_rehash(
    this: *const u8,
    n_bkt: usize,
    n_elt: usize,
    n_ins: usize,
) -> RehashResult {
    let total = n_elt.saturating_add(n_ins);
    if n_bkt == 0 {
        let opt_bkts = prime_rehash_next_bkt(this, total.max(1));
        if !this.is_null() {
            let next_resize_ptr = (this as *mut u8).add(8) as *mut usize;
            *next_resize_ptr = opt_bkts;
        }
        return RehashResult {
            need_rehash: true,
            next_bkt: opt_bkts,
        };
    }

    let mut max_load_factor = 1.0f32;
    let mut next_resize = 0usize;
    if !this.is_null() {
        let mlf = *(this as *const f32);
        if mlf > 0.0 && !mlf.is_nan() && mlf < 100.0 {
            max_load_factor = mlf;
        }
        next_resize = *(this.add(8) as *const usize);
    }

    if total > next_resize {
        let min_bkts_f = (total as f32) / max_load_factor;
        let mut min_bkts = min_bkts_f as usize;
        if min_bkts > n_bkt {
            let growth = n_bkt.saturating_mul(2);
            if growth > min_bkts {
                min_bkts = growth;
            }
            let opt_bkts = prime_rehash_next_bkt(this, min_bkts);
            if !this.is_null() {
                let next_resize_ptr = (this as *mut u8).add(8) as *mut usize;
                *next_resize_ptr = ((opt_bkts as f32) * max_load_factor) as usize;
            }
            RehashResult {
                need_rehash: true,
                next_bkt: opt_bkts,
            }
        } else {
            if !this.is_null() {
                let next_resize_ptr = (this as *mut u8).add(8) as *mut usize;
                *next_resize_ptr = ((n_bkt as f32) * max_load_factor) as usize;
            }
            RehashResult {
                need_rehash: false,
                next_bkt: 0,
            }
        }
    } else {
        RehashResult {
            need_rehash: false,
            next_bkt: 0,
        }
    }
}

mod cpp_containers_and_io;
pub use cpp_containers_and_io::*;
