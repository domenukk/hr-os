//! C++ std::list, std::_Rb_tree, std::ostream, std::locale, and std::condition_variable stubs.

use super::{cpp_str_init_empty, CppString};

// ==========================================================================
// Linked list node base (for std::list)
// ==========================================================================

#[repr(C)]
pub struct ListNodeBase {
    next: *mut ListNodeBase,
    prev: *mut ListNodeBase,
}

/// _M_hook — insert this node before `position`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt8__detail15_List_node_base7_M_hookEPS0_"]
pub unsafe extern "C" fn list_node_base_hook(this: *mut ListNodeBase, position: *mut ListNodeBase) {
    (*this).next = position;
    (*this).prev = (*position).prev;
    if !(*position).prev.is_null() {
        (*(*position).prev).next = this;
    }
    (*position).prev = this;
}

// ==========================================================================
// Red-black tree operations (minimal stubs for std::map/set)
// ==========================================================================

const RB_RED: i32 = 0;
const RB_BLACK: i32 = 1;

#[repr(C)]
pub struct RbTreeNodeBase {
    color: i32,
    parent: *mut RbTreeNodeBase,
    left: *mut RbTreeNodeBase,
    right: *mut RbTreeNodeBase,
}

/// _Rb_tree_increment
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(
    not(test),
    export_name = "_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base"
)]
pub unsafe extern "C" fn c_abi_z_st18_rb_tree_increment_p_st18_rb_tree_node_base(
    node: *mut RbTreeNodeBase,
) -> *mut RbTreeNodeBase {
    let mut x = node;
    if !(*x).right.is_null() {
        x = (*x).right;
        while !(*x).left.is_null() {
            x = (*x).left;
        }
    } else {
        let mut y = (*x).parent;
        while !y.is_null() && x == (*y).right {
            x = y;
            y = (*y).parent;
        }
        if (*x).right != y {
            x = y;
        }
    }
    x
}

/// _Rb_tree_increment (const version)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(
    not(test),
    export_name = "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base"
)]
pub unsafe extern "C" fn c_abi_z_st18_rb_tree_increment_pk_st18_rb_tree_node_base(
    node: *const RbTreeNodeBase,
) -> *const RbTreeNodeBase {
    c_abi_z_st18_rb_tree_increment_p_st18_rb_tree_node_base(node as *mut RbTreeNodeBase)
        as *const RbTreeNodeBase
}

/// _Rb_tree_decrement
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(
    not(test),
    export_name = "_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base"
)]
pub unsafe extern "C" fn c_abi_z_st18_rb_tree_decrement_p_st18_rb_tree_node_base(
    node: *mut RbTreeNodeBase,
) -> *mut RbTreeNodeBase {
    let mut x = node;
    if (*x).color == RB_RED && (*(*x).parent).parent == x {
        x = (*x).right;
    } else if !(*x).left.is_null() {
        x = (*x).left;
        while !(*x).right.is_null() {
            x = (*x).right;
        }
    } else {
        let mut y = (*x).parent;
        while !y.is_null() && x == (*y).left {
            x = y;
            y = (*y).parent;
        }
        x = y;
    }
    x
}

/// _Rb_tree_decrement (const version)
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(
    not(test),
    export_name = "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base"
)]
pub unsafe extern "C" fn c_abi_z_st18_rb_tree_decrement_pk_st18_rb_tree_node_base(
    node: *const RbTreeNodeBase,
) -> *const RbTreeNodeBase {
    c_abi_z_st18_rb_tree_decrement_p_st18_rb_tree_node_base(node as *mut RbTreeNodeBase)
        as *const RbTreeNodeBase
}

unsafe fn rb_rotate_left(x: *mut RbTreeNodeBase, root: *mut *mut RbTreeNodeBase) {
    let y = (*x).right;
    (*x).right = (*y).left;
    if !(*y).left.is_null() {
        (*(*y).left).parent = x;
    }
    (*y).parent = (*x).parent;
    if x == *root {
        *root = y;
    } else if x == (*(*x).parent).left {
        (*(*x).parent).left = y;
    } else {
        (*(*x).parent).right = y;
    }
    (*y).left = x;
    (*x).parent = y;
}

unsafe fn rb_rotate_right(x: *mut RbTreeNodeBase, root: *mut *mut RbTreeNodeBase) {
    let y = (*x).left;
    (*x).left = (*y).right;
    if !(*y).right.is_null() {
        (*(*y).right).parent = x;
    }
    (*y).parent = (*x).parent;
    if x == *root {
        *root = y;
    } else if x == (*(*x).parent).right {
        (*(*x).parent).right = y;
    } else {
        (*(*x).parent).left = y;
    }
    (*y).right = x;
    (*x).parent = y;
}

/// _Rb_tree_insert_and_rebalance
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(
    not(test),
    export_name = "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_"
)]
pub unsafe extern "C" fn c_abi_z_st29_rb_tree_insert_and_rebalanceb_p_st18_rb_tree_node_base_s0_rs(
    insert_left: bool,
    x: *mut RbTreeNodeBase,
    p: *mut RbTreeNodeBase,
    header: *mut RbTreeNodeBase,
) {
    (*x).parent = p;
    (*x).left = core::ptr::null_mut();
    (*x).right = core::ptr::null_mut();
    (*x).color = RB_RED;

    if insert_left {
        (*p).left = x;
        if p == header {
            (*header).parent = x;
            (*header).right = x;
        } else if p == (*header).left {
            (*header).left = x;
        }
    } else {
        (*p).right = x;
        if p == (*header).right {
            (*header).right = x;
        }
    }

    let root_ptr = &raw mut (*header).parent;
    let mut node = x;
    while node != *root_ptr && (*(*node).parent).color == RB_RED {
        let grandparent = (*(*node).parent).parent;
        if grandparent.is_null() {
            break;
        }
        if (*node).parent == (*grandparent).left {
            let uncle = (*grandparent).right;
            if !uncle.is_null() && (*uncle).color == RB_RED {
                (*(*node).parent).color = RB_BLACK;
                (*uncle).color = RB_BLACK;
                (*grandparent).color = RB_RED;
                node = grandparent;
            } else {
                if node == (*(*node).parent).right {
                    node = (*node).parent;
                    rb_rotate_left(node, root_ptr);
                }
                (*(*node).parent).color = RB_BLACK;
                (*(*(*node).parent).parent).color = RB_RED;
                rb_rotate_right((*(*node).parent).parent, root_ptr);
            }
        } else {
            let uncle = (*grandparent).left;
            if !uncle.is_null() && (*uncle).color == RB_RED {
                (*(*node).parent).color = RB_BLACK;
                (*uncle).color = RB_BLACK;
                (*grandparent).color = RB_RED;
                node = grandparent;
            } else {
                if node == (*(*node).parent).left {
                    node = (*node).parent;
                    rb_rotate_right(node, root_ptr);
                }
                (*(*node).parent).color = RB_BLACK;
                (*(*(*node).parent).parent).color = RB_RED;
                rb_rotate_left((*(*node).parent).parent, root_ptr);
            }
        }
    }
    (**root_ptr).color = RB_BLACK;
}

/// _Rb_tree_rebalance_for_erase
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(
    not(test),
    export_name = "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_"
)]
pub unsafe extern "C" fn c_abi_z_st28_rb_tree_rebalance_for_erase_p_st18_rb_tree_node_base_rs(
    z: *mut RbTreeNodeBase,
    header: *mut RbTreeNodeBase,
) -> *mut RbTreeNodeBase {
    let root_ptr = &raw mut (*header).parent;
    let leftmost_ptr = &raw mut (*header).left;
    let rightmost_ptr = &raw mut (*header).right;
    let mut y = z;

    let x: *mut RbTreeNodeBase = if (*y).left.is_null() {
        (*y).right
    } else if (*y).right.is_null() {
        (*y).left
    } else {
        y = (*y).right;
        while !(*y).left.is_null() {
            y = (*y).left;
        }
        (*y).right
    };

    if y != z {
        (*(*z).left).parent = y;
        (*y).left = (*z).left;
        if y != (*z).right {
            if !x.is_null() {
                (*x).parent = (*y).parent;
            }
            (*(*y).parent).left = x;
            (*y).right = (*z).right;
            (*(*z).right).parent = y;
        }
        if *root_ptr == z {
            *root_ptr = y;
        } else if (*(*z).parent).left == z {
            (*(*z).parent).left = y;
        } else {
            (*(*z).parent).right = y;
        }
        (*y).parent = (*z).parent;
        core::mem::swap(&mut (*y).color, &mut (*z).color);
        y = z;
    } else {
        if !x.is_null() {
            (*x).parent = (*y).parent;
        }
        if *root_ptr == z {
            *root_ptr = x;
        } else if (*(*z).parent).left == z {
            (*(*z).parent).left = x;
        } else {
            (*(*z).parent).right = x;
        }
        if *leftmost_ptr == z {
            if (*z).right.is_null() {
                *leftmost_ptr = (*z).parent;
            } else {
                let mut n = x;
                while !n.is_null() && !(*n).left.is_null() {
                    n = (*n).left;
                }
                *leftmost_ptr = n;
            }
        }
        if *rightmost_ptr == z {
            if (*z).left.is_null() {
                *rightmost_ptr = (*z).parent;
            } else {
                let mut n = x;
                while !n.is_null() && !(*n).right.is_null() {
                    n = (*n).right;
                }
                *rightmost_ptr = n;
            }
        }
    }

    if (*y).color == RB_BLACK && !x.is_null() {
        (*x).color = RB_BLACK;
    }
    y
}

// ==========================================================================
// iostream / streambuf / locale stubs — all no-ops or serial output
// ==========================================================================

#[repr(C)]
pub struct SyncBuf<const N: usize>(pub [u8; N]);
unsafe impl<const N: usize> Sync for SyncBuf<N> {}

#[export_name = "_ZSt4cerr"]
pub static CERR_BUF: SyncBuf<256> = SyncBuf([0u8; 256]);

#[export_name = "_ZSt4cout"]
pub static COUT_BUF: SyncBuf<256> = SyncBuf([0u8; 256]);

#[export_name = "_ZSt3cin"]
pub static CIN_BUF: SyncBuf<256> = SyncBuf([0u8; 256]);

#[export_name = "_ZSt4clog"]
pub static CLOG_BUF: SyncBuf<256> = SyncBuf([0u8; 256]);

#[repr(C)]
pub struct SyncPtrArray<const N: usize>(pub [*const u8; N]);
unsafe impl<const N: usize> Sync for SyncPtrArray<N> {}

// ==========================================================================
// ostream operations — forward to serial
// ==========================================================================

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc"]
pub unsafe extern "C" fn ostream_insert_cstr(os: *mut u8, s: *const u8) -> *mut u8 {
    if !s.is_null() {
        crate::serial_write_cstr(s);
    }
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSolsEi"]
pub unsafe extern "C" fn ostream_insert_int(os: *mut u8, _val: i32) -> *mut u8 {
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSolsEl"]
pub unsafe extern "C" fn ostream_insert_long(os: *mut u8, _val: i64) -> *mut u8 {
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSolsEm"]
pub unsafe extern "C" fn ostream_insert_ulong(os: *mut u8, _val: u64) -> *mut u8 {
    os
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSolsEPFRSoS_E"]
pub unsafe extern "C" fn ostream_insert_manipulator(os: *mut u8, _func: *const u8) -> *mut u8 {
    crate::serial_write(b"\r\n");
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSo3putEc"]
pub unsafe extern "C" fn ostream_put(os: *mut u8, c: u8) -> *mut u8 {
    crate::serial_putchar(c);
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSo5flushEv"]
pub unsafe extern "C" fn ostream_flush(os: *mut u8) -> *mut u8 {
    os
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSo5writeEPKcl"]
pub unsafe extern "C" fn ostream_write(os: *mut u8, s: *const u8, n: i64) -> *mut u8 {
    if !s.is_null() && n > 0 {
        let slice = core::slice::from_raw_parts(s, n as usize);
        crate::serial_write(slice);
    }
    os
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l"]
pub unsafe extern "C" fn ostream_insert_chars(os: *mut u8, s: *const u8, n: i64) -> *mut u8 {
    ostream_write(os, s, n)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZSt4endlIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_"]
pub unsafe extern "C" fn std_endl(os: *mut u8) -> *mut u8 {
    crate::serial_write(b"\r\n");
    os
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSoC1Ev"]
pub unsafe extern "C" fn ostream_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSoC2Ev"]
pub unsafe extern "C" fn ostream_ctor2(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSoD0Ev"]
pub unsafe extern "C" fn ostream_dtor0(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSoD1Ev"]
pub unsafe extern "C" fn ostream_dtor1(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSoD2Ev"]
pub unsafe extern "C" fn ostream_dtor2(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSiC1Ev"]
pub unsafe extern "C" fn istream_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSiC2Ev"]
pub unsafe extern "C" fn istream_ctor2(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSiD0Ev"]
pub unsafe extern "C" fn istream_dtor0(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSiD1Ev"]
pub unsafe extern "C" fn istream_dtor1(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSiD2Ev"]
pub unsafe extern "C" fn istream_dtor2(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZTv0_n24_NSoD0Ev"]
pub unsafe extern "C" fn ostream_vthunk_dtor0(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZTv0_n24_NSoD1Ev"]
pub unsafe extern "C" fn ostream_vthunk_dtor1(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt15basic_streambufIcSt11char_traitsIcEEC1Ev"]
pub unsafe extern "C" fn streambuf_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt15basic_streambufIcSt11char_traitsIcEEC2Ev"]
pub unsafe extern "C" fn streambuf_ctor2(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt15basic_streambufIcSt11char_traitsIcEED0Ev"]
pub unsafe extern "C" fn streambuf_dtor0(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt15basic_streambufIcSt11char_traitsIcEED1Ev"]
pub unsafe extern "C" fn streambuf_dtor1(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt15basic_streambufIcSt11char_traitsIcEED2Ev"]
pub unsafe extern "C" fn streambuf_dtor2(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt9basic_iosIcSt11char_traitsIcEE4initEPSt15basic_streambufIcS1_E"]
pub unsafe extern "C" fn basic_ios_init(_this: *mut u8, _sb: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt8ios_baseC2Ev"]
pub unsafe extern "C" fn ios_base_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt8ios_baseD2Ev"]
pub unsafe extern "C" fn ios_base_dtor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt8ios_base4InitC1Ev"]
pub unsafe extern "C" fn ios_base_init_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt8ios_base4InitD1Ev"]
pub unsafe extern "C" fn ios_base_init_dtor(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt14basic_ifstreamIcSt11char_traitsIcEEC1Ev"]
pub unsafe extern "C" fn ifstream_ctor(_this: *mut u8) {}
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt14basic_ifstreamIcSt11char_traitsIcEEC1EPKcSt13_Ios_Openmode"]
pub unsafe extern "C" fn ifstream_ctor_path(_this: *mut u8, _path: *const u8, _mode: i32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt14basic_ifstreamIcSt11char_traitsIcEED1Ev"]
pub unsafe extern "C" fn ifstream_dtor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt14basic_ofstreamIcSt11char_traitsIcEEC1Ev"]
pub unsafe extern "C" fn ofstream_ctor(_this: *mut u8) {}
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt14basic_ofstreamIcSt11char_traitsIcEEC1EPKcSt13_Ios_Openmode"]
pub unsafe extern "C" fn ofstream_ctor_path(_this: *mut u8, _path: *const u8, _mode: i32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt14basic_ofstreamIcSt11char_traitsIcEED1Ev"]
pub unsafe extern "C" fn ofstream_dtor(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEEC1ESt13_Ios_Openmode"]
pub unsafe extern "C" fn istringstream_ctor(_this: *mut u8, _mode: i32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEED1Ev"]
pub unsafe extern "C" fn istringstream_dtor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEEC1ESt13_Ios_Openmode"]
pub unsafe extern "C" fn ostringstream_ctor(_this: *mut u8, _mode: i32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEED1Ev"]
pub unsafe extern "C" fn ostringstream_dtor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEEC1ESt13_Ios_Openmode"]
pub unsafe extern "C" fn stringstream_ctor(_this: *mut u8, _mode: i32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEED1Ev"]
pub unsafe extern "C" fn stringstream_dtor(_this: *mut u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNKSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEE3strEv"]
pub unsafe extern "C" fn ostringstream_str(ret: *mut CppString, _this: *const u8) {
    cpp_str_init_empty(ret);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEE3strERKNS_12basic_stringIcS2_S3_EE"]
pub unsafe extern "C" fn istringstream_set_str(_this: *mut u8, _s: *const CppString) {}

// ==========================================================================
// locale, ctype<char>, and condition_variable stubs
// ==========================================================================

static mut LOCALE_STATIC_BUF: [u8; 64] = [0u8; 64];

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt6localeC1Ev"]
pub unsafe extern "C" fn locale_ctor(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt6localeD1Ev"]
pub unsafe extern "C" fn locale_dtor(_this: *mut u8) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNSt6locale7classicEv"]
pub unsafe extern "C" fn locale_classic() -> *const u8 {
    (&raw const LOCALE_STATIC_BUF).cast()
}

static mut CTYPE_FACET_BUF: [u8; 256] = [0u8; 256];

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNKSt5ctypeIcE13_M_widen_initEv"]
pub unsafe extern "C" fn ctype_widen_init(_this: *const u8) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZSt9use_facetISt5ctypeIcEERKT_RKSt6locale"]
pub unsafe extern "C" fn use_facet_ctype_char(_locale: *const u8) -> *const u8 {
    (&raw const CTYPE_FACET_BUF).cast()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt18condition_variableC1Ev"]
pub unsafe extern "C" fn condvar_ctor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt18condition_variableD1Ev"]
pub unsafe extern "C" fn condvar_dtor(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt18condition_variable10notify_oneEv"]
pub unsafe extern "C" fn condvar_notify_one(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt18condition_variable10notify_allEv"]
pub unsafe extern "C" fn condvar_notify_all(_this: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZNSt18condition_variable4waitERSt11unique_lockISt5mutexE"]
pub unsafe extern "C" fn condvar_wait(_this: *mut u8, _lock: *mut u8) {}
