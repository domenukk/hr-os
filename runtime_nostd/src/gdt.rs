use core::arch::asm;

#[repr(C, packed)]
pub struct TaskStateSegment {
    reserved_0: u32,
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    reserved_1: u64,
    pub ist1: u64,
    pub ist2: u64,
    pub ist3: u64,
    pub ist4: u64,
    pub ist5: u64,
    pub ist6: u64,
    pub ist7: u64,
    reserved_2: u64,
    reserved_3: u16,
    pub iomap_base: u16,
}

impl Default for TaskStateSegment {
    fn default() -> Self {
        Self::new()
    }
}

/// `iomap_base` set equal to `sizeof(TaskStateSegment)` (`104`, strictly greater than `limit = 103`)
/// so every Ring-3 `in`/`out`/`ins`/`outs` port access immediately raises `#GP(0)`.
pub const TSS_IOMAP_DENY_ALL: u16 = core::mem::size_of::<TaskStateSegment>() as u16;

impl TaskStateSegment {
    pub const fn new() -> Self {
        TaskStateSegment {
            reserved_0: 0,
            rsp0: 0,
            rsp1: 0,
            rsp2: 0,
            reserved_1: 0,
            ist1: 0,
            ist2: 0,
            ist3: 0,
            ist4: 0,
            ist5: 0,
            ist6: 0,
            ist7: 0,
            reserved_2: 0,
            reserved_3: 0,
            iomap_base: TSS_IOMAP_DENY_ALL,
        }
    }
}

#[repr(C, packed)]
struct GdtDescriptor {
    limit: u16,
    base: u64,
}

const GDT_ENTRIES: usize = 7; // Null, KCode, KData, UData, UCode, TssLow, TssHigh

static mut GDT: [u64; GDT_ENTRIES] = [0; GDT_ENTRIES];
#[no_mangle]
pub static mut TSS: TaskStateSegment = TaskStateSegment::new();
pub const GUARD_PAGE_SIZE: usize = 4096;
pub const EMERGENCY_KERNEL_STACK_SIZE: usize = 32768;
pub const DOUBLE_FAULT_STACK_SIZE: usize = 16384;
pub const NMI_STACK_SIZE: usize = 16384;
pub const MACHINE_CHECK_STACK_SIZE: usize = 16384;
pub const IRQ_STACK_SIZE: usize = 32768;
pub const EXCEPTION_STACK_SIZE: usize = 32768;
pub const RING3_BLOB_KERNEL_STACK_SIZE: usize = 32768;
pub const NUM_KERNEL_GUARDED_STACKS: usize = 8;

#[repr(C, align(4096))]
pub struct GuardedStack<const N: usize> {
    pub guard: [u8; GUARD_PAGE_SIZE],
    pub data: [u8; N],
}

impl<const N: usize> GuardedStack<N> {
    pub const fn new() -> Self {
        Self {
            guard: [0; GUARD_PAGE_SIZE],
            data: [0; N],
        }
    }
}

impl<const N: usize> Default for GuardedStack<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub static mut EMERGENCY_KERNEL_STACK: GuardedStack<EMERGENCY_KERNEL_STACK_SIZE> =
    GuardedStack::new();
pub static mut DOUBLE_FAULT_STACK: GuardedStack<DOUBLE_FAULT_STACK_SIZE> = GuardedStack::new();
pub static mut NMI_STACK: GuardedStack<NMI_STACK_SIZE> = GuardedStack::new();
pub static mut MACHINE_CHECK_STACK: GuardedStack<MACHINE_CHECK_STACK_SIZE> = GuardedStack::new();
pub static mut IRQ_STACK: GuardedStack<IRQ_STACK_SIZE> = GuardedStack::new();
pub static mut EXCEPTION_STACK: GuardedStack<EXCEPTION_STACK_SIZE> = GuardedStack::new();
pub static mut RING3_BLOB_KERNEL_STACK: GuardedStack<RING3_BLOB_KERNEL_STACK_SIZE> =
    GuardedStack::new();

const _: () = {
    assert!(core::mem::size_of::<TaskStateSegment>() == 104);
    assert!(TSS_IOMAP_DENY_ALL == 104);
    assert!(core::mem::offset_of!(TaskStateSegment, rsp0) == 0x04);
    assert!(core::mem::offset_of!(TaskStateSegment, ist1) == 0x24);
    assert!(core::mem::offset_of!(TaskStateSegment, ist2) == 0x2C);
    assert!(core::mem::offset_of!(TaskStateSegment, ist3) == 0x34);
    assert!(core::mem::offset_of!(TaskStateSegment, ist4) == 0x3C);
    assert!(core::mem::offset_of!(TaskStateSegment, ist5) == 0x44);
    assert!(core::mem::offset_of!(TaskStateSegment, iomap_base) == 0x66);
    assert!(core::mem::align_of::<GuardedStack<EXCEPTION_STACK_SIZE>>() == 4096);
    assert!(core::mem::offset_of!(GuardedStack<EXCEPTION_STACK_SIZE>, guard) == 0);
    assert!(core::mem::offset_of!(GuardedStack<EXCEPTION_STACK_SIZE>, data) == 4096);
};

/// Returns the 4 KiB-aligned `.guard` page base addresses of all static kernel/IST/Ring-3 stacks.
#[inline]
pub fn kernel_stack_guard_pages() -> [u64; NUM_KERNEL_GUARDED_STACKS] {
    unsafe {
        [
            (&raw const EMERGENCY_KERNEL_STACK.guard) as *const u8 as u64,
            (&raw const DOUBLE_FAULT_STACK.guard) as *const u8 as u64,
            (&raw const IRQ_STACK.guard) as *const u8 as u64,
            (&raw const EXCEPTION_STACK.guard) as *const u8 as u64,
            (&raw const crate::interrupts::RING0_RECOVERY_STACK.guard) as *const u8 as u64,
            (&raw const NMI_STACK.guard) as *const u8 as u64,
            (&raw const MACHINE_CHECK_STACK.guard) as *const u8 as u64,
            (&raw const RING3_BLOB_KERNEL_STACK.guard) as *const u8 as u64,
        ]
    }
}

/// Returns `(guard_start, stack_end_excl)` for every static kernel/IST/Ring-3 `GuardedStack`.
#[inline]
pub fn kernel_guarded_stack_spans() -> [(u64, u64); NUM_KERNEL_GUARDED_STACKS] {
    let e = (&raw const EMERGENCY_KERNEL_STACK) as *const u8 as u64;
    let d = (&raw const DOUBLE_FAULT_STACK) as *const u8 as u64;
    let i = (&raw const IRQ_STACK) as *const u8 as u64;
    let x = (&raw const EXCEPTION_STACK) as *const u8 as u64;
    let r = (&raw const crate::interrupts::RING0_RECOVERY_STACK) as *const u8 as u64;
    let n = (&raw const NMI_STACK) as *const u8 as u64;
    let m = (&raw const MACHINE_CHECK_STACK) as *const u8 as u64;
    let b = (&raw const RING3_BLOB_KERNEL_STACK) as *const u8 as u64;
    [
        (
            e,
            e + (GUARD_PAGE_SIZE + EMERGENCY_KERNEL_STACK_SIZE) as u64,
        ),
        (d, d + (GUARD_PAGE_SIZE + DOUBLE_FAULT_STACK_SIZE) as u64),
        (i, i + (GUARD_PAGE_SIZE + IRQ_STACK_SIZE) as u64),
        (x, x + (GUARD_PAGE_SIZE + EXCEPTION_STACK_SIZE) as u64),
        (
            r,
            r + (GUARD_PAGE_SIZE + crate::interrupts::RING0_RECOVERY_STACK_SIZE) as u64,
        ),
        (n, n + (GUARD_PAGE_SIZE + NMI_STACK_SIZE) as u64),
        (m, m + (GUARD_PAGE_SIZE + MACHINE_CHECK_STACK_SIZE) as u64),
        (
            b,
            b + (GUARD_PAGE_SIZE + RING3_BLOB_KERNEL_STACK_SIZE) as u64,
        ),
    ]
}

/// Returns the 16-byte-aligned top of `EMERGENCY_KERNEL_STACK.data`.
#[inline]
pub fn emergency_kernel_stack_top() -> u64 {
    unsafe {
        (&raw const EMERGENCY_KERNEL_STACK.data) as *const u8 as u64
            + EMERGENCY_KERNEL_STACK_SIZE as u64
    }
}

/// Returns the 16-byte-aligned top of the 32 KiB guard-protected `RING3_BLOB_KERNEL_STACK.data`.
#[inline]
pub fn ring3_blob_kernel_stack_top() -> u64 {
    unsafe {
        (&raw const RING3_BLOB_KERNEL_STACK.data) as *const u8 as u64
            + RING3_BLOB_KERNEL_STACK_SIZE as u64
    }
}

/// Configures TSS `RSP0`, dedicated `IST1` (`#DF`), `IST2` (IRQs), `IST3` (synchronous traps),
/// `IST4` (`NMI`), `IST5` (`#MC`), and locks `iomap_base = sizeof(TaskStateSegment)` (`104`).
///
/// # Safety
/// Must be called during single-CPU boot initialization or serialized tests.
pub(crate) unsafe fn configure_tss_stacks() {
    let rsp0 = emergency_kernel_stack_top();
    TSS.rsp0 = rsp0;
    TSS.ist1 =
        (&raw const DOUBLE_FAULT_STACK.data) as *const u8 as u64 + DOUBLE_FAULT_STACK_SIZE as u64;
    TSS.ist2 = (&raw const IRQ_STACK.data) as *const u8 as u64 + IRQ_STACK_SIZE as u64;
    TSS.ist3 = (&raw const EXCEPTION_STACK.data) as *const u8 as u64 + EXCEPTION_STACK_SIZE as u64;
    TSS.ist4 = (&raw const NMI_STACK.data) as *const u8 as u64 + NMI_STACK_SIZE as u64;
    TSS.ist5 =
        (&raw const MACHINE_CHECK_STACK.data) as *const u8 as u64 + MACHINE_CHECK_STACK_SIZE as u64;
    TSS.iomap_base = TSS_IOMAP_DENY_ALL;
    crate::cpu_local::sync_cpu_local_rsp0(rsp0);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
pub unsafe fn init_gdt() {
    configure_tss_stacks();

    // 1. Setup GDT entries
    GDT[0] = 0x0000000000000000; // Null descriptor
    GDT[1] = 0x00209A0000000000; // Kernel Code (0x08)
    GDT[2] = 0x0000920000000000; // Kernel Data (0x10)
    GDT[3] = 0x0000F20000000000; // User Data   (0x18)
    GDT[4] = 0x0020FA0000000000; // User Code   (0x20)

    // 2. Setup TSS Descriptor
    let tss_addr = core::ptr::addr_of!(TSS) as u64;
    let tss_limit = (core::mem::size_of::<TaskStateSegment>() - 1) as u64;

    // Low part of TSS descriptor
    let mut tss_low = 0u64;
    tss_low |= tss_limit & 0xFFFF; // Limit 0:15
    tss_low |= (tss_addr & 0xFFFF) << 16; // Base 0:15
    tss_low |= ((tss_addr >> 16) & 0xFF) << 32; // Base 16:23
    tss_low |= 0x89u64 << 40; // Access byte: Present, Type=TSS (available)
    tss_low |= ((tss_limit >> 16) & 0xF) << 48; // Limit 16:19
    tss_low |= ((tss_addr >> 24) & 0xFF) << 56; // Base 24:31

    // High part of TSS descriptor
    let mut tss_high = 0u64;
    tss_high |= (tss_addr >> 32) & 0xFFFFFFFF; // Base 32:63

    GDT[5] = tss_low;
    GDT[6] = tss_high;

    // 3. Load GDT
    let gdt_desc = GdtDescriptor {
        limit: (core::mem::size_of::<[u64; GDT_ENTRIES]>() - 1) as u16,
        base: core::ptr::addr_of!(GDT) as *const u64 as u64,
    };

    asm!(
        "lgdt [{}]",
        in(reg) &gdt_desc,
        options(nostack, preserves_flags)
    );

    // 4. Reload segment registers
    asm!(
        "push 0x08", // Kernel Code Selector
        "lea rax, [2f]",
        "push rax",
        "retfq",
        "2:",
        "mov ax, 0x10", // Kernel Data Selector
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        out("rax") _,
        options(nostack)
    );

    // 5. Load TR
    asm!(
        "ltr ax",
        in("ax") 0x28u16, // TSS Selector (0x28 = 5 * 8)
        options(nostack, preserves_flags)
    );
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
pub unsafe fn set_tss_rsp0(rsp: u64) {
    let cpu_idx = crate::cpu_local::current_cpu_id();
    if cpu_idx == 0 {
        TSS.rsp0 = rsp;
    } else {
        crate::interrupts::set_ap_tss_rsp0(cpu_idx, rsp);
    }
    crate::cpu_local::sync_cpu_local_rsp0(rsp);
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
pub unsafe fn get_tss_rsp0() -> u64 {
    let cpu_idx = crate::cpu_local::current_cpu_id();
    if cpu_idx == 0 {
        core::ptr::read_unaligned(&raw const TSS.rsp0)
    } else {
        crate::interrupts::get_ap_tss_rsp0(cpu_idx)
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
pub unsafe fn set_tss_ist1(ist: u64) {
    let cpu_idx = crate::cpu_local::current_cpu_id();
    if cpu_idx == 0 {
        TSS.ist1 = ist;
    } else {
        crate::interrupts::set_ap_tss_ist1(cpu_idx, ist);
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_get_tss_rsp0() -> i64 {
    get_tss_rsp0() as i64
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_set_tss_ist1(ist: i64) {
    set_tss_ist1(ist as u64);
}

/// # Safety
/// Caller must execute at the required hardware privilege level with valid port, MSR, or physical/MMIO addresses.
#[no_mangle]
pub unsafe extern "C" fn hr_gdt_init() {
    init_gdt();
    #[cfg(all(target_os = "none", not(test), target_arch = "x86_64"))]
    {
        crate::cpu_local::refresh_x86_security_caches();
        let pml4 = crate::paging::hr_get_active_pml4();
        if pml4 != 0 {
            crate::paging::hr_paging_init(pml4);
            let rc = crate::paging::hr_enforce_boot_wx(pml4);
            if rc != 0 {
                crate::interrupts::serial_print_str(b"[PAGING] hr_enforce_boot_wx failed\r\n");
            }
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_set_tss_rsp0(rsp: i64) {
    set_tss_rsp0(rsp as u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sec_b1_tss_iomap_base_104_locks_ring3_port_io() {
        let fresh = TaskStateSegment::new();
        let fresh_iomap = unsafe { core::ptr::read_unaligned(&raw const fresh.iomap_base) };
        assert_eq!(fresh_iomap, 104);
        assert_eq!(fresh_iomap, core::mem::size_of::<TaskStateSegment>() as u16);

        let static_iomap = unsafe { core::ptr::read_unaligned(&raw const TSS.iomap_base) };
        assert_eq!(static_iomap, 104);

        let sec_flags = crate::cpu_local::hr_cpu_security_flags();
        assert_ne!(
            sec_flags & libhr_common::kernel_layout::CPU_SEC_IOPB_LOCKED,
            0
        );

        unsafe {
            configure_tss_stacks();
            let ist4 = core::ptr::read_unaligned(&raw const TSS.ist4);
            let ist5 = core::ptr::read_unaligned(&raw const TSS.ist5);
            assert_eq!(ist4 & 0xF, 0);
            assert_eq!(ist5 & 0xF, 0);
            assert_ne!(ist4, ist5);
        }
    }
}
