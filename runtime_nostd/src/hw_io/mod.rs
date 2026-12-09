//! Hardware I/O, ACPI/LAPIC, MSRs, Serial, Atomic, and Low-Level Memory Access.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;

// ─── 64-Bit Memory Access ───────────────────────────────────────────────────

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_write_u64(addr: i64, val: i64) {
    if addr == 0 {
        return;
    }
    let ptr = translate_addr(addr) as *mut u64;
    core::ptr::write_volatile(ptr, val as u64);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_read_u64(addr: i64) -> i64 {
    if addr == 0 {
        return 0;
    }
    let ptr = translate_addr(addr) as *const u64;
    core::ptr::read_volatile(ptr) as i64
}

/// Read the current CR3 register (page table base).
///
/// # Safety
/// Caller must execute at the required hardware privilege level with valid port, MSR, or physical/MMIO addresses.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_read_cr3() -> i64 {
    let cr3: u64;
    asm!("mov {}, cr3", out(reg) cr3, options(nostack, preserves_flags));
    cr3 as i64
}

/// # Safety
/// Must be called at EL1 supervisor privilege to read `TTBR0_EL1`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_read_cr3() -> i64 {
    let ttbr0: u64;
    asm!(
        "mrs {}, ttbr0_el1",
        out(reg) ttbr0,
        options(nomem, nostack, preserves_flags)
    );
    ttbr0 as i64
}

// ─── SMP / ACPI / LAPIC Functions ───────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn acpi_checksum_ok(ptr: *const u8, len: usize) -> bool {
    let mut sum: u8 = 0;
    for i in 0..len {
        sum = sum.wrapping_add(core::ptr::read_volatile(ptr.add(i)));
    }
    sum == 0
}

#[cfg(target_arch = "x86_64")]
unsafe fn scan_rsdp_range(start: usize, end: usize) -> i64 {
    const RSDP_SIG: [u8; 8] = *b"RSD PTR ";
    let mut addr = start;
    while addr + 20 <= end {
        let ptr = addr as *const u8;
        let mut found = true;
        for (i, &expected_b) in RSDP_SIG.iter().enumerate() {
            if core::ptr::read_volatile(ptr.add(i)) != expected_b {
                found = false;
                break;
            }
        }
        if found && acpi_checksum_ok(ptr, 20) {
            return addr as i64;
        }
        addr += 16;
    }
    0
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_acpi_find_rsdp() -> i64 {
    // 1. Scan main BIOS ROM area [0xE0000..0x100000) on 16-byte boundaries (never touch unmapped page 0!).
    let bios_found = scan_rsdp_range(0xE0000, 0x100000);
    if bios_found != 0 {
        return bios_found;
    }
    // 2. Fallback: scan standard 1 KiB EBDA window [0x9FC00..0xA0000) at top of 640 KiB RAM.
    scan_rsdp_range(0x9FC00, 0xA0000)
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_acpi_find_rsdp() -> i64 {
    0
}

#[cfg(target_arch = "x86_64")]
const MAX_MADT_CPUS: usize = 16;

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn parse_madt_entries(
    madt: *const u8,
    madt_len: usize,
    table_base: usize,
    count_addr: usize,
    entry_size: usize,
) -> i64 {
    if madt.is_null() || table_base == 0 || count_addr == 0 || entry_size < 16 {
        return 0;
    }
    let mut offset: usize = 44;
    let mut cpu_count: usize = 0;

    while offset.checked_add(2).is_some_and(|hdr| hdr <= madt_len) {
        let entry_type = *madt.add(offset);
        let entry_len = *madt.add(offset + 1) as usize;
        let Some(next_offset) = offset.checked_add(entry_len) else {
            break;
        };
        if entry_len < 2 || next_offset > madt_len {
            break;
        }

        if entry_type == 0 && entry_len >= 8 && cpu_count < MAX_MADT_CPUS {
            let apic_id = *madt.add(offset + 3) as u32;
            let flags = core::ptr::read_unaligned(madt.add(offset + 4) as *const u32);
            if (flags & 0x3) != 0 {
                let is_bsp = u32::from(cpu_count == 0);
                let base = (table_base + cpu_count * entry_size) as *mut u32;
                core::ptr::write_volatile(base, cpu_count as u32);
                core::ptr::write_volatile(base.add(1), apic_id);
                core::ptr::write_volatile(base.add(2), is_bsp);
                core::ptr::write_volatile(base.add(3), is_bsp);
                cpu_count += 1;
            }
        }

        offset = next_offset;
    }

    let count_ptr = count_addr as *mut u32;
    core::ptr::write_volatile(count_ptr, cpu_count as u32);
    cpu_count as i64
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_acpi_parse_madt(
    rsdp: i64,
    table_base: i64,
    count_addr: i64,
    entry_size: i64,
) -> i64 {
    if rsdp == 0 || table_base == 0 || count_addr == 0 || entry_size < 16 {
        return 0;
    }
    let rsdp_ptr = rsdp as usize as *const u8;
    let revision = *rsdp_ptr.add(15);

    let (rsdt_addr, ptr_size) = if revision >= 2 {
        let xsdt_raw = core::ptr::read_unaligned(rsdp_ptr.add(24) as *const u64);
        if xsdt_raw >= 0x1000 && xsdt_raw < 0x1_0000_0000 {
            (xsdt_raw as usize, 8usize)
        } else {
            let rsdt_raw = core::ptr::read_unaligned(rsdp_ptr.add(16) as *const u32) as usize;
            (rsdt_raw, 4usize)
        }
    } else {
        let rsdt_raw = core::ptr::read_unaligned(rsdp_ptr.add(16) as *const u32) as usize;
        (rsdt_raw, 4usize)
    };

    if rsdt_addr < 0x1000 || rsdt_addr >= 0x1_0000_0000 {
        return 0;
    }

    let rsdt = rsdt_addr as *const u8;
    let rsdt_len = core::ptr::read_unaligned(rsdt.add(4) as *const u32) as usize;
    let header_size: usize = 36;

    if rsdt_len <= header_size || rsdt_len > 65_536 {
        return 0;
    }

    let num_entries = (rsdt_len - header_size) / ptr_size;
    let mut madt_addr: usize = 0;

    for i in 0..num_entries {
        let entry_ptr = rsdt.add(header_size + i * ptr_size);
        let table_addr_u64 = if ptr_size == 8 {
            core::ptr::read_unaligned(entry_ptr as *const u64)
        } else {
            u64::from(core::ptr::read_unaligned(entry_ptr as *const u32))
        };
        if table_addr_u64 < 0x1000 || table_addr_u64 >= 0x1_0000_0000 {
            continue;
        }
        let table_addr = table_addr_u64 as usize;
        let sig = table_addr as *const u8;
        if *sig == b'A' && *sig.add(1) == b'P' && *sig.add(2) == b'I' && *sig.add(3) == b'C' {
            madt_addr = table_addr;
            break;
        }
    }

    if madt_addr == 0 {
        return 0;
    }

    let madt = madt_addr as *const u8;
    let madt_len = core::ptr::read_unaligned(madt.add(4) as *const u32) as usize;
    if !(44..=65_536).contains(&madt_len) {
        return 0;
    }
    parse_madt_entries(
        madt,
        madt_len,
        table_base as usize,
        count_addr as usize,
        entry_size as usize,
    )
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_acpi_parse_madt(
    _rsdp: i64,
    _table_base: i64,
    _count_addr: i64,
    _entry_size: i64,
) -> i64 {
    0
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_enable() {
    const LAPIC_SVR: usize = 0xFEE0_00F0;
    let svr = core::ptr::read_volatile(LAPIC_SVR as *const u32);
    core::ptr::write_volatile(LAPIC_SVR as *mut u32, svr | (1 << 8) | 0xFF);
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_enable() {}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_read_id() -> i64 {
    const LAPIC_ID: usize = 0xFEE0_0020;
    let val = core::ptr::read_volatile(LAPIC_ID as *const u32);
    ((val >> 24) & 0xFF) as i64
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_read_id() -> i64 {
    0
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_send_init(target_apic_id: i64) {
    const ICR_HIGH: usize = 0xFEE0_0310;
    const ICR_LOW: usize = 0xFEE0_0300;
    core::ptr::write_volatile(ICR_HIGH as *mut u32, (target_apic_id as u32) << 24);
    core::ptr::write_volatile(ICR_LOW as *mut u32, 0x0000_4500);
    while core::ptr::read_volatile(ICR_LOW as *const u32) & (1 << 12) != 0 {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_send_init(_target_apic_id: i64) {}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_send_sipi(target_apic_id: i64, vector: i64) {
    const ICR_HIGH: usize = 0xFEE0_0310;
    const ICR_LOW: usize = 0xFEE0_0300;
    core::ptr::write_volatile(ICR_HIGH as *mut u32, (target_apic_id as u32) << 24);
    core::ptr::write_volatile(ICR_LOW as *mut u32, 0x0000_4600 | (vector as u32 & 0xFF));
    while core::ptr::read_volatile(ICR_LOW as *const u32) & (1 << 12) != 0 {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_lapic_send_sipi(_target_apic_id: i64, _vector: i64) {}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
core::arch::global_asm!(
    ".weak ap_trampoline_start",
    ".weak ap_trampoline_data",
    ".weak ap_trampoline_end",
);

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
extern "C" {
    #[linkage = "weak"]
    static ap_trampoline_start: *const u8;
    #[linkage = "weak"]
    static ap_trampoline_data: *const u8;
    #[linkage = "weak"]
    static ap_trampoline_end: *const u8;
}

/// Returns the linked address of `ap_trampoline_start` in `boot/boot.s` (`0` if unlinked).
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_trampoline_addr() -> i64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        core::ptr::read_volatile(&raw const ap_trampoline_start) as usize as i64
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

/// Returns the exact byte size `ap_trampoline_end - ap_trampoline_start` (`< 512` bytes).
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_trampoline_size() -> i64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let start = core::ptr::read_volatile(&raw const ap_trampoline_start) as usize;
        let end = core::ptr::read_volatile(&raw const ap_trampoline_end) as usize;
        if start != 0 && end > start {
            (end - start) as i64
        } else {
            0
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

/// Returns the byte offset `ap_trampoline_data - ap_trampoline_start` within the `0x8000` page.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_trampoline_data_offset() -> i64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let start = core::ptr::read_volatile(&raw const ap_trampoline_start) as usize;
        let data = core::ptr::read_volatile(&raw const ap_trampoline_data) as usize;
        if start != 0 && data >= start {
            (data - start) as i64
        } else {
            0
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

/// Returns the 64-bit Rust entry address (`hr_ap_rust_entry`) jumped to by the AP SIPI trampoline.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_entry_addr() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        crate::interrupts::hr_ap_rust_entry as *const () as usize as i64
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Toggles strict `W^X` protection on the `0x8000` AP SIPI trampoline page between `RW-` (`0`,
/// for copying/patching `ap_trampoline_data`) and `R-X` (`1`, while AP executes long-mode entry).
///
/// # Safety
/// Must be called in supervisor mode after `hr_enforce_boot_wx`.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_trampoline_set_exec(_executable: i64) -> i64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        i64::from(crate::paging::hr_set_page_wx(
            0,
            0x8000,
            4096,
            _executable != 0,
        ))
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(test))))]
    {
        0
    }
}

/// Discovers and boots secondary AArch64 PEs via PSCI `CPU_ON` (`0xC400_0003` `hvc #0`).
/// Returns the total number of online CPUs (including BSP) on `aarch64`, or `0` on `x86_64`.
///
/// # Safety
/// Must be invoked once at EL1 during `smp_init`.
#[no_mangle]
pub unsafe extern "C" fn hr_aarch64_smp_boot_aps() -> i64 {
    #[cfg(target_arch = "aarch64")]
    {
        crate::interrupts_aarch64::aarch64_smp_boot_aps()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_cpu_pause() {
    asm!("pause", options(nomem, nostack, preserves_flags));
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_cpu_pause() {
    crate::virtio_vsock::poll_and_tick_desktop();
    asm!("yield", options(nomem, nostack, preserves_flags));
}

// ─── Segment Registers & MSRs ───────────────────────────────────────────────

const LEGACY_GS_ENTRY_MAX_OFF: i64 = 56;
const LEGACY_GS_PID_OFF: i64 = 16;

/// # Safety
/// `base` must be a valid canonical supervisor per-CPU table address (`>= 0x1000`).
/// Hardware `IA32_GS_BASE` remains anchored on `CPU_LOCALS[cpu]` to protect `swapgs`.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_set_gs_base(base: i64) {
    if crate::cpu_local::is_ring3_depth_active() {
        return;
    }
    if !crate::cpu_local::bind_legacy_gs_table_base(base as u64) {
        for &b in b"[HW_IO] WARN: invalid legacy GS table base rejected\r\n" {
            serial_putchar(b);
        }
    }
}

/// # Safety
/// `base` must be a valid supervisor per-CPU table address (`>= 0x1000`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_set_gs_base(base: i64) {
    if base < 0x1000 || crate::cpu_local::is_ring3_depth_active() {
        return;
    }
    let resolved = translate_addr(base) as u64;
    let local = crate::cpu_local::current_cpu_local_ptr();
    core::ptr::write_volatile(&raw mut (*local).legacy_gs_table_base, resolved);
}

/// # Safety
/// Sets canonical `IA32_FS_BASE` in Ring 0, or updates validated lower-canonical
/// `CpuLocal.user_fs_base` when invoked during a Ring-3 syscall (`ARCH_SET_FS`).
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_set_fs_base(base: i64) {
    if crate::cpu_local::is_ring3_depth_active() {
        if crate::cpu_local::hr_set_user_fs_base(base) < 0 {
            for &b in b"[HW_IO] WARN: invalid Ring-3 FS base rejected\r\n" {
                serial_putchar(b);
            }
        }
        return;
    }
    let val = base as u64;
    if !crate::paging::is_canonical_addr_pub(val) {
        return;
    }
    crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, val);
    let local = crate::cpu_local::current_cpu_local_ptr();
    core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, val);
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_set_fs_base(base: i64) {
    let uval = base as u64;
    if uval >= crate::paging::CANONICAL_LOWER_HALF_LIMIT {
        return;
    }
    if crate::cpu_local::hr_set_user_fs_base(base) < 0 {
        return;
    }
    asm!("msr tpidr_el0, {}", in(reg) uval, options(nomem, nostack, preserves_flags));
}

/// # Safety
/// Returns `CpuLocal.user_fs_base` while servicing a Ring-3 syscall (so `ARCH_GET_FS` never
/// leaks kernel `FS_BASE`), or reads hardware `IA32_FS_BASE` in Ring-0 kernel context.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_fs_base() -> i64 {
    if crate::cpu_local::is_ring3_depth_active() {
        return crate::cpu_local::hr_get_user_fs_base();
    }
    crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_FS_BASE) as i64
}

/// # Safety
/// Returns saved `user_fs_base` while servicing an EL0 syscall, or reads `TPIDR_EL0` at EL1.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_fs_base() -> i64 {
    if crate::cpu_local::is_ring3_depth_active() {
        return crate::cpu_local::hr_get_user_fs_base();
    }
    let tpidr: u64;
    asm!("mrs {}, tpidr_el0", out(reg) tpidr, options(nomem, nostack, preserves_flags));
    tpidr as i64
}

/// # Safety
/// Returns `0` in Ring-3 syscall context (never leaking supervisor GS), or the bound per-CPU
/// table base in Ring 0.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_gs_base() -> i64 {
    if crate::cpu_local::is_ring3_depth_active() {
        return 0;
    }
    let local = crate::cpu_local::current_cpu_local_ptr();
    let legacy = core::ptr::read_volatile(&raw const (*local).legacy_gs_table_base);
    if legacy != 0 {
        return legacy as i64;
    }
    #[cfg(all(target_os = "none", not(test)))]
    {
        crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_GS_BASE) as i64
    }
    #[cfg(not(all(target_os = "none", not(test))))]
    {
        0
    }
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_gs_base() -> i64 {
    if crate::cpu_local::is_ring3_depth_active() {
        return 0;
    }
    let local = crate::cpu_local::current_cpu_local_ptr();
    core::ptr::read_volatile(&raw const (*local).legacy_gs_table_base) as i64
}

/// # Safety
/// Reads a 64-bit per-CPU field at `offset` (`0..=56`, 8-byte aligned). At `offset == 16`,
/// falls back to `CpuLocal.current_pid` when `MEM_CPU_LOCAL_TABLE` has not yet been bound.
#[no_mangle]
pub unsafe extern "C" fn hr_read_gs_offset_u64(offset: i64) -> i64 {
    if !(0..=LEGACY_GS_ENTRY_MAX_OFF).contains(&offset) || (offset & 7) != 0 {
        return 0;
    }
    let local = crate::cpu_local::current_cpu_local_ptr();
    let base = core::ptr::read_volatile(&raw const (*local).legacy_gs_table_base);
    if base < 0x1000 {
        if offset == LEGACY_GS_PID_OFF {
            return core::ptr::read_volatile(&raw const (*local).current_pid);
        }
        return 0;
    }
    let val = core::ptr::read_volatile((base as usize + offset as usize) as *const i64);
    if offset == LEGACY_GS_PID_OFF && val == 0 {
        let local_pid = core::ptr::read_volatile(&raw const (*local).current_pid);
        if local_pid != 0 {
            return local_pid;
        }
    }
    val
}

/// # Safety
/// Writes a 64-bit per-CPU field at `offset` (`0..=56`, 8-byte aligned) when a valid per-CPU
/// table base is bound, keeping `CpuLocal.current_pid` synchronized on `offset == 16`.
#[no_mangle]
pub unsafe extern "C" fn hr_write_gs_offset_u64(offset: i64, val: i64) {
    if !(0..=LEGACY_GS_ENTRY_MAX_OFF).contains(&offset) || (offset & 7) != 0 {
        return;
    }
    let local = crate::cpu_local::current_cpu_local_ptr();
    let base = core::ptr::read_volatile(&raw const (*local).legacy_gs_table_base);
    if base < 0x1000 {
        return;
    }
    core::ptr::write_volatile((base as usize + offset as usize) as *mut i64, val);
    if offset == LEGACY_GS_PID_OFF {
        core::ptr::write_volatile(&raw mut (*local).current_pid, val);
    }
}

// ─── Bare-Metal Memory Access ───────────────────────────────────────────────

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn translate_addr(addr: i64) -> usize {
    const QEMU_VIRT_RAM_BASE: usize = 0x4000_0000;
    const MMIO_THRESHOLD: usize = 0x0800_0000;
    const QEMU_VIRT_MMIO_DISK_START: usize = 0x4800_0000;
    const QEMU_VIRT_MMIO_DISK_END: usize = 0x4C00_0000;
    const AVF_MMIO_DISK_BASE: usize = 0xC000_0000;
    let a = addr as usize;
    if crate::virtio_vsock::is_avf_platform() {
        if a < MMIO_THRESHOLD {
            a + crate::virtio_vsock::AVF_RAM_BASE
        } else if (QEMU_VIRT_MMIO_DISK_START..QEMU_VIRT_MMIO_DISK_END).contains(&a) {
            AVF_MMIO_DISK_BASE + (a - QEMU_VIRT_MMIO_DISK_START)
        } else {
            a
        }
    } else if a < MMIO_THRESHOLD {
        a + QEMU_VIRT_RAM_BASE
    } else {
        a
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn translate_addr(addr: i64) -> usize {
    addr as usize
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_write_u8(addr: i64, val: i64) {
    if addr == 0 {
        return;
    }
    let ptr = translate_addr(addr) as *mut u8;
    core::ptr::write_volatile(ptr, val as u8);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_read_u8(addr: i64) -> i64 {
    if addr == 0 {
        return 0;
    }
    let ptr = translate_addr(addr) as *const u8;
    core::ptr::read_volatile(ptr) as i64
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_write_u16(addr: i64, val: i64) {
    if addr == 0 {
        return;
    }
    let ptr = translate_addr(addr) as *mut u16;
    core::ptr::write_volatile(ptr, val as u16);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_read_u16(addr: i64) -> i64 {
    if addr == 0 {
        return 0;
    }
    let ptr = translate_addr(addr) as *const u16;
    core::ptr::read_volatile(ptr) as i64
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_write_u32(addr: i64, val: i64) {
    if addr == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    if crate::virtio_vsock::is_avf_platform() && (addr as usize) == PL011_UARTDR_ADDR {
        write_serial(val as u8);
        return;
    }
    let ptr = translate_addr(addr) as *mut u32;
    core::ptr::write_volatile(ptr, val as u32);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_memory_read_u32(addr: i64) -> i64 {
    if addr == 0 {
        return 0;
    }
    #[cfg(target_arch = "aarch64")]
    if crate::virtio_vsock::is_avf_platform() {
        let uaddr = addr as usize;
        if uaddr == PL011_UARTFR_ADDR {
            return if crate::virtio_vsock::has_console_rx() {
                0
            } else {
                i64::from(PL011_FR_RXFE)
            };
        }
        if uaddr == PL011_UARTDR_ADDR {
            return match crate::virtio_vsock::pop_console_rx_byte() {
                Some(b) => i64::from(b),
                None => 0,
            };
        }
    }
    let ptr = translate_addr(addr) as *const u32;
    core::ptr::read_volatile(ptr) as i64
}

// ─── Atomic Memory Operations ───────────────────────────────────────────────

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_atomic_cas(addr: i64, expected: i64, desired: i64) -> i64 {
    if addr == 0 || (addr & 3) != 0 {
        return -1;
    }
    let resolved = translate_addr(addr);
    if resolved == 0 || (resolved & 3) != 0 {
        return -1;
    }
    let ptr = resolved as *const core::sync::atomic::AtomicU32;
    match (*ptr).compare_exchange(
        expected as u32,
        desired as u32,
        core::sync::atomic::Ordering::SeqCst,
        core::sync::atomic::Ordering::SeqCst,
    ) {
        Ok(prev) => prev as i64,
        Err(prev) => prev as i64,
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_atomic_add(addr: i64, val: i64) -> i64 {
    if addr == 0 || (addr & 3) != 0 {
        return 0;
    }
    let resolved = translate_addr(addr);
    if resolved == 0 || (resolved & 3) != 0 {
        return 0;
    }
    let ptr = resolved as *const core::sync::atomic::AtomicU32;
    (*ptr).fetch_add(val as u32, core::sync::atomic::Ordering::SeqCst) as i64
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_atomic_load(addr: i64) -> i64 {
    if addr == 0 || (addr & 3) != 0 {
        return 0;
    }
    let resolved = translate_addr(addr);
    if resolved == 0 || (resolved & 3) != 0 {
        return 0;
    }
    let ptr = resolved as *const core::sync::atomic::AtomicU32;
    (*ptr).load(core::sync::atomic::Ordering::SeqCst) as i64
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_atomic_store(addr: i64, val: i64) {
    if addr == 0 || (addr & 3) != 0 {
        return;
    }
    let resolved = translate_addr(addr);
    if resolved == 0 || (resolved & 3) != 0 {
        return;
    }
    let ptr = resolved as *const core::sync::atomic::AtomicU32;
    (*ptr).store(val as u32, core::sync::atomic::Ordering::SeqCst);
}

// ─── Math & Arch Identification ─────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn hr_math_pow_int(base: i64, exp: i64) -> i64 {
    if exp < 0 {
        return 0;
    }
    let mut result: i64 = 1;
    let mut b = base;
    let mut e = exp as u64;
    while e > 0 {
        if e & 1 == 1 {
            result = result.wrapping_mul(b);
        }
        b = b.wrapping_mul(b);
        e >>= 1;
    }
    result
}

#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub extern "C" fn hr_arch_id() -> i64 {
    1
}

#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn hr_arch_id() -> i64 {
    2
}

// ─── I/O Port Access ────────────────────────────────────────────────────────

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u8(port: i64, val: i64) {
    let p = port as u16;
    let v = val as u8;
    asm!(
        "out dx, al",
        in("dx") p,
        in("al") v,
        options(nomem, nostack, preserves_flags)
    );
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u8(port: i64) -> i64 {
    let p = port as u16;
    let result: u8;
    asm!(
        "in al, dx",
        in("dx") p,
        out("al") result,
        options(nomem, nostack, preserves_flags)
    );
    result as i64
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u8(_port: i64, _val: i64) {}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u8(_port: i64) -> i64 {
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u16(port: i64, val: i64) {
    let p = port as u16;
    let v = val as u16;
    asm!(
        "out dx, ax",
        in("dx") p,
        in("ax") v,
        options(nomem, nostack, preserves_flags)
    );
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u16(port: i64) -> i64 {
    let p = port as u16;
    let result: u16;
    asm!(
        "in ax, dx",
        in("dx") p,
        out("ax") result,
        options(nomem, nostack, preserves_flags)
    );
    result as i64
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u16(_port: i64, _val: i64) {}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u16(_port: i64) -> i64 {
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u32(port: i64, val: i64) {
    let p = port as u16;
    let v = val as u32;
    asm!(
        "out dx, eax",
        in("dx") p,
        in("eax") v,
        options(nomem, nostack, preserves_flags)
    );
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u32(port: i64) -> i64 {
    let p = port as u16;
    let result: u32;
    asm!(
        "in eax, dx",
        in("dx") p,
        out("eax") result,
        options(nomem, nostack, preserves_flags)
    );
    result as i64
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_write_u32(_port: i64, _val: i64) {}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_io_read_u32(_port: i64) -> i64 {
    0
}

#[cfg(all(target_arch = "x86_64", not(test)))]
pub(crate) fn read_port_u8(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", out("al") val, in("dx") port, options(nostack, preserves_flags));
    }
    val
}

#[cfg(all(target_arch = "x86_64", not(test)))]
pub(crate) fn write_port_u8(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("al") val, in("dx") port, options(nostack, preserves_flags));
    }
}

pub(crate) mod serial_and_arch;
pub use serial_and_arch::*;
pub(crate) use serial_and_arch::{halt_loop, print_num_serial, serial_putchar};
#[cfg(target_arch = "aarch64")]
pub(crate) use serial_and_arch::{
    write_serial, PL011_FR_RXFE, PL011_UARTDR_ADDR, PL011_UARTFR_ADDR,
};

#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;

    use super::*;

    #[test]
    fn test_gs_offset_accessors_safe_when_gs_base_uninitialized() {
        unsafe {
            assert_eq!(hr_read_gs_offset_u64(0), 0);
            assert_eq!(hr_read_gs_offset_u64(16), 0);
            hr_write_gs_offset_u64(16, 0xCAFE);
            assert_eq!(hr_read_gs_offset_u64(16), 0);
        }
    }

    #[test]
    fn test_madt_bounds_reject_truncated_entries_and_cap_cpus_at_16() {
        unsafe {
            let mut madt = [0u8; 44 + 20 * 8 + 16];
            madt[0..4].copy_from_slice(b"APIC");
            for i in 0..20usize {
                let off = 44 + i * 8;
                madt[off] = 0; // Local APIC entry
                madt[off + 1] = 8; // entry_len
                madt[off + 2] = i as u8;
                madt[off + 3] = (10 + i) as u8;
                madt[off + 4..off + 8].copy_from_slice(&1u32.to_le_bytes());
            }
            let full_len = 44 + 20 * 8;
            madt[4..8].copy_from_slice(&(full_len as u32).to_le_bytes());

            let mut cpu_tbl = [0xDEADBEEFu32; 17 * 16];
            let mut count_out: u32 = 0;
            let parsed = parse_madt_entries(
                madt.as_ptr(),
                full_len,
                cpu_tbl.as_mut_ptr() as usize,
                (&raw mut count_out) as usize,
                64,
            );
            assert_eq!(parsed, 16);
            assert_eq!(count_out, 16);
            assert_eq!(cpu_tbl[16 * 16], 0xDEADBEEF, "Must never overflow 16 CPUs");

            // Truncated trailing entry where offset + 2 <= madt_len but offset + entry_len > madt_len
            let mut trunc = [0u8; 64];
            trunc[0..4].copy_from_slice(b"APIC");
            trunc[44] = 0;
            trunc[45] = 8;
            trunc[47] = 7;
            trunc[48..52].copy_from_slice(&1u32.to_le_bytes());
            trunc[52] = 0;
            trunc[53] = 8; // claims 8 bytes, only 2 bytes left in madt_len=54
            trunc[54..64].fill(0xFF);
            let mut trunc_tbl = [0u32; 4 * 16];
            let mut trunc_cnt: u32 = 0;
            let parsed_trunc = parse_madt_entries(
                trunc.as_ptr(),
                54,
                trunc_tbl.as_mut_ptr() as usize,
                (&raw mut trunc_cnt) as usize,
                64,
            );
            assert_eq!(parsed_trunc, 1);
            assert_eq!(trunc_cnt, 1);
        }
    }

    #[test]
    fn test_atomic_cas_and_store_enforce_4byte_alignment() {
        unsafe {
            let mut backing = [0u32; 4];
            backing[1] = 0x1122_3344;
            let aligned_addr = (&raw mut backing[1]) as i64;
            assert_eq!(
                hr_atomic_cas(aligned_addr, 0x1122_3344, 0x5566_7788),
                0x1122_3344
            );
            assert_eq!(hr_atomic_load(aligned_addr), 0x5566_7788);
            hr_atomic_store(aligned_addr, 0xABCD_EF01);
            assert_eq!(backing[1], 0xABCD_EF01);

            for misalign in 1..=3i64 {
                assert_eq!(hr_atomic_cas(aligned_addr + misalign, 0, 1), -1);
                hr_atomic_store(aligned_addr + misalign, 0xDEAD_0000);
            }
            assert_eq!(hr_atomic_cas(0, 0, 1), -1);
            hr_atomic_store(0, 1);
            assert_eq!(backing[1], 0xABCD_EF01);
        }
    }

    #[test]
    fn test_bool_print_and_put_ffi() {
        while serial_and_arch::TEST_SERIAL_LOCK.load(Ordering::Relaxed)
            || serial_and_arch::TEST_SERIAL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        unsafe {
            serial_and_arch::TEST_SERIAL_LEN.store(0, Ordering::Release);
            hr_print_bool(1);
            hr_print_bool(0);
            hr_eprint_bool(42);
            hr_eprint_bool(0);
            hr_put_bool(1);
            hr_put_bool(0);
            let n = serial_and_arch::TEST_SERIAL_LEN.load(Ordering::Acquire);
            let buf_ptr = &raw const serial_and_arch::TEST_SERIAL_BUF;
            let captured = core::slice::from_raw_parts(buf_ptr.cast::<u8>(), n);
            assert_eq!(captured, b"love\nnah\nlove\nnah\nlovenah");
        }
        serial_and_arch::TEST_SERIAL_LOCK.store(false, Ordering::Release);
    }

    #[test]
    fn test_nostd_option_and_result_string_and_int_serial_formatting() {
        while serial_and_arch::TEST_SERIAL_LOCK.load(Ordering::Relaxed)
            || serial_and_arch::TEST_SERIAL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        unsafe {
            serial_and_arch::TEST_SERIAL_LEN.store(0, Ordering::Release);
            hr_print_option(0, 0);
            hr_print_option(1, 42);
            hr_print_option(2, c"ok_opt".as_ptr() as usize as i64);
            hr_print_result(1, 7);
            hr_print_result(2, c"ship".as_ptr() as usize as i64);
            hr_print_result(0, c"bad_cfg".as_ptr() as usize as i64);
            let n = serial_and_arch::TEST_SERIAL_LEN.load(Ordering::Acquire);
            let buf_ptr = &raw const serial_and_arch::TEST_SERIAL_BUF;
            let captured = core::slice::from_raw_parts(buf_ptr.cast::<u8>(), n);
            assert_eq!(
                captured,
                b"nope\nbet(42)\nbet(ok_opt)\nnice(7)\nnice(ship)\ndang(bad_cfg)\n"
            );
        }
        serial_and_arch::TEST_SERIAL_LOCK.store(false, Ordering::Release);
    }
}
