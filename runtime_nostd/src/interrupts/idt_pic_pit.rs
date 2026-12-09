//! Trap fault handlers (`#DF`, `#MC`), 8042 PS/2 drain, 8259A PIC remapping + spurious IRQ 7/15
//! ISR bit-7 checks, full 256-entry IDT setup (`IST1..IST5`), and 8254 PIT timer.

use core::{arch::asm, sync::atomic::Ordering};

use super::{
    exception_trap::sync_exception_stub_table, inb, io_wait, isr_df, isr_irq0, isr_irq1, isr_irq10,
    isr_irq11, isr_irq13, isr_irq14, isr_irq15, isr_irq2, isr_irq3, isr_irq4, isr_irq5, isr_irq6,
    isr_irq7, isr_irq8, isr_irq9, isr_irq_default, isr_lapic_timer, isr_mc, isr_nmi, isr_spurious,
    isr_syscall, isr_tlb_shootdown, load_shared_idt, make_idt_entry, make_idt_entry_ist,
    make_idt_entry_user, outb, serial_print_hex, serial_print_str, ICW1_ICW4, ICW1_INIT, ICW4_8086,
    IDT, IDT_ENTRIES, IRQ_LAPIC_TIMER_SENTINEL, IRQ_SENTINEL_UNHANDLED, PIC1_COMMAND, PIC1_DATA,
    PIC2_COMMAND, PIC2_DATA, PIC_EOI, PIC_READ_ISR, PIT_BASE_FREQ, PIT_CHANNEL0_DATA,
    PIT_CMD_CH0_LOHI_MODE2, PIT_COMMAND, TICK_COUNT,
};

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
use super::KB_DATA_PORT;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const KB_STATUS_PORT: u16 = 0x64;
const PIC_ISR_BIT7: u8 = 0x80;

pub(super) unsafe extern "C" fn df_handler(
    regs: *const u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    rsp_val: u64,
) {
    serial_print_str(b"\r\n=======================================================\r\n");
    serial_print_str(b"!!! #DF DOUBLE FAULT TRAP (IST1 DEDICATED STACK) !!!\r\n");
    serial_print_str(b"=======================================================\r\n");
    serial_print_str(b"Faulting RIP=0x");
    serial_print_hex(rip);
    serial_print_str(b" CS=0x");
    serial_print_hex(cs);
    serial_print_str(b" error=0x");
    serial_print_hex(error_code);
    serial_print_str(b" Faulting RSP=0x");
    serial_print_hex(rsp_val);
    let cr2: u64;
    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
    serial_print_str(b" CR2=0x");
    serial_print_hex(cr2);
    serial_print_str(b"\r\n");

    let names: [&[u8]; 15] = [
        b"RAX", b"RBX", b"RCX", b"RDX", b"RSI", b"RDI", b"RBP", b"R8 ", b"R9 ", b"R10", b"R11",
        b"R12", b"R13", b"R14", b"R15",
    ];
    for (i, &name) in names.iter().enumerate() {
        serial_print_str(b"  ");
        serial_print_str(name);
        serial_print_str(b"=0x");
        serial_print_hex(core::ptr::read_volatile(regs.add(i)));
        if i % 4 == 3 || i == 14 {
            serial_print_str(b"\r\n");
        }
    }
    serial_print_str(b"[#DF] Offending thread terminated safely without triple fault.\r\n");
}

pub(super) unsafe extern "C" fn mc_handler(rip: u64, cs: u64) {
    serial_print_str(b"\r\n!!! #MC MACHINE CHECK (IST5) RIP=0x");
    serial_print_hex(rip);
    serial_print_str(b" CS=0x");
    serial_print_hex(cs);
    serial_print_str(b" -- halting CPU !!!\r\n");
}

/// Drains pending keyboard or auxiliary PS/2 mouse bytes from the 8042 output buffer with `IF=0`.
#[inline]
pub(crate) unsafe fn drain_ps2_controller() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        let rflags: u64;
        asm!("pushfq", "pop {}", "cli", out(reg) rflags, options(nomem));
        let mut limit = 32u32;
        while limit > 0 {
            let status = inb(KB_STATUS_PORT);
            if (status & 0x01) == 0 {
                break;
            }
            let byte = inb(KB_DATA_PORT);
            if (status & 0x20) != 0 {
                crate::mouse::mouse_process_byte(byte);
            } else {
                crate::scancodes::keyboard_buffer_scancode(byte);
            }
            limit -= 1;
        }
        if (rflags & 0x200) != 0 {
            asm!("sti", options(nomem, nostack));
        }
    }
}

#[inline]
unsafe fn read_pic_isr(cmd_port: u16) -> u8 {
    outb(cmd_port, PIC_READ_ISR);
    inb(cmd_port)
}

/// Returns `true` when `pic_isr` indicates a genuine in-service IRQ 7 or IRQ 15 (`bit 7 == 1`),
/// or `false` when the interrupt is a spurious 8259A glitch.
#[inline]
pub(crate) const fn is_real_pic_irq7_or_15(pic_isr: u8) -> bool {
    (pic_isr & PIC_ISR_BIT7) != 0
}

/// Unified Rust hardware IRQ dispatcher for PIC IRQs `0..=15` (`IDT[32..=47]`), per-CPU LAPIC
/// periodic timer (`IDT[0xFE]`), and default gates.
pub(super) unsafe extern "C" fn rust_irq_dispatch(irq_id: u64) {
    if irq_id == IRQ_LAPIC_TIMER_SENTINEL {
        crate::cpu_local::record_cpu_preempt_tick(crate::cpu_local::current_cpu_id());
        #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
        {
            const LAPIC_EOI_ADDR: usize = 0xFEE0_00B0;
            core::ptr::write_volatile(LAPIC_EOI_ADDR as *mut u32, 0);
        }
        return;
    }
    if irq_id == IRQ_SENTINEL_UNHANDLED || irq_id > 15 {
        return;
    }
    match irq_id {
        0 => {
            TICK_COUNT.fetch_add(1, Ordering::Relaxed);
            drain_ps2_controller();
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(0, true);
        }
        1 => {
            drain_ps2_controller();
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(1, false);
        }
        7 => {
            // Spurious master IRQ 7 check: read PIC1 ISR bit 7; suppress EOI if clear.
            if !is_real_pic_irq7_or_15(read_pic_isr(PIC1_COMMAND)) {
                return;
            }
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(7, false);
        }
        12 => {
            drain_ps2_controller();
            outb(PIC2_COMMAND, PIC_EOI);
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(12, false);
        }
        15 => {
            // Spurious slave IRQ 15 check: if PIC2 ISR bit 7 is clear, ACK only master cascade!
            if !is_real_pic_irq7_or_15(read_pic_isr(PIC2_COMMAND)) {
                outb(PIC1_COMMAND, PIC_EOI);
                return;
            }
            outb(PIC2_COMMAND, PIC_EOI);
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(15, false);
        }
        2..=6 => {
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(irq_id as i64, false);
        }
        8..=11 | 13 | 14 => {
            outb(PIC2_COMMAND, PIC_EOI);
            outb(PIC1_COMMAND, PIC_EOI);
            crate::cpu_local::dispatch_irq_hooks(irq_id as i64, false);
        }
        _ => {}
    }
}

/// Remap 8259A PIC: IRQ `0..7` -> `IDT[32..39]`, IRQ `8..15` -> `IDT[40..47]`.
unsafe fn pic_remap() {
    outb(PIC1_COMMAND, ICW1_INIT | ICW1_ICW4);
    io_wait();
    outb(PIC2_COMMAND, ICW1_INIT | ICW1_ICW4);
    io_wait();

    outb(PIC1_DATA, 32);
    io_wait();
    outb(PIC2_DATA, 40);
    io_wait();

    outb(PIC1_DATA, 4);
    io_wait();
    outb(PIC2_DATA, 2);
    io_wait();

    outb(PIC1_DATA, ICW4_8086);
    io_wait();
    outb(PIC2_DATA, ICW4_8086);
    io_wait();

    outb(PIC1_DATA, 0xF8); // Enable IRQ 0 (timer), IRQ 1 (keyboard), IRQ 2 (cascade)
    io_wait();
    outb(PIC2_DATA, 0xEF); // Enable IRQ 12 (PS/2 mouse)
    io_wait();
}

/// Populates all 256 IDT vectors with zero empty entries and strict privilege separation:
/// - `0..=31`: all 32 architectural CPU exceptions (`DPL=0`; `NMI=2` on `IST4`, `#DF=8` on `IST1`,
///   `#MC=18` on `IST5`, all remaining synchronous exceptions including `#DB=1` and `#XM=19` on `IST3`)
/// - `32..=47`: PIC IRQs `0..=15` (`DPL=0`, `IST2`, with spurious IRQ 7/15 ISR-bit-7 filtering)
/// - `128 (0x80)`: sole `DPL=3` software syscall gate (`isr_syscall`)
/// - `253 (0xFD)`: SMP TLB shootdown IPI (`DPL=0`)
/// - `255 (0xFF)`: Local APIC spurious interrupt (`DPL=0`)
/// - All remaining vectors (`48..=127, 129..=252, 254`): safe `DPL=0` default gate (`isr_irq_default`).
pub(crate) unsafe fn populate_idt_entries() {
    let default_gate = make_idt_entry(isr_irq_default as *const () as u64);
    let mut vec = 0usize;
    while vec < IDT_ENTRIES {
        IDT.0[vec] = default_gate;
        vec += 1;
    }

    let sync_stubs = sync_exception_stub_table();
    for (exc_vec, &stub_addr) in sync_stubs.iter().enumerate() {
        if stub_addr != 0 {
            IDT.0[exc_vec] = make_idt_entry_ist(stub_addr, 3);
        }
    }
    // Override critical non-maskable / abort exceptions with dedicated private IST stacks.
    IDT.0[2] = make_idt_entry_ist(isr_nmi as *const () as u64, 4); // NMI (IST4)
    IDT.0[8] = make_idt_entry_ist(isr_df as *const () as u64, 1); // #DF Double Fault (IST1)
    IDT.0[18] = make_idt_entry_ist(isr_mc as *const () as u64, 5); // #MC Machine Check (IST5)

    // PIC IRQs 0..=15 -> IDT[32..=47] on dedicated IST2 (including IRQ 12 mouse = crate::mouse::get_isr_mouse).
    let pic_stubs: [u64; 16] = [
        isr_irq0 as *const () as u64,
        isr_irq1 as *const () as u64,
        isr_irq2 as *const () as u64,
        isr_irq3 as *const () as u64,
        isr_irq4 as *const () as u64,
        isr_irq5 as *const () as u64,
        isr_irq6 as *const () as u64,
        isr_irq7 as *const () as u64,
        isr_irq8 as *const () as u64,
        isr_irq9 as *const () as u64,
        isr_irq10 as *const () as u64,
        isr_irq11 as *const () as u64,
        crate::mouse::get_isr_mouse(),
        isr_irq13 as *const () as u64,
        isr_irq14 as *const () as u64,
        isr_irq15 as *const () as u64,
    ];
    for (irq, &stub) in pic_stubs.iter().enumerate() {
        IDT.0[32 + irq] = make_idt_entry_ist(stub, 2);
    }

    // Sole DPL=3 gate in the entire IDT: legacy `int 0x80` syscall gate.
    IDT.0[0x80] = make_idt_entry_user(isr_syscall as *const () as u64);

    // SMP TLB shootdown IPI (0xFD), per-CPU LAPIC timer (0xFE), and LAPIC spurious (0xFF).
    IDT.0[0xFD] = make_idt_entry(isr_tlb_shootdown as *const () as u64);
    IDT.0[0xFE] = make_idt_entry(isr_lapic_timer as *const () as u64);
    IDT.0[0xFF] = make_idt_entry(isr_spurious as *const () as u64);
}

/// Initializes GDT/TSS, boot `W^X`, remaps the 8259A PIC, populates all 256 IDT vectors,
/// verifies KPTI shadow page-table isolation, programs the 8254 PIT at 100 Hz, and enables IRQs.
///
/// # Safety
/// Must be invoked at CPL=0 during kernel boot initialization.
#[no_mangle]
pub unsafe extern "C" fn hr_idt_init() {
    serial_print_str(b"[IDT] hr_idt_init starting...\r\n");
    crate::gdt::hr_gdt_init();
    serial_print_str(b"[IDT] GDT initialized\r\n");

    pic_remap();
    populate_idt_entries();
    load_shared_idt();

    if !crate::paging::kpti::init_kpti_boot() {
        serial_print_str(b"[KPTI] WARN: KPTI boot verification failed\r\n");
    }

    pit_init_internal(100);

    serial_print_str(b"[IDT] enabling STI...\r\n");
    asm!("sti", options(nomem, nostack, preserves_flags));
    serial_print_str(b"[IDT] hr_idt_init complete\r\n");
}

/// Disable local interrupts (`cli`) and return prior `RFLAGS`.
///
/// # Safety
/// Must be called at CPL=0.
#[no_mangle]
pub unsafe extern "C" fn hr_save_cli() -> u64 {
    let flags: u64;
    asm!(
        "pushfq",
        "pop {0}",
        "cli",
        out(reg) flags,
        options(nomem, preserves_flags)
    );
    flags
}

/// Restore `RFLAGS.IF` (bit 9) from `flags` returned by [`hr_save_cli`].
///
/// # Safety
/// Must be called at CPL=0.
#[no_mangle]
pub unsafe extern "C" fn hr_restore_flags(flags: u64) {
    if (flags & (1 << 9)) != 0 {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Enable local interrupts (`sti`).
///
/// # Safety
/// Must be called at CPL=0 with a loaded IDT.
#[no_mangle]
pub unsafe extern "C" fn hr_enable_interrupts() {
    asm!("sti", options(nomem, nostack, preserves_flags));
}

/// Disable local interrupts (`cli`).
///
/// # Safety
/// Must be called at CPL=0.
#[no_mangle]
pub unsafe extern "C" fn hr_disable_interrupts() {
    asm!("cli", options(nomem, nostack, preserves_flags));
}

static ACTIVE_PIT_HZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(100);

#[inline]
pub(crate) fn active_pit_hz() -> u64 {
    ACTIVE_PIT_HZ.load(Ordering::Relaxed).max(1)
}

unsafe fn pit_init_internal(freq_hz: u32) {
    let freq = if freq_hz == 0 { 100 } else { freq_hz };
    ACTIVE_PIT_HZ.store(u64::from(freq), Ordering::Relaxed);
    let raw_div = PIT_BASE_FREQ / freq;
    let divisor = raw_div.clamp(1, 0xFFFF) as u16;

    outb(PIT_COMMAND, PIT_CMD_CH0_LOHI_MODE2);
    io_wait();
    outb(PIT_CHANNEL0_DATA, divisor as u8);
    io_wait();
    outb(PIT_CHANNEL0_DATA, (divisor >> 8) as u8);
    io_wait();
}

/// Initialize 8254 PIT channel 0 for periodic interrupts at `freq_hz`.
///
/// # Safety
/// Must be called at CPL=0.
#[no_mangle]
pub unsafe extern "C" fn hr_pit_init(freq_hz: i64) {
    let freq = if freq_hz <= 0 { 100 } else { freq_hz as u32 };
    pit_init_internal(freq);
    crate::cpu_local::mark_kernel_irq_hooks_ready();
}

/// Return the monotonic timer IRQ tick count.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_get_ticks() -> i64 {
    TICK_COUNT.load(Ordering::Relaxed) as i64
}

pub use crate::scancodes::{hr_kb_clear, hr_kb_get_key, hr_kb_has_key, hr_scancode_to_ascii};

// ─── SMP AP Per-CPU GDT/TSS/IST & Rust Entry Point (`hr_ap_rust_entry`) ──────

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const AP_GDT_ENTRIES: usize = 7;
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
const AP_IST_COUNT: usize = 5;
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
const AP_IST_STACK_BYTES: usize = 8192;
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
const AP_RSP0_STACK_BYTES: usize = 16_384;

#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
#[repr(C, align(4096))]
struct ApIstStack([u8; AP_IST_STACK_BYTES]);

#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
#[repr(C, align(4096))]
struct ApRsp0Stack([u8; AP_RSP0_STACK_BYTES]);

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
static mut AP_GDTS: [[u64; AP_GDT_ENTRIES]; crate::paging::MAX_SMP_CPUS] =
    [[0; AP_GDT_ENTRIES]; crate::paging::MAX_SMP_CPUS];
static mut AP_TSSS: [crate::gdt::TaskStateSegment; crate::paging::MAX_SMP_CPUS] =
    [const { crate::gdt::TaskStateSegment::new() }; crate::paging::MAX_SMP_CPUS];
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
static mut AP_IST_STACKS: [[ApIstStack; AP_IST_COUNT]; crate::paging::MAX_SMP_CPUS] =
    [const { [const { ApIstStack([0; AP_IST_STACK_BYTES]) }; AP_IST_COUNT] };
        crate::paging::MAX_SMP_CPUS];
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
static mut AP_RSP0_STACKS: [ApRsp0Stack; crate::paging::MAX_SMP_CPUS] =
    [const { ApRsp0Stack([0; AP_RSP0_STACK_BYTES]) }; crate::paging::MAX_SMP_CPUS];

/// Returns the 16-byte-aligned top of AP `cpu_idx`'s dedicated IST slot `ist_slot` (`0..5`).
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
#[inline]
pub(crate) fn ap_ist_stack_top(cpu_idx: usize, ist_slot: usize) -> u64 {
    let idx = if cpu_idx < crate::paging::MAX_SMP_CPUS {
        cpu_idx
    } else {
        0
    };
    let slot = if ist_slot < AP_IST_COUNT { ist_slot } else { 0 };
    unsafe {
        ((&raw const AP_IST_STACKS[idx][slot].0) as *const u8 as u64 + AP_IST_STACK_BYTES as u64)
            & !0xF
    }
}

/// Returns the 16-byte-aligned top of AP `cpu_idx`'s dedicated KPTI-mappable Ring-0 `RSP0` stack
/// in static `.bss` (strictly outside `KERNEL_TABLE_WINDOW_START..END` and disjoint from AP idle stack).
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
#[inline]
pub(crate) fn ap_rsp0_stack_top(cpu_idx: usize) -> u64 {
    let idx = if cpu_idx < crate::paging::MAX_SMP_CPUS {
        cpu_idx
    } else {
        0
    };
    unsafe {
        ((&raw const AP_RSP0_STACKS[idx].0) as *const u8 as u64 + AP_RSP0_STACK_BYTES as u64) & !0xF
    }
}

/// Populates `AP_TSSS[cpu_idx]` with a dedicated `.bss` `rsp0` and 5 distinct IST stacks
/// (`ist1`=#DF, `ist2`=IRQ, `ist3`=sync traps, `ist4`=NMI, `ist5`=#MC), returning `rsp0`.
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
pub(crate) unsafe fn configure_ap_tss_stacks(cpu_idx: usize) -> u64 {
    if cpu_idx == 0 || cpu_idx >= crate::paging::MAX_SMP_CPUS {
        return 0;
    }
    let rsp0 = ap_rsp0_stack_top(cpu_idx);
    let tss = (&raw mut AP_TSSS[cpu_idx]).cast::<crate::gdt::TaskStateSegment>();
    (*tss).rsp0 = rsp0;
    (*tss).ist1 = ap_ist_stack_top(cpu_idx, 0);
    (*tss).ist2 = ap_ist_stack_top(cpu_idx, 1);
    (*tss).ist3 = ap_ist_stack_top(cpu_idx, 2);
    (*tss).ist4 = ap_ist_stack_top(cpu_idx, 3);
    (*tss).ist5 = ap_ist_stack_top(cpu_idx, 4);
    (*tss).iomap_base = crate::gdt::TSS_IOMAP_DENY_ALL;
    rsp0
}

/// Updates `AP_TSSS[cpu_idx].rsp0` for an Application Processor (`1..MAX_SMP_CPUS`).
#[inline]
pub(crate) unsafe fn set_ap_tss_rsp0(cpu_idx: usize, rsp0: u64) {
    if cpu_idx > 0 && cpu_idx < crate::paging::MAX_SMP_CPUS {
        let tss = (&raw mut AP_TSSS[cpu_idx]).cast::<crate::gdt::TaskStateSegment>();
        core::ptr::write_unaligned(&raw mut (*tss).rsp0, rsp0);
    }
}

/// Reads `AP_TSSS[cpu_idx].rsp0` for an Application Processor (`1..MAX_SMP_CPUS`).
#[inline]
pub(crate) unsafe fn get_ap_tss_rsp0(cpu_idx: usize) -> u64 {
    if cpu_idx > 0 && cpu_idx < crate::paging::MAX_SMP_CPUS {
        let tss = (&raw const AP_TSSS[cpu_idx]).cast::<crate::gdt::TaskStateSegment>();
        core::ptr::read_unaligned(&raw const (*tss).rsp0)
    } else {
        0
    }
}

/// Updates `AP_TSSS[cpu_idx].ist1` for an Application Processor (`1..MAX_SMP_CPUS`).
#[inline]
pub(crate) unsafe fn set_ap_tss_ist1(cpu_idx: usize, ist1: u64) {
    if cpu_idx > 0 && cpu_idx < crate::paging::MAX_SMP_CPUS {
        let tss = (&raw mut AP_TSSS[cpu_idx]).cast::<crate::gdt::TaskStateSegment>();
        core::ptr::write_unaligned(&raw mut (*tss).ist1, ist1);
    }
}

/// Publishes an AP as online with release ordering: increments `ONLINE_CPU_COUNT` BEFORE
/// `fence(SeqCst)` and writing the `+12 = 1` active flag polled by BSP (`smp.hr` & `tlb.rs`).
#[cfg(any(all(target_arch = "x86_64", target_os = "none", not(test)), test))]
#[inline]
pub(crate) unsafe fn publish_ap_online_x86(tbl_u32: *mut u32, idx: usize) {
    core::ptr::write_volatile(tbl_u32, idx as u32);
    core::ptr::write_volatile(tbl_u32.add(2), 1); // offset +8: active
    crate::cpu_local::ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
    core::sync::atomic::fence(Ordering::SeqCst);
    core::ptr::write_volatile(tbl_u32.add(3), 1); // offset +12: active (polled by smp.hr & tlb.rs)
}

/// Returns `(base, len)` spans for per-AP GDT and TSS arrays (mapped in KPTI shadow tables).
#[cfg(all(target_os = "none", not(test)))]
pub(crate) fn ap_gdt_tss_spans() -> [(u64, usize); 2] {
    [
        (
            (&raw const AP_GDTS) as usize as u64,
            core::mem::size_of::<[[u64; AP_GDT_ENTRIES]; crate::paging::MAX_SMP_CPUS]>(),
        ),
        (
            (&raw const AP_TSSS) as usize as u64,
            core::mem::size_of::<[crate::gdt::TaskStateSegment; crate::paging::MAX_SMP_CPUS]>(),
        ),
    ]
}

/// Returns `(base, len)` spans for per-AP distinct IST1..IST5 stacks and dedicated AP RSP0 stacks
/// (both mapped in KPTI shadow tables).
#[cfg(all(target_os = "none", not(test)))]
pub(crate) fn ap_ist_stack_spans() -> [(u64, usize); 2] {
    [
        (
            (&raw const AP_IST_STACKS) as usize as u64,
            core::mem::size_of::<[[ApIstStack; AP_IST_COUNT]; crate::paging::MAX_SMP_CPUS]>(),
        ),
        (
            (&raw const AP_RSP0_STACKS) as usize as u64,
            core::mem::size_of::<[ApRsp0Stack; crate::paging::MAX_SMP_CPUS]>(),
        ),
    ]
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
core::arch::global_asm!(".weak hr_pthread_try_claim_worker");

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
extern "C" {
    #[linkage = "weak"]
    static hr_pthread_try_claim_worker: *const u8;
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
#[inline]
unsafe fn cpuid_safe(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    asm!(
        "push rbx",
        "cpuid",
        "mov {ebx_out:e}, ebx",
        "pop rbx",
        inout("eax") leaf => eax,
        inout("ecx") subleaf => ecx,
        ebx_out = out(reg) ebx,
        out("edx") edx,
        options(preserves_flags)
    );
    (eax, ebx, ecx, edx)
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
unsafe fn init_ap_gdt_and_tss(cpu_idx: usize) -> u64 {
    #[repr(C, packed)]
    struct ApGdtDesc {
        limit: u16,
        base: u64,
    }
    let rsp0 = configure_ap_tss_stacks(cpu_idx);
    let tss = (&raw mut AP_TSSS[cpu_idx]).cast::<crate::gdt::TaskStateSegment>();

    let tss_addr = tss as usize as u64;
    let tss_limit = (core::mem::size_of::<crate::gdt::TaskStateSegment>() - 1) as u64;
    let tss_low = (tss_limit & 0xFFFF)
        | ((tss_addr & 0xFFFF) << 16)
        | (((tss_addr >> 16) & 0xFF) << 32)
        | (0x89u64 << 40)
        | (((tss_limit >> 16) & 0xF) << 48)
        | (((tss_addr >> 24) & 0xFF) << 56);
    let tss_high = (tss_addr >> 32) & 0xFFFF_FFFF;

    let gdt = (&raw mut AP_GDTS[cpu_idx]).cast::<u64>();
    core::ptr::write_volatile(gdt.add(0), 0x0000_0000_0000_0000);
    core::ptr::write_volatile(gdt.add(1), 0x0020_9A00_0000_0000); // 0x08 Kernel Code
    core::ptr::write_volatile(gdt.add(2), 0x0000_9200_0000_0000); // 0x10 Kernel Data
    core::ptr::write_volatile(gdt.add(3), 0x0000_F200_0000_0000); // 0x18 User Data
    core::ptr::write_volatile(gdt.add(4), 0x0020_FA00_0000_0000); // 0x20 User Code
    core::ptr::write_volatile(gdt.add(5), tss_low); // 0x28 TSS Low
    core::ptr::write_volatile(gdt.add(6), tss_high); // 0x30 TSS High

    let desc = ApGdtDesc {
        limit: (core::mem::size_of::<[u64; AP_GDT_ENTRIES]>() - 1) as u16,
        base: gdt as usize as u64,
    };
    asm!("lgdt [{}]", in(reg) &desc, options(nostack, preserves_flags));
    asm!(
        "push 0x08",
        "lea rax, [2f]",
        "push rax",
        "retfq",
        "2:",
        "mov ax, 0x10",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "xor eax, eax",
        "mov fs, ax",
        "mov gs, ax",
        out("rax") _,
        options(nostack)
    );
    asm!("ltr ax", in("ax") 0x28u16, options(nostack, preserves_flags));
    rsp0
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
unsafe fn init_ap_cpu_features_and_syscall_msrs() {
    let mut cr0: u64;
    asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
    cr0 = (cr0 & !((1u64 << 2) | (1u64 << 3))) | (1u64 << 16) | (1u64 << 5) | (1u64 << 1);
    asm!("mov cr0, {}", in(reg) cr0, options(nostack));

    let mut cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    cr4 = (cr4 | (1u64 << 7) | (1u64 << 9) | (1u64 << 10)) & !(1u64 << 16);

    let (max_leaf, _, _, _) = cpuid_safe(0, 0);
    if max_leaf >= 7 {
        let (_, ebx7, ecx7, _) = cpuid_safe(7, 0);
        if (ecx7 & (1 << 2)) != 0 {
            cr4 |= 1u64 << 11; // UMIP
        }
        if (ebx7 & (1 << 7)) != 0 {
            cr4 |= 1u64 << 20; // SMEP
        }
        if (ebx7 & (1 << 20)) != 0 {
            cr4 |= 1u64 << 21; // SMAP
        }
    }
    cr4 &= !(1u64 << 16); // Keep FSGSBASE strictly disabled
    asm!("mov cr4, {}", in(reg) cr4, options(nostack));
    asm!(
        "pushfq",
        "and qword ptr [rsp], -262145", // clear RFLAGS.AC (bit 18)
        "popfq",
        options(nomem)
    );

    let (_, _, ecx1, _) = cpuid_safe(1, 0);
    if (ecx1 & (1 << 26)) != 0 {
        cr4 |= 1u64 << 18; // OSXSAVE
        asm!("mov cr4, {}", in(reg) cr4, options(nostack));
        let (xcr_eax, _, _, _) = cpuid_safe(0x0D, 0);
        let xcr0 = (xcr_eax & 7) | 3;
        asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") xcr0,
            in("edx") 0u32,
            options(nomem, nostack, preserves_flags)
        );
    }

    asm!(
        "fninit",
        "push 0x1F80",
        "ldmxcsr dword ptr [rsp]",
        "add rsp, 8",
        options(nomem)
    );

    const MSR_STAR: u32 = 0xC000_0081;
    const MSR_LSTAR: u32 = 0xC000_0082;
    const MSR_SFMASK: u32 = 0xC000_0084;
    let efer = crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_EFER);
    crate::cpu_local::write_msr(
        crate::cpu_local::MSR_IA32_EFER,
        efer | (1u64 << 11) | (1u64 << 0), // NXE | SCE
    );
    crate::cpu_local::write_msr(MSR_STAR, 0x0013_0008_0000_0000);
    let lstar = crate::paging::kpti::syscall_asm_entry_addr();
    if lstar != 0 {
        crate::cpu_local::write_msr(MSR_LSTAR, lstar);
    }
    crate::cpu_local::write_msr(MSR_SFMASK, 0x4_7700);
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
unsafe fn enable_ap_lapic_and_periodic_timer() {
    const LAPIC_SVR: usize = 0xFEE0_00F0;
    const LAPIC_LVT_TIMER: usize = 0xFEE0_0320;
    const LAPIC_TIMER_INIT: usize = 0xFEE0_0380;
    const LAPIC_TIMER_DIV: usize = 0xFEE0_03E0;
    const LVT_TIMER_PERIODIC_VEC_FE: u32 = 0x0002_00FE;
    const LAPIC_TIMER_DIV_16: u32 = 0x03;
    const LAPIC_TIMER_INIT_COUNT: u32 = 0x0010_0000;

    let svr = core::ptr::read_volatile(LAPIC_SVR as *const u32);
    core::ptr::write_volatile(LAPIC_SVR as *mut u32, svr | 0x1FF);
    core::ptr::write_volatile(LAPIC_TIMER_DIV as *mut u32, LAPIC_TIMER_DIV_16);
    core::ptr::write_volatile(LAPIC_LVT_TIMER as *mut u32, LVT_TIMER_PERIODIC_VEC_FE);
    core::ptr::write_volatile(LAPIC_TIMER_INIT as *mut u32, LAPIC_TIMER_INIT_COUNT);
}

/// Real 64-bit Rust entry point reached by each `x86_64` Application Processor (AP) from the
/// position-independent `0x8000` SIPI trampoline.
///
/// # Safety
/// Invoked solely by `ap_trampoline_start` in `boot/boot.s` on a dedicated 16-byte-aligned AP
/// stack with `cpu_idx` in `1..MAX_SMP_CPUS`.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_rust_entry(_cpu_idx: u64) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        let idx = _cpu_idx as usize;
        if idx == 0 || idx >= crate::paging::MAX_SMP_CPUS {
            crate::hw_io::halt_loop();
        }

        init_ap_cpu_features_and_syscall_msrs();

        let rsp0 = init_ap_gdt_and_tss(idx);

        let cr3 = (crate::hw_io::hr_read_cr3() as u64) & crate::paging::PHYS_ADDR_MASK;
        let kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
        let legacy_entry = (libhr_common::kernel_layout::MEM_CPU_LOCAL_TABLE
            + idx * libhr_common::kernel_layout::CPU_LOCAL_ENTRY_SIZE)
            as u64;

        let local = (&raw mut crate::cpu_local::CPU_LOCALS)
            .cast::<crate::cpu_local::CpuLocal>()
            .add(idx);
        let self_addr = local as usize as u64;
        core::ptr::write_volatile(&raw mut (*local).kernel_rsp0, rsp0);
        core::ptr::write_volatile(&raw mut (*local).user_rsp_scratch, 0);
        core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, kfs);
        core::ptr::write_volatile(&raw mut (*local).user_fs_base, 0);
        core::ptr::write_volatile(&raw mut (*local).self_ptr, self_addr);
        core::ptr::write_volatile(&raw mut (*local).cpu_id, _cpu_idx);
        core::ptr::write_volatile(&raw mut (*local).current_pid, 0);
        core::ptr::write_volatile(
            &raw mut (*local).abi_mode,
            libhr_common::kernel_layout::ABI_POSIX_COMPAT as u64,
        );
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, 0);
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, 0);
        core::ptr::write_volatile(&raw mut (*local).saved_kernel_pml4, cr3);
        core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
        core::ptr::write_volatile(&raw mut (*local).kernel_cr3, cr3);
        core::ptr::write_volatile(&raw mut (*local).legacy_gs_table_base, legacy_entry);
        core::ptr::write_volatile(&raw mut (*local).irq_in_progress, 0);

        crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, kfs);
        crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_GS_BASE, self_addr);
        crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_KERNEL_GS_BASE, 0);

        load_shared_idt();
        enable_ap_lapic_and_periodic_timer();

        // Enable interrupts BEFORE advertising online so remote TLB shootdown IPIs (0xFD)
        // issued immediately after BSP sees active==1 are acknowledged without deadlock.
        asm!("sti", options(nomem, nostack));

        let tbl_u32 = legacy_entry as usize as *mut u32;
        publish_ap_online_x86(tbl_u32, idx);

        loop {
            let claim_sym =
                core::ptr::read_volatile(&raw const hr_pthread_try_claim_worker) as usize;
            let claimed = if claim_sym != 0 {
                let claim_fn: unsafe extern "C" fn(usize) -> i32 = core::mem::transmute(claim_sym);
                claim_fn(idx) > 0
            } else {
                false
            };
            if claimed {
                core::hint::spin_loop();
            } else {
                asm!("sti", "hlt", options(nomem, nostack));
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(test))))]
    {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod smp_and_kpti_tests {
    extern crate std;

    use core::sync::atomic::{AtomicBool, Ordering};

    use libhr_common::kernel_layout::{
        KERNEL_TABLE_WINDOW_END, KERNEL_TABLE_WINDOW_START, MEM_BUDDY_METADATA, MEM_WASM_CODE,
    };

    use super::*;

    struct IdtTestGuard {
        prev_online: usize,
        prev_rsp0: u64,
    }

    impl IdtTestGuard {
        fn acquire() -> Self {
            while crate::paging::PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || crate::paging::PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            let prev_online = crate::cpu_local::ONLINE_CPU_COUNT.load(Ordering::Acquire);
            let prev_rsp0 = unsafe { core::ptr::read_unaligned(&raw const crate::gdt::TSS.rsp0) };
            Self {
                prev_online,
                prev_rsp0,
            }
        }
    }

    impl Drop for IdtTestGuard {
        fn drop(&mut self) {
            unsafe {
                let local = crate::cpu_local::current_cpu_local_ptr();
                core::ptr::write_volatile(&raw mut (*local).cpu_id, 0);
                crate::gdt::TSS.rsp0 = self.prev_rsp0;
            }
            crate::cpu_local::ONLINE_CPU_COUNT.store(self.prev_online, Ordering::Release);
            crate::paging::PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    fn parse_hr_const(src: &str, name: &str) -> u64 {
        for line in src.lines() {
            if let Some(rest) = line.trim().strip_prefix("og d-_-b ") {
                if let Some((lhs, rhs)) = rest.split_once("~>") {
                    if lhs.trim() == name {
                        if let Some(tok) = rhs.split_whitespace().next() {
                            match tok.parse::<u64>() {
                                Ok(val) => return val,
                                Err(err) => panic!("failed to parse {name}={tok}: {err}"),
                            }
                        }
                    }
                }
            }
        }
        panic!("missing constant {name} in boot/src/net/constants.hr");
    }

    #[test]
    fn test_kpti_entry_code_ranges_covers_isr_irq12_and_mouse_stub() {
        let ranges = crate::interrupts::kpti_entry_code_ranges();
        let covers = |target: u64| -> bool {
            target != 0
                && ranges
                    .iter()
                    .any(|&(base, len)| base != 0 && target >= base && target < base + len as u64)
        };
        assert!(
            covers(super::super::isr_irq12 as *const () as u64),
            "isr_irq12 jumped to by IDT[44] isr_mouse must be mapped in KPTI entry ranges"
        );
        assert!(
            covers(crate::mouse::get_isr_mouse()),
            "isr_mouse must be mapped in KPTI entry ranges"
        );
        assert!(
            covers(super::super::isr_irq_common as *const () as u64),
            "isr_irq_common must be mapped in KPTI entry ranges"
        );
        assert!(covers(super::super::isr_syscall as *const () as u64));
        assert!(covers(super::super::isr_tlb_shootdown as *const () as u64));
    }

    #[test]
    fn test_ap_distinct_ist1_to_ist5_dedicated_rsp0_per_cpu_dispatch_and_ap4_non_overlap() {
        let _guard = IdtTestGuard::acquire();
        let ktw_s = KERNEL_TABLE_WINDOW_START as u64;
        let ktw_e = KERNEL_TABLE_WINDOW_END as u64;

        unsafe {
            let mut prev_ist1 = 0u64;
            for cpu in 1..crate::paging::MAX_SMP_CPUS {
                let rsp0 = configure_ap_tss_stacks(cpu);
                let tss = (&raw const AP_TSSS[cpu]).cast::<crate::gdt::TaskStateSegment>();
                let stored_rsp0 = core::ptr::read_unaligned(&raw const (*tss).rsp0);
                let ists = [
                    core::ptr::read_unaligned(&raw const (*tss).ist1),
                    core::ptr::read_unaligned(&raw const (*tss).ist2),
                    core::ptr::read_unaligned(&raw const (*tss).ist3),
                    core::ptr::read_unaligned(&raw const (*tss).ist4),
                    core::ptr::read_unaligned(&raw const (*tss).ist5),
                ];
                let iomap = core::ptr::read_unaligned(&raw const (*tss).iomap_base);
                assert_eq!(iomap, crate::gdt::TSS_IOMAP_DENY_ALL);
                assert_eq!(stored_rsp0, rsp0);
                assert_eq!(rsp0 & 0xF, 0);
                assert!(
                    !(ktw_s..ktw_e).contains(&rsp0),
                    "AP{cpu} RSP0 {rsp0:#x} must lie outside KERNEL_TABLE_WINDOW"
                );
                for i in 0..ists.len() {
                    assert_eq!(ists[i] & 0xF, 0);
                    assert_ne!(ists[i], rsp0, "AP{cpu} IST{} must not alias RSP0", i + 1);
                    for j in (i + 1)..ists.len() {
                        assert_ne!(
                            ists[i],
                            ists[j],
                            "AP{cpu} IST{} and IST{} must be distinct stacks",
                            i + 1,
                            j + 1
                        );
                    }
                }
                if prev_ist1 != 0 {
                    assert_ne!(ists[0], prev_ist1, "AP{cpu} IST1 must not alias prior AP");
                }
                prev_ist1 = ists[0];
            }

            // Per-CPU gdt::set_tss_rsp0 / get_tss_rsp0 dispatch isolates BSP vs APs.
            let local = crate::cpu_local::current_cpu_local_ptr();
            core::ptr::write_volatile(&raw mut (*local).cpu_id, 0);
            crate::gdt::set_tss_rsp0(0x0011_2233_4455_0000);
            assert_eq!(crate::gdt::get_tss_rsp0(), 0x0011_2233_4455_0000);

            core::ptr::write_volatile(&raw mut (*local).cpu_id, 3);
            crate::gdt::set_tss_rsp0(0x0022_3344_5566_0000);
            assert_eq!(crate::gdt::get_tss_rsp0(), 0x0022_3344_5566_0000);
            assert_eq!(get_ap_tss_rsp0(3), 0x0022_3344_5566_0000);
            assert_eq!(
                core::ptr::read_unaligned(&raw const crate::gdt::TSS.rsp0),
                0x0011_2233_4455_0000,
                "AP set_tss_rsp0 must never clobber BSP TSS.rsp0"
            );
            core::ptr::write_volatile(&raw mut (*local).cpu_id, 0);
            assert_eq!(crate::gdt::get_tss_rsp0(), 0x0011_2233_4455_0000);
        }

        // Verify AP0..AP15 (specifically AP4+) boot stacks in boot/src/net/constants.hr never
        // overlap MEM_BUDDY_METADATA or MEM_PORT_MSG_POOL and stay strictly below MEM_WASM_CODE.
        let net_consts = include_str!("../../../boot/src/net/constants.hr");
        let ap_base = parse_hr_const(net_consts, "MEM_AP_STACK_BASE");
        let ap_size = parse_hr_const(net_consts, "AP_STACK_SIZE");
        let port_msg_base = parse_hr_const(net_consts, "MEM_PORT_MSG_POOL");
        let port_msg_end = port_msg_base + 32 * 16 * 48;
        assert!(ap_size >= 16_384);
        let buddy_s = MEM_BUDDY_METADATA as u64;
        let buddy_e = buddy_s + 4096;
        for cpu in 0..(crate::paging::MAX_SMP_CPUS as u64) {
            let s = ap_base + cpu * ap_size;
            let e = s + ap_size;
            assert!(
                e <= buddy_s || s >= buddy_e,
                "AP{cpu} boot stack [{s:#x}..{e:#x}) overlaps MEM_BUDDY_METADATA [{buddy_s:#x}..{buddy_e:#x})"
            );
            assert!(
                e <= port_msg_base || s >= port_msg_end,
                "AP{cpu} boot stack [{s:#x}..{e:#x}) overlaps MEM_PORT_MSG_POOL [{port_msg_base:#x}..{port_msg_end:#x})"
            );
            assert!(
                s >= ktw_s && e <= MEM_WASM_CODE as u64 && e <= ktw_e,
                "AP{cpu} boot stack [{s:#x}..{e:#x}) must stay inside safe gap before MEM_WASM_CODE"
            );
        }
    }

    #[test]
    fn test_publish_ap_online_increments_online_cpu_count_before_active_flag() {
        let _guard = IdtTestGuard::acquire();
        for round in 0..100usize {
            let mut slot = [0u32; 4];
            let base_online = 1 + round;
            crate::cpu_local::ONLINE_CPU_COUNT.store(base_online, Ordering::Release);

            let slot_addr = slot.as_mut_ptr() as usize;
            let ready = std::sync::Arc::new(AtomicBool::new(false));
            let w_ready = std::sync::Arc::clone(&ready);

            let observer = std::thread::spawn(move || {
                w_ready.store(true, Ordering::Release);
                let active_ptr = (slot_addr as *const u32).wrapping_add(3);
                while unsafe { core::ptr::read_volatile(active_ptr) } == 0 {
                    core::hint::spin_loop();
                }
                core::sync::atomic::fence(Ordering::Acquire);
                crate::cpu_local::ONLINE_CPU_COUNT.load(Ordering::Acquire)
            });

            while !ready.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            unsafe {
                publish_ap_online_x86(slot.as_mut_ptr(), 1 + (round % 15));
            }
            let observed = match observer.join() {
                Ok(cnt) => cnt,
                Err(err) => panic!("AP online observer panicked: {err:?}"),
            };
            assert!(
                observed >= base_online + 1,
                "observer saw active==1 before ONLINE_CPU_COUNT incremented ({observed} < {})",
                base_online + 1
            );
        }
    }
}
