//! `x86_64` Interrupt Descriptor Table (`IDT[0..256]`), 8259A PIC + spurious IRQ 7/15 handling,
//! 8254 PIT timer, paranoid `NMI`/`#DF`/`#MC` IST stubs, `swapgs`/`SMAP`-hardened `int 0x80` and
//! hardware IRQ dispatch, and SMP TLB shootdown acknowledgment.

use core::{
    arch::{asm, naked_asm},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

// PIC 8259A ports & commands
const PIC1_COMMAND: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_COMMAND: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;
const PIC_EOI: u8 = 0x20;
const PIC_READ_ISR: u8 = 0x0B;

// ICW (Initialization Command Words)
const ICW1_INIT: u8 = 0x10;
const ICW1_ICW4: u8 = 0x01;
const ICW4_8086: u8 = 0x01;

// PIT 8254 ports
const PIT_CHANNEL0_DATA: u16 = 0x40;
const PIT_COMMAND: u16 = 0x43;
const PIT_BASE_FREQ: u32 = 1_193_182;
const PIT_CMD_CH0_LOHI_MODE2: u8 = 0x34;

// PS/2 8042 keyboard/aux controller
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const KB_DATA_PORT: u16 = 0x60;

// IDT geometry & gate attributes
pub(crate) const IDT_ENTRIES: usize = 256;
pub(crate) const IDT_TYPE_INTERRUPT_GATE: u8 = 0x8E; // Present, DPL=0, 64-bit interrupt gate
pub(crate) const IDT_TYPE_USER_INTERRUPT_GATE: u8 = 0xEE; // Present, DPL=3, 64-bit interrupt gate

/// Unhandled vector sentinel passed from default `IDT[48..252]` stub into `rust_irq_dispatch`.
const IRQ_SENTINEL_UNHANDLED: u64 = 0xFF;
/// Dedicated per-CPU Local APIC periodic timer vector (`IDT[0xFE]`).
pub(super) const IRQ_LAPIC_TIMER_SENTINEL: u64 = 254;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

const EMPTY_IDT_ENTRY: IdtEntry = IdtEntry {
    offset_low: 0,
    selector: 0,
    ist: 0,
    type_attr: 0,
    offset_mid: 0,
    offset_high: 0,
    reserved: 0,
};

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

/// Strictly 4 KiB-aligned 256-entry IDT occupying one dedicated page so KPTI can map it R-- + NX
/// without ever sharing a page with writable `.bss` globals (`GDT`, `TSS`, `CPU_LOCALS`).
#[repr(C, align(4096))]
struct AlignedIdt([IdtEntry; IDT_ENTRIES]);

static mut IDT: AlignedIdt = AlignedIdt([EMPTY_IDT_ENTRY; IDT_ENTRIES]);
static TICK_COUNT: AtomicU64 = AtomicU64::new(0);
static NMI_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns `(base_va, byte_len)` of the 4 KiB-aligned hardware IDT table for KPTI mapping.
#[cfg(all(target_os = "none", not(test)))]
pub(crate) unsafe fn idt_table_span() -> (u64, usize) {
    (
        (&raw const IDT.0) as usize as u64,
        core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>(),
    )
}

/// Invokes `f(handler_va)` for every non-zero handler address installed in `IDT[0..256]`.
#[cfg(all(target_os = "none", not(test)))]
pub(crate) unsafe fn for_each_idt_handler_addr(mut f: impl FnMut(u64)) {
    for vec in 0..IDT_ENTRIES {
        let low = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vec].offset_low)) as u64;
        let mid = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vec].offset_mid)) as u64;
        let high = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vec].offset_high)) as u64;
        let addr = low | (mid << 16) | (high << 32);
        if addr != 0 {
            f(addr);
        }
    }
}

/// Returns `(addr, len)` ranges for all naked ISR entry stubs and secondary jump targets
/// (including `isr_irq12`, jumped to by `IDT[44]` `isr_mouse`) that execute before KPTI CR3 switch.
#[cfg(any(all(target_os = "none", not(test)), test))]
pub(crate) fn kpti_entry_code_ranges() -> [(u64, usize); 11] {
    #[cfg(all(target_os = "none", not(test)))]
    let common_exc = exception_trap::isr_common_stub_addr();
    #[cfg(not(all(target_os = "none", not(test))))]
    let common_exc = 0u64;
    [
        (common_exc, 4096),
        (isr_irq_common as *const () as u64, 4096),
        (isr_syscall as *const () as u64, 4096),
        (isr_tlb_shootdown as *const () as u64, 2048),
        (isr_lapic_timer as *const () as u64, 256),
        (isr_spurious as *const () as u64, 256),
        (isr_nmi as *const () as u64, 2048),
        (isr_df as *const () as u64, 2048),
        (isr_mc as *const () as u64, 2048),
        (crate::mouse::get_isr_mouse(), 256),
        (isr_irq12 as *const () as u64, 512),
    ]
}

/// Loads the shared 256-entry IDT into the calling CPU's IDTR (`lidt`).
pub(crate) unsafe fn load_shared_idt() {
    let idt_desc = IdtDescriptor {
        limit: (core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
        base: core::ptr::addr_of!(IDT.0) as u64,
    };
    asm!(
        "lidt [{}]",
        in(reg) &idt_desc,
        options(nostack, preserves_flags)
    );
}

/// Monotonic per-shootdown AP acknowledgment counter incremented atomically by `isr_tlb_shootdown`.
pub(crate) static TLB_SHOOTDOWN_ACK_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    asm!(
        "out dx, al",
        in("dx") port,
        in("al") val,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let result: u8;
    asm!(
        "in al, dx",
        in("dx") port,
        out("al") result,
        options(nomem, nostack, preserves_flags)
    );
    result
}

#[inline(always)]
unsafe fn io_wait() {
    outb(0x80, 0);
}

fn make_idt_entry(handler: u64) -> IdtEntry {
    IdtEntry {
        offset_low: handler as u16,
        selector: 0x08,
        ist: 0,
        type_attr: IDT_TYPE_INTERRUPT_GATE,
        offset_mid: (handler >> 16) as u16,
        offset_high: (handler >> 32) as u32,
        reserved: 0,
    }
}

fn make_idt_entry_ist(handler: u64, ist_index: u8) -> IdtEntry {
    IdtEntry {
        offset_low: handler as u16,
        selector: 0x08,
        ist: ist_index & 0x07,
        type_attr: IDT_TYPE_INTERRUPT_GATE,
        offset_mid: (handler >> 16) as u16,
        offset_high: (handler >> 32) as u32,
        reserved: 0,
    }
}

fn make_idt_entry_user(handler: u64) -> IdtEntry {
    IdtEntry {
        offset_low: handler as u16,
        selector: 0x08,
        ist: 0,
        type_attr: IDT_TYPE_USER_INTERRUPT_GATE,
        offset_mid: (handler >> 16) as u16,
        offset_high: (handler >> 32) as u32,
        reserved: 0,
    }
}

/// Legacy `int 0x80` syscall gate (`IDT[128]`, DPL=3) with paired `swapgs` + KPTI `CR3` switch
/// on CPL=3 transitions, `SMAP` `clac`, `PERF-01` conditional `IA32_FS_BASE` switch, `RFLAGS`
/// sanitization, and routing through [`crate::cpu_local::hr_syscall_entry_dispatch`].
#[unsafe(naked)]
unsafe extern "C" fn isr_syscall() {
    naked_asm!(
        "cld",
        "push rbp",
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "mov rbp, rsp",
        "sub rsp, 16",
        "mov r11, rax",
        // [rbp + 80] = saved CS pushed by CPU on int 0x80
        "mov rax, qword ptr [rbp + 80]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 15f",
        "swapgs",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 16f",
        "mov cr3, rax",
        "16:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 10f",
        "clac",
        "10:",
        "mov rax, qword ptr gs:[16]",
        "test rax, rax",
        "jnz 11f",
        "mov rax, qword ptr [rip + {kernel_fs}]",
        "mov qword ptr gs:[16], rax",
        "11:",
        "mov qword ptr [rbp - 8], rax",
        "test rax, rax",
        "jz 2f",
        "cmp qword ptr gs:[24], rax",
        "je 2f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "jmp 2f",
        "15:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 2f",
        "clac",
        "2:",
        "and rsp, -16",
        "sub rsp, 272",
        "stmxcsr dword ptr [rsp + 256]",
        "mov dword ptr [rsp + 260], 0x1F80",
        "ldmxcsr dword ptr [rsp + 260]",
        "movdqu [rsp + 0], xmm0",
        "movdqu [rsp + 16], xmm1",
        "movdqu [rsp + 32], xmm2",
        "movdqu [rsp + 48], xmm3",
        "movdqu [rsp + 64], xmm4",
        "movdqu [rsp + 80], xmm5",
        "movdqu [rsp + 96], xmm6",
        "movdqu [rsp + 112], xmm7",
        "movdqu [rsp + 128], xmm8",
        "movdqu [rsp + 144], xmm9",
        "movdqu [rsp + 160], xmm10",
        "movdqu [rsp + 176], xmm11",
        "movdqu [rsp + 192], xmm12",
        "movdqu [rsp + 208], xmm13",
        "movdqu [rsp + 224], xmm14",
        "movdqu [rsp + 240], xmm15",
        "sub rsp, 8",
        "push qword ptr [rbp + 16]",
        "mov r9, qword ptr [rbp + 24]",
        "mov r8, qword ptr [rbp + 8]",
        "mov rcx, qword ptr [rbp + 40]",
        "mov rdx, qword ptr [rbp + 48]",
        "mov rsi, qword ptr [rbp + 56]",
        "mov rdi, r11",
        "call {dispatch}",
        "add rsp, 16",
        "movdqu xmm15, [rsp + 240]",
        "movdqu xmm14, [rsp + 224]",
        "movdqu xmm13, [rsp + 208]",
        "movdqu xmm12, [rsp + 192]",
        "movdqu xmm11, [rsp + 176]",
        "movdqu xmm10, [rsp + 160]",
        "movdqu xmm9, [rsp + 144]",
        "movdqu xmm8, [rsp + 128]",
        "movdqu xmm7, [rsp + 112]",
        "movdqu xmm6, [rsp + 96]",
        "movdqu xmm5, [rsp + 80]",
        "movdqu xmm4, [rsp + 64]",
        "movdqu xmm3, [rsp + 48]",
        "movdqu xmm2, [rsp + 32]",
        "movdqu xmm1, [rsp + 16]",
        "movdqu xmm0, [rsp + 0]",
        "and dword ptr [rsp + 256], 0xFFFF",
        "ldmxcsr dword ptr [rsp + 256]",
        "add rsp, 272",
        "cli",
        "mov r11, rax",
        "mov rax, qword ptr [rbp + 80]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 5f",
        "cmp qword ptr gs:[56], 0",
        "jne 12f",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rdx, rax",
        "cmp rdx, qword ptr [rbp - 8]",
        "je 13f",
        "mov rax, rdx",
        "shr rax, 47",
        "jnz 13f",
        "mov qword ptr gs:[24], rdx",
        "jmp 4f",
        "12:",
        "mov rdx, qword ptr [rbp - 8]",
        "13:",
        "mov rax, qword ptr gs:[24]",
        "mov rcx, rax",
        "shr rcx, 47",
        "jz 14f",
        "xor eax, eax",
        "mov qword ptr gs:[24], rax",
        "14:",
        "cmp rax, rdx",
        "je 4f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "4:",
        // Sanitize Ring-3 RFLAGS before iretq (clear IOPL/NT/AC/RF/VM, keep IF=1 | bit1=1)
        "and qword ptr [rbp + 88], 0x00200DD5",
        "or qword ptr [rbp + 88], 0x202",
        "mov rax, qword ptr gs:[0x80]",
        "test rax, rax",
        "jz 17f",
        "mov cr3, rax",
        "17:",
        "swapgs",
        "5:",
        "mov rax, r11",
        "mov rsp, rbp",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rcx",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "iretq",
        dispatch = sym crate::cpu_local::hr_syscall_entry_dispatch,
        kernel_fs = sym crate::paging::KERNEL_FS_BASE_SAVED,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

/// SMP TLB shootdown IPI ISR (`IDT[0xFD]`): KPTI-safe (`swapgs` + `CR3` switch on CPL=3),
/// flushes global (`CR4.PGE`) and non-global (`CR3`) TLB entries, atomically increments
/// `TLB_SHOOTDOWN_ACK_COUNT`, and sends Local APIC EOI.
#[unsafe(naked)]
unsafe extern "C" fn isr_tlb_shootdown() {
    naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        // Stack: [rsp]=rdx, [rsp+8]=rcx, [rsp+16]=rax, [rsp+24]=RIP, [rsp+32]=CS
        "xor edx, edx",
        "mov rax, qword ptr [rsp + 32]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 10f",
        "swapgs",
        "mov edx, 1",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 10f",
        "mov cr3, rax",
        "10:",
        "mov rax, cr4",
        "test rax, 0x80",
        "jz 1f",
        "mov rcx, rax",
        "and rcx, -129",
        "mov cr4, rcx",
        "mov cr4, rax",
        "jmp 2f",
        "1:",
        "mov rax, cr3",
        "mov cr3, rax",
        "2:",
        "lock add qword ptr [rip + {ack}], 1",
        "mov eax, 0xFEE000B0",
        "mov dword ptr [rax], 0",
        "test edx, edx",
        "jz 11f",
        "mov rax, qword ptr gs:[0x80]",
        "test rax, rax",
        "jz 12f",
        "mov cr3, rax",
        "12:",
        "swapgs",
        "11:",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
        ack = sym TLB_SHOOTDOWN_ACK_COUNT,
    );
}

/// Local APIC spurious interrupt ISR (`IDT[0xFF]`): returns immediately without sending EOI.
#[unsafe(naked)]
unsafe extern "C" fn isr_spurious() {
    naked_asm!("iretq");
}

// ─── Unified PIC & Default Hardware IRQ Stubs (IST2) ─────────────────────────

macro_rules! def_irq_stub {
    ($name:ident, $irq_id:literal) => {
        #[unsafe(naked)]
        pub(crate) unsafe extern "C" fn $name() {
            naked_asm!(
                concat!("push ", stringify!($irq_id)),
                "jmp {common}",
                common = sym isr_irq_common,
            );
        }
    };
}

def_irq_stub!(isr_irq0, 0);
def_irq_stub!(isr_irq1, 1);
def_irq_stub!(isr_irq2, 2);
def_irq_stub!(isr_irq3, 3);
def_irq_stub!(isr_irq4, 4);
def_irq_stub!(isr_irq5, 5);
def_irq_stub!(isr_irq6, 6);
def_irq_stub!(isr_irq7, 7);
def_irq_stub!(isr_irq8, 8);
def_irq_stub!(isr_irq9, 9);
def_irq_stub!(isr_irq10, 10);
def_irq_stub!(isr_irq11, 11);
def_irq_stub!(isr_irq12, 12);
def_irq_stub!(isr_irq13, 13);
def_irq_stub!(isr_irq14, 14);
def_irq_stub!(isr_irq15, 15);
def_irq_stub!(isr_lapic_timer, 254);
def_irq_stub!(isr_irq_default, 255);

/// Common hardware IRQ entry/exit stub: performs paired `swapgs` + KPTI `CR3` switch + `SMAP`
/// `clac` + conditional `IA32_FS_BASE` restoration when interrupting CPL=3, saves all 15 GPRs +
/// MXCSR + `xmm0..15`, aligns `%rsp` to 16 bytes, and calls [`rust_irq_dispatch`].
#[unsafe(naked)]
unsafe extern "C" fn isr_irq_common() {
    naked_asm!(
        "cld",
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // Stack: [rsp + 0..120]=15 GPRs, [rsp + 120]=irq_id, [rsp + 128]=RIP, [rsp + 136]=CS
        "xor r12d, r12d",
        "mov rax, qword ptr [rsp + 136]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 10f",
        "swapgs",
        "mov r12d, 1",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 11f",
        "mov cr3, rax",
        "11:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 1f",
        "clac",
        "1:",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rdx, rax",
        "mov r13, rdx",
        "mov rax, qword ptr gs:[16]",
        "test rax, rax",
        "jnz 3f",
        "mov rax, qword ptr [rip + {kernel_fs}]",
        "3:",
        "test rax, rax",
        "jz 2f",
        "cmp rax, r13",
        "je 2f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "jmp 2f",
        "10:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 2f",
        "clac",
        "2:",
        "mov rdi, qword ptr [rsp + 120]",
        "mov rbp, rsp",
        "and rsp, -16",
        "sub rsp, 272",
        "stmxcsr dword ptr [rsp + 256]",
        "mov dword ptr [rsp + 260], 0x1F80",
        "ldmxcsr dword ptr [rsp + 260]",
        "movdqu [rsp + 0], xmm0",
        "movdqu [rsp + 16], xmm1",
        "movdqu [rsp + 32], xmm2",
        "movdqu [rsp + 48], xmm3",
        "movdqu [rsp + 64], xmm4",
        "movdqu [rsp + 80], xmm5",
        "movdqu [rsp + 96], xmm6",
        "movdqu [rsp + 112], xmm7",
        "movdqu [rsp + 128], xmm8",
        "movdqu [rsp + 144], xmm9",
        "movdqu [rsp + 160], xmm10",
        "movdqu [rsp + 176], xmm11",
        "movdqu [rsp + 192], xmm12",
        "movdqu [rsp + 208], xmm13",
        "movdqu [rsp + 224], xmm14",
        "movdqu [rsp + 240], xmm15",
        "call {handler}",
        "movdqu xmm15, [rsp + 240]",
        "movdqu xmm14, [rsp + 224]",
        "movdqu xmm13, [rsp + 208]",
        "movdqu xmm12, [rsp + 192]",
        "movdqu xmm11, [rsp + 176]",
        "movdqu xmm10, [rsp + 160]",
        "movdqu xmm9, [rsp + 144]",
        "movdqu xmm8, [rsp + 128]",
        "movdqu xmm7, [rsp + 112]",
        "movdqu xmm6, [rsp + 96]",
        "movdqu xmm5, [rsp + 80]",
        "movdqu xmm4, [rsp + 64]",
        "movdqu xmm3, [rsp + 48]",
        "movdqu xmm2, [rsp + 32]",
        "movdqu xmm1, [rsp + 16]",
        "movdqu xmm0, [rsp + 0]",
        "and dword ptr [rsp + 256], 0xFFFF",
        "ldmxcsr dword ptr [rsp + 256]",
        "mov rsp, rbp",
        "cli",
        "test r12d, r12d",
        "jz 4f",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rdx, rax",
        "cmp r13, rdx",
        "je 5f",
        "mov rax, r13",
        "mov rdx, r13",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "5:",
        "mov rax, qword ptr gs:[0x80]",
        "test rax, rax",
        "jz 12f",
        "mov cr3, rax",
        "12:",
        "swapgs",
        "4:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 8",
        "iretq",
        handler = sym rust_irq_dispatch,
        kernel_fs = sym crate::paging::KERNEL_FS_BASE_SAVED,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

// ─── Paranoid Critical Exception Stubs (NMI=IST4, #DF=IST1, #MC=IST5) ────────

unsafe extern "C" fn nmi_handler() {
    NMI_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Non-Maskable Interrupt (`IDT[2]`, dedicated `IST4`): paranoid `IA32_GS_BASE` + KPTI `CR3`
/// check so NMI is safe even inside the 1-instruction window between `syscall`/`swapgs` or `cr3`/`sysretq`.
#[unsafe(naked)]
unsafe extern "C" fn isr_nmi() {
    naked_asm!(
        "cld",
        "push rax",
        "push rcx",
        "push rdx",
        "push rdi",
        "push rsi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push rbp",
        "xor r12d, r12d",
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "lea rcx, [rip + {cpu_locals}]",
        "sub rax, rcx",
        "cmp rax, 3072",
        "jb 2f",
        "swapgs",
        "mov r12d, 1",
        "2:",
        "mov r13, cr3",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 4f",
        "cmp rax, r13",
        "je 4f",
        "mov cr3, rax",
        "4:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 1f",
        "clac",
        "1:",
        "mov rbp, rsp",
        "and rsp, -16",
        "call {handler}",
        "mov rsp, rbp",
        "mov rax, cr3",
        "cmp rax, r13",
        "je 5f",
        "mov cr3, r13",
        "5:",
        "test r12d, r12d",
        "jz 3f",
        "swapgs",
        "3:",
        "pop rbp",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rsi",
        "pop rdi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
        handler = sym nmi_handler,
        cpu_locals = sym crate::cpu_local::CPU_LOCALS,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

/// `#DF` Double Fault (`IDT[8]`, dedicated `IST1`): paranoid GS + KPTI CR3 restore + serial diagnostics.
#[unsafe(naked)]
unsafe extern "C" fn isr_df() {
    naked_asm!(
        "cld",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push r11",
        "push r10",
        "push r9",
        "push r8",
        "push rbp",
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push rbx",
        "push rax",
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "lea rcx, [rip + {cpu_locals}]",
        "sub rax, rcx",
        "cmp rax, 3072",
        "jb 3f",
        "swapgs",
        "3:",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 4f",
        "mov cr3, rax",
        "4:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 1f",
        "clac",
        "1:",
        "mov rdi, rsp",
        "mov rsi, [rsp + 120]",
        "mov rdx, [rsp + 128]",
        "mov rcx, [rsp + 136]",
        "mov r8,  [rsp + 152]",
        "and rsp, -16",
        "call {handler}",
        "call {kill}",
        "cli",
        "2: hlt",
        "jmp 2b",
        handler = sym df_handler,
        kill = sym hr_kill_current_thread_wrapper,
        cpu_locals = sym crate::cpu_local::CPU_LOCALS,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

/// `#MC` Machine Check (`IDT[18]`, dedicated `IST5`): paranoid GS + KPTI CR3 restore + fatal halt.
#[unsafe(naked)]
unsafe extern "C" fn isr_mc() {
    naked_asm!(
        "cli",
        "cld",
        "mov rdi, [rsp]",
        "mov rsi, [rsp + 8]",
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "lea rcx, [rip + {cpu_locals}]",
        "sub rax, rcx",
        "cmp rax, 3072",
        "jb 3f",
        "swapgs",
        "3:",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 4f",
        "mov cr3, rax",
        "4:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 1f",
        "clac",
        "1:",
        "and rsp, -16",
        "call {handler}",
        "2: hlt",
        "jmp 2b",
        handler = sym mc_handler,
        cpu_locals = sym crate::cpu_local::CPU_LOCALS,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

/// Print a 64-bit hex value to COM1 serial.
pub(crate) unsafe fn serial_print_hex(_val: u64) {
    #[cfg(not(test))]
    {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for i in (0..16).rev() {
            let digit = ((_val >> (i * 4)) & 0xF) as usize;
            let b = HEX[digit];
            while inb(0x3FD) & 0x20 == 0 {}
            outb(0x3F8, b);
        }
    }
}

/// Print a raw byte slice to COM1 serial.
pub(crate) unsafe fn serial_print_str(_s: &[u8]) {
    #[cfg(not(test))]
    {
        for &b in _s {
            while inb(0x3FD) & 0x20 == 0 {}
            outb(0x3F8, b);
        }
    }
}

#[cfg(test)]
pub(crate) unsafe fn idt_entry_ist(vector: usize) -> u8 {
    core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].ist))
}

#[cfg(test)]
pub(crate) unsafe fn idt_entry_info(vector: usize) -> (u64, u8, u8) {
    let low = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].offset_low)) as u64;
    let mid = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].offset_mid)) as u64;
    let high = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].offset_high)) as u64;
    let ist = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].ist));
    let attr = core::ptr::read_unaligned(core::ptr::addr_of!(IDT.0[vector].type_attr));
    (low | (mid << 16) | (high << 32), ist, attr)
}

#[cfg(target_os = "none")]
core::arch::global_asm!(".weak hr_kill_current_thread");

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static hr_kill_current_thread: *const u8;
}

/// Wrapper invoking `hr_kill_current_thread` (provided by `libc_stubs` when linked).
pub(super) unsafe extern "C" fn hr_kill_current_thread_wrapper() -> ! {
    #[cfg(target_os = "none")]
    {
        let addr = core::ptr::read_volatile(&raw const hr_kill_current_thread) as usize;
        if addr != 0 {
            let func: unsafe extern "C" fn() -> ! = core::mem::transmute(addr);
            func();
        }
        crate::hw_io::halt_loop()
    }
    #[cfg(not(target_os = "none"))]
    loop {
        core::hint::spin_loop();
    }
}

mod exception_trap;
pub(crate) mod idt_pic_pit;

pub use exception_trap::{hr_register_exception_hook, CpuExceptionFrame, ExceptionHookFn};
pub(crate) use exception_trap::{
    overlaps_any_kernel_guard_page, RING0_RECOVERY_STACK, RING0_RECOVERY_STACK_SIZE,
};
pub(crate) use idt_pic_pit::drain_ps2_controller;
pub use idt_pic_pit::*;
use idt_pic_pit::{df_handler, mc_handler, rust_irq_dispatch};
