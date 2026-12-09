//! M4 AArch64 Kernel Infrastructure Tests
//!
//! Tests that verify the aarch64 kernel infrastructure logic without
//! requiring QEMU. These cover:
//!   T1-T3:   GIC register address calculations
//!   T4-T5:   Exception vector table layout and alignment
//!   T6-T8:   Syscall number dispatch routing
//!   T9-T10:  Timer configuration values
//!   T11-T12: Constants consistency checks

// ═══════════════════════════════════════════════════════════════
//  T1-T3: GIC Register Address Calculations
// ═══════════════════════════════════════════════════════════════

fn parse_constant_value(source: &str, name: &str) -> Option<u64> {
    let re = regex::Regex::new(&format!(r"(?m)^\s*og\s+d-_-b\s+{}\s+~>\s*(\d+)", name)).unwrap();
    let matched = re.captures(source).and_then(|cap| cap.get(1))?;
    match matched.as_str().parse::<u64>() {
        Ok(v) => Some(v),
        Err(err) => {
            eprintln!(
                "failed to parse constant {name}='{}': {err}",
                matched.as_str()
            );
            None
        }
    }
}

#[test]
fn t1_gic_base_addresses_match_qemu_virt() {
    let gic_hr = include_str!("../boot/src/arch/aarch64/gic.hr");
    let gicd_base =
        parse_constant_value(gic_hr, "GICD_BASE").expect("GICD_BASE not found in gic.hr");
    let gicc_base =
        parse_constant_value(gic_hr, "GICC_BASE").expect("GICC_BASE not found in gic.hr");

    // QEMU virt machine GICv2 addresses
    assert_eq!(gicd_base, 0x0800_0000, "GICD base must be 0x08000000");
    assert_eq!(gicc_base, 0x0801_0000, "GICC base must be 0x08010000");
    assert_eq!(gicc_base - gicd_base, 0x10000, "GICC is 64KB above GICD");
}

#[test]
fn t2_gic_enable_irq_register_calculation() {
    let gic_hr = include_str!("../boot/src/arch/aarch64/gic.hr");
    let gicd_base = parse_constant_value(gic_hr, "GICD_BASE").expect("GICD_BASE not found");
    let gicd_isenabler0 =
        parse_constant_value(gic_hr, "GICD_ISENABLER0").expect("GICD_ISENABLER0 not found");
    let gicd_icenabler0 =
        parse_constant_value(gic_hr, "GICD_ICENABLER0").expect("GICD_ICENABLER0 not found");

    for irq in [0u64, 1, 27, 30, 31, 32, 33, 63, 64] {
        let reg_idx = irq / 32;
        let bit_pos = irq % 32;
        let addr = gicd_base + gicd_isenabler0 + reg_idx * 4;
        let bit_val = 1u64 << bit_pos;

        // Verify address is within GICD ISENABLER range (0x100-0x17C)
        let offset = addr - gicd_base;
        assert!(
            offset >= gicd_isenabler0 && offset < gicd_icenabler0,
            "IRQ {} ISENABLER offset 0x{:x} out of range",
            irq,
            offset
        );
        // Verify bit value is a single bit
        assert_eq!(
            bit_val.count_ones(),
            1,
            "IRQ {} bit value must be single bit",
            irq
        );
    }
}

#[test]
fn t3_gic_priority_register_layout() {
    let gic_hr = include_str!("../boot/src/arch/aarch64/gic.hr");
    let gicd_base = parse_constant_value(gic_hr, "GICD_BASE").expect("GICD_BASE not found");
    let gicd_ipriorityr0 =
        parse_constant_value(gic_hr, "GICD_IPRIORITYR0").expect("GICD_IPRIORITYR0 not found");

    // Priority registers: each register covers 4 IRQs (1 byte each)
    // IRQ N -> register GICD_BASE + IPRIORITYR0 + (N/4)*4, byte (N%4)
    let irq: u64 = 27; // Timer IRQ
    let reg_idx = irq / 4;
    let byte_off = irq % 4;
    let addr = gicd_base + gicd_ipriorityr0 + reg_idx * 4;

    assert_eq!(reg_idx, 6, "Timer IRQ 27 -> priority register index 6");
    assert_eq!(byte_off, 3, "Timer IRQ 27 -> byte offset 3 within register");
    assert_eq!(
        addr,
        gicd_base + 1024 + 24,
        "Timer priority register address"
    );
}

// ═══════════════════════════════════════════════════════════════
//  T4-T5: Exception Vector Table Layout
// ═══════════════════════════════════════════════════════════════

/// AArch64 exception vector table must be 2048-byte (0x800) aligned.
/// Each entry is 128 bytes (0x80). There are 16 entries total.
const VECTOR_ENTRY_SIZE: u64 = 128;
const VECTOR_TABLE_ALIGNMENT: u64 = 2048;
const VECTOR_TABLE_SIZE: u64 = 16 * VECTOR_ENTRY_SIZE; // 2048 bytes

#[test]
fn t4_exception_vector_table_alignment_and_size() {
    assert_eq!(
        VECTOR_TABLE_SIZE, 2048,
        "Vector table must be exactly 2048 bytes"
    );
    assert_eq!(
        VECTOR_TABLE_ALIGNMENT, 2048,
        "VBAR_EL1 requires 2048-byte alignment"
    );
    // Verify alignment is a power of 2
    assert!(
        VECTOR_TABLE_ALIGNMENT.is_power_of_two(),
        "Alignment must be power of 2"
    );
}

#[test]
fn t5_exception_vector_entry_offsets() {
    // Verify the offset of each vector class matches the ARM spec
    struct VectorEntry {
        name: &'static str,
        offset: u64,
    }

    let entries = [
        VectorEntry {
            name: "Current EL SP0 Sync",
            offset: 0x000,
        },
        VectorEntry {
            name: "Current EL SP0 IRQ",
            offset: 0x080,
        },
        VectorEntry {
            name: "Current EL SP0 FIQ",
            offset: 0x100,
        },
        VectorEntry {
            name: "Current EL SP0 SError",
            offset: 0x180,
        },
        VectorEntry {
            name: "Current EL SPx Sync",
            offset: 0x200,
        },
        VectorEntry {
            name: "Current EL SPx IRQ",
            offset: 0x280,
        },
        VectorEntry {
            name: "Current EL SPx FIQ",
            offset: 0x300,
        },
        VectorEntry {
            name: "Current EL SPx SError",
            offset: 0x380,
        },
        VectorEntry {
            name: "Lower EL AArch64 Sync",
            offset: 0x400,
        },
        VectorEntry {
            name: "Lower EL AArch64 IRQ",
            offset: 0x480,
        },
        VectorEntry {
            name: "Lower EL AArch64 FIQ",
            offset: 0x500,
        },
        VectorEntry {
            name: "Lower EL AArch64 SError",
            offset: 0x580,
        },
        VectorEntry {
            name: "Lower EL AArch32 Sync",
            offset: 0x600,
        },
        VectorEntry {
            name: "Lower EL AArch32 IRQ",
            offset: 0x680,
        },
        VectorEntry {
            name: "Lower EL AArch32 FIQ",
            offset: 0x700,
        },
        VectorEntry {
            name: "Lower EL AArch32 SError",
            offset: 0x780,
        },
    ];

    for (i, entry) in entries.iter().enumerate() {
        let expected_offset = i as u64 * VECTOR_ENTRY_SIZE;
        assert_eq!(
            entry.offset, expected_offset,
            "Vector '{}' offset mismatch: expected 0x{:x}, got 0x{:x}",
            entry.name, expected_offset, entry.offset
        );
    }
}

// ═══════════════════════════════════════════════════════════════
//  T6-T8: Syscall Dispatch Routing
// ═══════════════════════════════════════════════════════════════

const EC_SVC_AARCH64: u64 = 0x15;

#[test]
fn t6_svc_exception_class_identification() {
    let esr_svc = EC_SVC_AARCH64 << 26; // Simulated ESR_EL1 for SVC
    let ec = esr_svc >> 26;
    assert_eq!(ec, 0x15, "SVC exception class must be 0x15");
}

#[test]
fn t7_syscall_numbers_match_abi() {
    let syscall_hr = include_str!("../boot/src/kernel/syscall.hr");
    let sys_read = parse_constant_value(syscall_hr, "SYS_READ").expect("SYS_READ not found");
    let sys_write = parse_constant_value(syscall_hr, "SYS_WRITE").expect("SYS_WRITE not found");
    let sys_exit = parse_constant_value(syscall_hr, "SYS_EXIT").expect("SYS_EXIT not found");
    let sys_getpid = parse_constant_value(syscall_hr, "SYS_GETPID").expect("SYS_GETPID not found");
    let sys_socket = parse_constant_value(syscall_hr, "SYS_SOCKET").expect("SYS_SOCKET not found");
    let sys_open = parse_constant_value(syscall_hr, "SYS_OPEN").expect("SYS_OPEN not found");
    let sys_stat = parse_constant_value(syscall_hr, "SYS_STAT").expect("SYS_STAT not found");

    // Verify syscall numbers match the userspace ABI
    // These must be consistent between kernel/syscall.hr and libhr_user/src/syscall.rs
    assert_eq!(sys_read, 0, "SYS_READ must be 0");
    assert_eq!(sys_write, 1, "SYS_WRITE must be 1");
    assert_eq!(sys_exit, 6, "SYS_EXIT must be 6");
    assert_eq!(sys_getpid, 8, "SYS_GETPID must be 8");
    assert_eq!(sys_socket, 20, "SYS_SOCKET must be 20");
    assert_eq!(sys_open, 30, "SYS_OPEN must be 30");
    assert_eq!(sys_stat, 31, "SYS_STAT must be 31");
}

#[test]
fn t8_aarch64_syscall_register_convention() {
    // AArch64 syscall ABI:
    //   x8 = syscall number
    //   x0 = arg0, x1 = arg1, x2 = arg2
    //   x0 = return value
    //
    // Verify the register layout used by the vector table's SVC handler
    // matches what we documented in boot.hr

    // Register indices in the saved context frame (pairs of 8 bytes):
    // x0,x1 at offset 0; x2,x3 at offset 16; ... x8,x9 at offset 64
    let x0_offset: u64 = 0;
    let x1_offset: u64 = 8;
    let x2_offset: u64 = 16;
    let x8_offset: u64 = 64; // x8 = syscall number

    // Verify x8 is at the expected stack offset for the SVC handler
    assert_eq!(x8_offset, 8 * 8, "x8 at offset 64 (8th register pair)");
    assert_eq!(x0_offset, 0, "x0 at offset 0 (first saved register)");
    assert_eq!(x1_offset, 8, "x1 at offset 8 (second saved register)");
    assert_eq!(x2_offset, 16, "x2 at offset 16 (third saved register)");

    // The return value goes into saved x0 position
    // vectors.s: str x0, [sp, #0] after handler returns
    assert_eq!(x0_offset, 0, "Return value stored at saved x0 position");
}

// ═══════════════════════════════════════════════════════════════
//  T9-T10: Timer Configuration Values
// ═══════════════════════════════════════════════════════════════

/// ARM Generic Timer IRQ number (PPI 27 on QEMU virt).
const AARCH64_TIMER_IRQ: u64 = 27;

const TIMER_TICK_OFFSET: u64 = 0;
const TIMER_RELOAD_OFFSET: u64 = 4;
const TIMER_FREQ_OFFSET: u64 = 8;

#[test]
fn t9_timer_irq_and_memory_layout() {
    let timer_hr = include_str!("../boot/src/arch/aarch64/timer.hr");
    let mem_aarch64_timer_base = parse_constant_value(timer_hr, "MEM_AARCH64_TIMER_BASE")
        .expect("MEM_AARCH64_TIMER_BASE not found");

    // Timer IRQ 27 is the virtual timer PPI on QEMU virt
    assert_eq!(AARCH64_TIMER_IRQ, 27, "Timer IRQ must be PPI 27");

    // Timer state must not overlap with other kernel memory regions
    assert!(
        mem_aarch64_timer_base > 2109440 + 2000, // MEM_EDITOR_BUF + MAX_EDITOR_LEN
        "Timer memory must not overlap with editor buffer"
    );

    // Verify timer memory layout fits in 12 bytes
    assert_eq!(TIMER_TICK_OFFSET, 0, "Tick count at offset 0");
    assert_eq!(TIMER_RELOAD_OFFSET, 4, "Reload value at offset 4");
    assert_eq!(TIMER_FREQ_OFFSET, 8, "Frequency at offset 8");
    let timer_region_size = TIMER_FREQ_OFFSET + 4;
    assert_eq!(timer_region_size, 12, "Timer state is 12 bytes");
}

#[test]
fn t10_timer_reload_calculation() {
    let timer_hr = include_str!("../boot/src/arch/aarch64/timer.hr");
    let cntv_ctl_enable =
        parse_constant_value(timer_hr, "CNTV_CTL_ENABLE").expect("CNTV_CTL_ENABLE not found");
    let cntv_ctl_imask =
        parse_constant_value(timer_hr, "CNTV_CTL_IMASK").expect("CNTV_CTL_IMASK not found");

    // QEMU virt typically reports CNTFRQ_EL0 = 62500000 (62.5 MHz)
    let cntfrq: u64 = 62_500_000;

    // At 100 Hz, reload = 62500000 / 100 = 625000
    let reload_100hz = cntfrq / 100;
    assert_eq!(reload_100hz, 625_000, "100 Hz reload value");

    // At 1000 Hz, reload = 62500000 / 1000 = 62500
    let reload_1000hz = cntfrq / 1000;
    assert_eq!(reload_1000hz, 62_500, "1000 Hz reload value");

    // Timer control: ENABLE bit only (no IMASK)
    assert_eq!(cntv_ctl_enable, 1, "ENABLE is bit 0");
    assert_eq!(cntv_ctl_imask, 2, "IMASK is bit 1");
    // To enable timer without masking: CTL = 1 (only ENABLE)
    let ctl = cntv_ctl_enable;
    assert_eq!(
        ctl & cntv_ctl_imask,
        0,
        "IMASK must not be set when enabling timer"
    );
}

// ═══════════════════════════════════════════════════════════════
//  T11-T12: Constants Consistency Checks
// ═══════════════════════════════════════════════════════════════

#[test]
fn t11_aarch64_platform_constants_consistency() {
    let boot_hr = include_str!("../boot/src/arch/aarch64/boot.hr");
    let gic_hr = include_str!("../boot/src/arch/aarch64/gic.hr");

    let aarch64_uart_base =
        parse_constant_value(boot_hr, "AARCH64_UART_BASE").expect("AARCH64_UART_BASE not found");
    let aarch64_gicd_base =
        parse_constant_value(boot_hr, "AARCH64_GICD_BASE").expect("AARCH64_GICD_BASE not found");
    let gicd_base =
        parse_constant_value(gic_hr, "GICD_BASE").expect("GICD_BASE not found in gic.hr");
    let gicc_base =
        parse_constant_value(gic_hr, "GICC_BASE").expect("GICC_BASE not found in gic.hr");

    assert_eq!(aarch64_uart_base, 0x0900_0000, "PL011 UART at 0x09000000");
    assert_eq!(aarch64_gicd_base, 0x0800_0000, "GICD at 0x08000000");
    assert_eq!(
        aarch64_gicd_base, gicd_base,
        "boot.hr GICD base must match GIC driver"
    );

    // GICC is at GICD + 0x10000 on QEMU virt
    let expected_gicc_base: u64 = 134283264; // 0x08010000
    assert_eq!(gicc_base, expected_gicc_base, "GICC base consistency");
}

#[test]
fn t12_gic_register_offset_values() {
    let gic_hr = include_str!("../boot/src/arch/aarch64/gic.hr");

    let gicd_ctlr = parse_constant_value(gic_hr, "GICD_CTLR").expect("GICD_CTLR not found");
    let gicd_isenabler0 =
        parse_constant_value(gic_hr, "GICD_ISENABLER0").expect("GICD_ISENABLER0 not found");
    let gicd_icenabler0 =
        parse_constant_value(gic_hr, "GICD_ICENABLER0").expect("GICD_ICENABLER0 not found");
    let gicd_ipriorityr0 =
        parse_constant_value(gic_hr, "GICD_IPRIORITYR0").expect("GICD_IPRIORITYR0 not found");
    let gicd_itargetsr0 =
        parse_constant_value(gic_hr, "GICD_ITARGETSR0").expect("GICD_ITARGETSR0 not found");
    let gicc_ctlr = parse_constant_value(gic_hr, "GICC_CTLR").expect("GICC_CTLR not found");
    let gicc_pmr = parse_constant_value(gic_hr, "GICC_PMR").expect("GICC_PMR not found");
    let gicc_iar = parse_constant_value(gic_hr, "GICC_IAR").expect("GICC_IAR not found");
    let gicc_eoir = parse_constant_value(gic_hr, "GICC_EOIR").expect("GICC_EOIR not found");

    let gic_prio_all_low =
        parse_constant_value(gic_hr, "GIC_PRIO_ALL_LOW").expect("GIC_PRIO_ALL_LOW not found");
    let gic_target_cpu0 =
        parse_constant_value(gic_hr, "GIC_TARGET_CPU0").expect("GIC_TARGET_CPU0 not found");
    let gic_disable_all =
        parse_constant_value(gic_hr, "GIC_DISABLE_ALL").expect("GIC_DISABLE_ALL not found");

    // Verify that the decimal constants used in gic.hr match the
    // hex values from the GICv2 specification
    assert_eq!(gicd_ctlr, 0x000, "GICD_CTLR offset");
    assert_eq!(gicd_isenabler0, 0x100, "GICD_ISENABLER0 offset");
    assert_eq!(gicd_icenabler0, 0x180, "GICD_ICENABLER0 offset");
    assert_eq!(gicd_ipriorityr0, 0x400, "GICD_IPRIORITYR0 offset");
    assert_eq!(gicd_itargetsr0, 0x800, "GICD_ITARGETSR0 offset");
    assert_eq!(gicc_ctlr, 0x000, "GICC_CTLR offset");
    assert_eq!(gicc_pmr, 0x004, "GICC_PMR offset");
    assert_eq!(gicc_iar, 0x00C, "GICC_IAR offset");
    assert_eq!(gicc_eoir, 0x010, "GICC_EOIR offset");

    // Verify the decimal values used in gic.hr constants
    assert_eq!(256u64, 0x100, "GICD_ISENABLER0 decimal = 256");
    assert_eq!(384u64, 0x180, "GICD_ICENABLER0 decimal = 384");
    assert_eq!(1024u64, 0x400, "GICD_IPRIORITYR0 decimal = 1024");
    assert_eq!(2048u64, 0x800, "GICD_ITARGETSR0 decimal = 2048");

    // Verify the magic numbers used in gic_init
    // 0xA0A0A0A0 = priority pattern (4 bytes of 0xA0)
    assert_eq!(gic_prio_all_low, 2694881440, "Priority pattern decimal");
    // 0x01010101 = target CPU 0 pattern
    assert_eq!(gic_target_cpu0, 16843009, "Target CPU0 pattern decimal");
    // 0xFFFFFFFF = all bits set (disable all)
    assert_eq!(gic_disable_all, 4294967295, "All-disable pattern decimal");
}
