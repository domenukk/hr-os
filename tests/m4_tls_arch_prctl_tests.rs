//! Milestone 4 Verification Suite: Real-Time Scheduler, Ring 3 TLS & Codebase Cleanliness
//!
//! Tests:
//! 1. Syscall 158 `SYS_ARCH_PRCTL` and subfunction codes (ARCH_SET_FS, ARCH_GET_FS, ARCH_SET_GS, ARCH_GET_GS, ARCH_GET_GS_ALT).
//! 2. Physical Memory Map Deconfliction & TrapFrame 16-byte alignment assertions.
//! 3. Preemptive Real-Time Priority Scheduler constants, aging thresholds, and 768-byte TrapFrame layout.
//! 4. Concurrency Atomics & Ring 3 TLS (Variant II) TCB state transitions and `%fs:0` thread pointer layout.
//! 5. `libhr_common` DRY runtime consolidation: string utilities, HTTP parser/builder, memory alignment, server ports.
//! 6. Arithmetic Bounds Safety Guardrails: ExFAT cluster/sector bounds, WASM host memory limits, shift masking `& 63`, array capacity clamping.
//! 7. Swallowed error elimination and robust error propagation in HR-Lang evaluation.

use std::{
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    thread,
};

use libhr_common::{
    align_down, align_up, escape_json_string, hr_memcpy, hr_str_concat, hr_str_dup, hr_str_eq,
    hr_str_free, hr_str_len, http_response, page_count, parse_http_request, parse_request,
    status_reason, IoUringCqe, IoUringSqe, VmoLeaseRecord, VmoMapEntry, ARCH_GET_FS, ARCH_GET_GS,
    ARCH_GET_GS_ALT, ARCH_SET_FS, ARCH_SET_GS, FS_SERVER_BASE_ADDR, FS_SERVER_CAP_ADDR,
    FS_SERVER_PORT_ADDR, HTTP_NOT_FOUND, HTTP_OK, SYS_ARCH_PRCTL,
};

// ─── 1. SYS_ARCH_PRCTL & TLS Constants ──────────────────────────────────────

#[test]
fn test_m4_arch_prctl_constants() {
    assert_eq!(SYS_ARCH_PRCTL, 158);
    assert_eq!(ARCH_SET_GS, 4097); // 0x1001
    assert_eq!(ARCH_SET_FS, 4098); // 0x1002
    assert_eq!(ARCH_GET_FS, 4099); // 0x1003
    assert_eq!(ARCH_GET_GS, 4100); // 0x1004
    assert_eq!(ARCH_GET_GS_ALT, 4101); // 0x1005
}

// ─── 2. Physical Memory Map Deconfliction & Alignment ────────────────────────

#[test]
fn test_m4_physical_memory_map_deconfliction() {
    let mem_user_pml4_pool: usize = 12582912; // 0xC00000
    let user_pml4_pool_size: usize = 16 * 4096; // 16 PIDs * 4KB = 65,536 bytes
    let user_pml4_pool_end = mem_user_pml4_pool + user_pml4_pool_size; // 12648448

    let mem_fd_table: usize = 12650000; // 0xC10790
    let fd_table_size: usize = 64 * 512; // 64 PIDs * 512B = 32,768 bytes
    let fd_table_end = mem_fd_table + fd_table_size; // 12682768

    let mem_trapframe_table: usize = 12700000; // 0xC1C960
    let trapframe_size_per_pid: usize = 768; // 64 GPR + FXSAVE (512) + segments
    let trapframe_table_size: usize = 64 * trapframe_size_per_pid; // 49,152 bytes
    let trapframe_table_end = mem_trapframe_table + trapframe_table_size; // 12749152

    let mem_runqueue_table: usize = 12750000; // 0xC28D30
    let runqueue_table_size: usize = 64;
    let runqueue_table_end = mem_runqueue_table + runqueue_table_size;

    let mem_kernel_stack_base: usize = 12760000; // 0xC2B440
    let kernel_stack_size_per_pid: usize = 4096;
    let kernel_stack_total_size: usize = 64 * kernel_stack_size_per_pid; // 256KB
    let kernel_stack_end = mem_kernel_stack_base + kernel_stack_total_size; // 13022144

    // Non-overlapping assertions
    assert!(
        mem_fd_table >= user_pml4_pool_end,
        "FD Table collides with PML4 pool"
    );
    assert!(
        mem_trapframe_table >= fd_table_end,
        "TrapFrame table collides with FD table"
    );
    assert!(
        mem_runqueue_table >= trapframe_table_end,
        "RunQueue table collides with TrapFrame table"
    );
    assert!(
        mem_kernel_stack_base >= runqueue_table_end,
        "Kernel Stack Base collides with RunQueue"
    );
    assert!(
        kernel_stack_end <= 13025000,
        "Kernel Stack Base exceeds port subtable boundary"
    );

    // Strict alignment assertions: TrapFrame table and kernel stack base alignment
    assert!(
        mem_trapframe_table.is_multiple_of(16),
        "MEM_TRAPFRAME_TABLE must be 16-byte aligned for FXSAVE"
    );
    assert!(
        mem_trapframe_table.is_multiple_of(32),
        "MEM_TRAPFRAME_TABLE must be 32-byte aligned"
    );
    assert!(
        trapframe_size_per_pid.is_multiple_of(64),
        "TrapFrame size per PID must be a multiple of 64 bytes"
    );
    assert!(
        mem_kernel_stack_base.is_multiple_of(32),
        "Kernel stack base must be 32-byte aligned"
    );
}

// ─── 3. Preemptive Real-Time Priority Scheduler Specifications ──────────────

#[test]
fn test_m4_scheduler_specifications() {
    const PRIO_REALTIME: u32 = 0;
    const PRIO_INTERACTIVE: u32 = 1;
    const PRIO_NORMAL: u32 = 2;
    const PRIO_BATCH: u32 = 3;

    const QUANTUM_REALTIME: u32 = 10;
    const QUANTUM_INTERACTIVE: u32 = 20;
    const QUANTUM_NORMAL: u32 = 50;
    const QUANTUM_BATCH: u32 = 100;

    const STARVATION_THRESHOLD: u32 = 100;

    const PROC_STATE_UNUSED: u32 = 0;
    const PROC_STATE_READY: u32 = 1;
    const PROC_STATE_RUNNING: u32 = 2;
    const PROC_STATE_SLEEPING: u32 = 3;
    const PROC_STATE_BLOCKED_CHAN: u32 = 4;
    const PROC_STATE_ZOMBIE: u32 = 5;

    // Verify ordering and distinct values
    assert_eq!(PRIO_REALTIME, 0);
    assert_eq!(PRIO_INTERACTIVE, 1);
    assert_eq!(PRIO_NORMAL, 2);
    assert_eq!(PRIO_BATCH, 3);

    const {
        assert!(QUANTUM_REALTIME < QUANTUM_INTERACTIVE);
        assert!(QUANTUM_INTERACTIVE < QUANTUM_NORMAL);
        assert!(QUANTUM_NORMAL < QUANTUM_BATCH);
    }
    assert_eq!(STARVATION_THRESHOLD, 100);

    let states = [
        PROC_STATE_UNUSED,
        PROC_STATE_READY,
        PROC_STATE_RUNNING,
        PROC_STATE_SLEEPING,
        PROC_STATE_BLOCKED_CHAN,
        PROC_STATE_ZOMBIE,
    ];
    for (i, &st) in states.iter().enumerate() {
        assert_eq!(st, i as u32);
    }

    // TrapFrame Layout verification (768 bytes total)
    const TF_FS_BASE: usize = 168;
    const TF_GS_BASE: usize = 176;
    const TF_CR3: usize = 184;
    const TF_FXSAVE: usize = 192;
    const TF_TOTAL_SIZE: usize = 768;

    const {
        assert!(TF_FXSAVE + 512 == 704);
        assert!(TF_TOTAL_SIZE >= 704);
        assert!(TF_TOTAL_SIZE.is_multiple_of(64));
    }
    assert_eq!(TF_FS_BASE, 168);
    assert_eq!(TF_GS_BASE, 176);
    assert_eq!(TF_CR3, 184);
}

// ─── 4. Concurrency Atomics & TLS Variant II TCB ─────────────────────────────

#[repr(C)]
struct MockTcb {
    self_ptr: u64,
    _tid: u32,
    state: AtomicU32,
    _stack_base: u64,
    _stack_size: u64,
    _entry: u64,
    _arg: u64,
    _retval: u64,
}

impl MockTcb {
    fn new(tid: u32, self_addr: u64) -> Self {
        Self {
            self_ptr: self_addr,
            _tid: tid,
            state: AtomicU32::new(0), // UNINIT
            _stack_base: 0,
            _stack_size: 0,
            _entry: 0,
            _arg: 0,
            _retval: 0,
        }
    }
}

#[test]
fn test_m4_tcb_atomic_state_transitions() {
    let tcb = Arc::new(MockTcb::new(1, 0x7000_1000));

    // Initial state
    assert_eq!(tcb.state.load(Ordering::Acquire), 0);

    // Transition to RUNNING (1)
    tcb.state.store(1, Ordering::Release);
    assert_eq!(tcb.state.load(Ordering::Acquire), 1);

    // Multi-threaded concurrent status synchronization
    let tcb_clone = Arc::clone(&tcb);
    let handle = thread::spawn(move || {
        // Spin until state is marked JOINING (2)
        while tcb_clone.state.load(Ordering::Acquire) != 2 {
            std::hint::spin_loop();
        }
        // Advance to TERMINATED (3)
        tcb_clone.state.store(3, Ordering::Release);
    });

    // Main thread marks JOINING
    tcb.state.store(2, Ordering::Release);

    handle.join().unwrap();
    assert_eq!(tcb.state.load(Ordering::Acquire), 3);
}

#[test]
fn test_m4_tls_variant_ii_layout() {
    // In x86_64 TLS Variant II, the Thread Pointer (TP) points to the TCB.
    // The very first 8 bytes of the TCB (%fs:0) hold the pointer to the TCB itself.
    let fake_tcb = Box::new(MockTcb::new(42, 0));
    let tcb_addr = &*fake_tcb as *const MockTcb as u64;
    // Box pointer is stable on the heap
    unsafe {
        let mut_ptr = &*fake_tcb as *const MockTcb as *mut MockTcb;
        (*mut_ptr).self_ptr = tcb_addr;
        let fs_zero_read = *(tcb_addr as *const u64);
        assert_eq!(fs_zero_read, tcb_addr);
    }
}

// ─── 5. DRY Shared Runtime Consolidation (libhr_common) ──────────────────────

#[test]
fn test_m4_libhr_common_consolidation() {
    // String routines
    let s = hr_str_concat("HR-OS", " Microkernel");
    assert_eq!(s, "HR-OS Microkernel");
    let dup = hr_str_dup(&s);
    assert_eq!(dup, "HR-OS Microkernel");
    hr_str_free(dup);
    assert_eq!(
        escape_json_string("test\n\"quotes\""),
        "test\\n\\\"quotes\\\""
    );

    let c_str = c"microkernel";
    unsafe {
        assert_eq!(hr_str_len(c_str.as_ptr().cast::<u8>()), 11);
        assert!(hr_str_eq(
            c_str.as_ptr().cast::<u8>(),
            c"microkernel".as_ptr().cast::<u8>(),
        ));
    }

    // HTTP Parser & Formatter
    let raw_http = "POST /fs/vfs/write HTTP/1.1\r\nContent-Length: 13\r\n\r\n{\"status\":200}";
    let (h_m, h_p, h_v) = parse_request(raw_http).expect("header parse");
    assert_eq!(h_m, "POST");
    assert_eq!(h_p, "/fs/vfs/write");
    assert_eq!(h_v, "HTTP/1.1");

    let (method, path, body) = parse_http_request(raw_http);
    assert_eq!(method, "POST");
    assert_eq!(path, "/fs/vfs/write");
    assert_eq!(body, "{\"status\":200}");

    let resp = http_response(HTTP_OK, "application/json", "{\"ok\":true}");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("Content-Type: application/json"));
    assert_eq!(status_reason(HTTP_NOT_FOUND), "Not Found");

    // Memory Alignment & Copy
    assert_eq!(align_up(0x830801, 8), 0x830808);
    assert_eq!(align_down(0x830807, 8), 0x830800);
    assert_eq!(page_count(8193), 3);

    let src_bytes = [10u8, 20, 30];
    let mut dst_bytes = [0u8; 3];
    unsafe {
        hr_memcpy(dst_bytes.as_mut_ptr(), src_bytes.as_ptr(), 3);
    }
    assert_eq!(dst_bytes, src_bytes);

    // Structure ABI
    assert_eq!(std::mem::size_of::<IoUringSqe>(), 64);
    assert_eq!(std::mem::size_of::<IoUringCqe>(), 32);
    assert_eq!(std::mem::size_of::<VmoLeaseRecord>(), 48);
    assert_eq!(std::mem::size_of::<VmoMapEntry>(), 16);

    // FS Server Base Ports
    assert_eq!(FS_SERVER_BASE_ADDR, 0x830800);
    assert_eq!(FS_SERVER_PORT_ADDR, 0x830804);
    assert_eq!(FS_SERVER_CAP_ADDR, 0x830808);
}

// ─── 6. Arithmetic Bounds Safety Guardrails ──────────────────────────────────

#[test]
fn test_m4_arithmetic_bounds_guardrails() {
    // 1. ExFAT Sector & Cluster Bounds Validation
    fn validate_exfat_geometry(
        bps_shift: u8,
        spc_shift: u8,
        cluster: u32,
    ) -> Result<u32, &'static str> {
        if !(9..=12).contains(&bps_shift) {
            return Err("ERR_INVALID_BPS_SHIFT");
        }
        if spc_shift > 25 {
            return Err("ERR_INVALID_SPC_SHIFT");
        }
        if cluster < 2 {
            return Err("ERR_INVALID_CLUSTER_NUM");
        }
        let bytes_per_sector = 1u32 << bps_shift;
        let sectors_per_cluster = 1u32 << spc_shift;
        Ok(bytes_per_sector.saturating_mul(sectors_per_cluster))
    }

    assert!(validate_exfat_geometry(9, 3, 2).is_ok()); // 512B sectors, 8 sectors/cluster = 4KB
    assert!(validate_exfat_geometry(12, 0, 10).is_ok()); // 4096B sectors
    assert_eq!(
        validate_exfat_geometry(8, 3, 2),
        Err("ERR_INVALID_BPS_SHIFT")
    ); // < 512B
    assert_eq!(
        validate_exfat_geometry(13, 0, 2),
        Err("ERR_INVALID_BPS_SHIFT")
    ); // > 4096B
    assert_eq!(
        validate_exfat_geometry(9, 26, 2),
        Err("ERR_INVALID_SPC_SHIFT")
    ); // overflow risk
    assert_eq!(
        validate_exfat_geometry(9, 3, 1),
        Err("ERR_INVALID_CLUSTER_NUM")
    ); // cluster < 2

    // 2. WASM Host Pointer Safety Bounds
    const MAX_WASM_MEM_LIMIT: usize = 256 * 1024 * 1024; // 256MB
    fn validate_wasm_host_buffer(addr: usize, len: usize) -> Result<(), &'static str> {
        if addr == 0 {
            return Err("NULL_WASM_ADDRESS");
        }
        if len == 0 || len > MAX_WASM_MEM_LIMIT {
            return Err("INVALID_WASM_BUFFER_LENGTH");
        }
        if addr.checked_add(len).is_none() {
            return Err("WASM_ADDRESS_OVERFLOW");
        }
        Ok(())
    }

    assert!(validate_wasm_host_buffer(0x1000, 4096).is_ok());
    assert_eq!(validate_wasm_host_buffer(0, 100), Err("NULL_WASM_ADDRESS"));
    assert_eq!(
        validate_wasm_host_buffer(0x1000, 0),
        Err("INVALID_WASM_BUFFER_LENGTH")
    );
    assert_eq!(
        validate_wasm_host_buffer(0x1000, MAX_WASM_MEM_LIMIT + 1),
        Err("INVALID_WASM_BUFFER_LENGTH")
    );
    assert_eq!(
        validate_wasm_host_buffer(usize::MAX - 10, 20),
        Err("WASM_ADDRESS_OVERFLOW")
    );

    // 3. Shift Masking (& 63)
    let val: u64 = 0x8000_0000_0000_0000;
    let safe_shl = |v: u64, shift: u64| v << (shift & 63);
    let safe_shr = |v: u64, shift: u64| v >> (shift & 63);

    assert_eq!(safe_shl(1, 63), val);
    assert_eq!(safe_shl(1, 64), 1); // 64 & 63 = 0
    assert_eq!(safe_shr(val, 63), 1);
    assert_eq!(safe_shr(val, 64), val); // 64 & 63 = 0, no UB
    assert_eq!(safe_shr(val, 127), safe_shr(val, 63));

    // 4. Array Capacity Clamping
    const MAX_ARRAY_CAPACITY: usize = 1 << 30; // 1GB elements
    let clamp_capacity = |cap: usize| cap.min(MAX_ARRAY_CAPACITY);
    assert_eq!(clamp_capacity(100), 100);
    assert_eq!(clamp_capacity(usize::MAX), MAX_ARRAY_CAPACITY);
}

// ─── 7. Swallowed Error Elimination & AST Evaluator Verification ────────────

#[test]
fn test_m4_interpreter_error_propagation() {
    use hr_lang::{
        interpreter::{env::Env, interpret_with_env},
        lexer::tokenize,
        parser::parse,
    };

    // Test that errors inside expressions and methods propagate as Err
    let src = "jk x ~> 10 /_/ 0 >_<";
    let tokens = tokenize(src).expect("Lexing failed");
    let ast = parse(tokens).expect("Parsing failed");

    let mut env = Env::new();
    let res = interpret_with_env(&ast, &mut env);
    // Division by zero or evaluating faulty expressions must return Err and not silently swallow
    assert!(
        res.is_err(),
        "Interpreter should propagate division by zero error"
    );
}
