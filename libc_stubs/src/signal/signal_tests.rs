//! Unit and regression tests for glibc `x86_64` `sigaction`, `sigset_t`, `sigaltstack`,
//! `%fs` TLS base enforcement/restoration, and `IST3` synchronous trap delivery.

use core::sync::atomic::AtomicUsize;

use super::*;

const WASM_CODE_BASE: usize = 0x0000_0080_2000_0000;
const WASM_CODE_END: usize = 0x0000_0080_2001_0000;
const WASM_TRAP_TRAMPOLINE: usize = 0x0000_0080_2000_FF00;

static LAST_SEEN_RBP: AtomicUsize = AtomicUsize::new(0);
static LAST_SEEN_RSP: AtomicUsize = AtomicUsize::new(0);
static LAST_SEEN_SI_ADDR: AtomicUsize = AtomicUsize::new(0);
static LAST_SEEN_SI_CODE: AtomicUsize = AtomicUsize::new(0);
static RECURSIVE_CALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static HANDLER_ACTUAL_RSP: AtomicUsize = AtomicUsize::new(0);
static FS_SEEN_IN_HANDLER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

static mut PREV_SEGV_ACTION: LinuxSigAction = LinuxSigAction::default_dfl();
static mut PREV_ILL_ACTION: LinuxSigAction = LinuxSigAction::default_dfl();

struct SignalTestCleanupGuard {
    slot: usize,
    prev_slot: usize,
    prev_tcb_fs: u64,
}

impl Drop for SignalTestCleanupGuard {
    fn drop(&mut self) {
        unsafe {
            crate::pthread::TCB[self.slot].fs_base = self.prev_tcb_fs;
            crate::pthread::CURRENT_SLOT = self.prev_slot;
            write_active_fs_base(0);
            reset_signal_state_for_test();
        }
    }
}

fn blank_exception_frame() -> CpuExceptionFrame {
    CpuExceptionFrame {
        fxsave_area: [0; 512],
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rdi: 0,
        rsi: 0,
        rbp: 0,
        rbx: 0,
        rdx: 0,
        rax: 0,
        rcx: 0,
        _pad: 0,
        cr2: 0,
        trapno: 0,
        err_code: 0,
        rip: 0,
        cs: 0x08,
        rflags: 0x246,
        rsp: 0x953F_FD00,
        ss: 0x10,
    }
}

unsafe fn reset_signal_state_for_test() {
    let _lock = SigTableLockGuard::acquire();
    SIGACTIONS = [LinuxSigAction::default_dfl(); SIG_TABLE_LEN];
    THREAD_ALTSTACKS = [StackT::disabled(); MAX_THREADS];
    THREAD_SIG_DEPTH = [0; MAX_THREADS];
    THREAD_SIG_ACTIVE_MASK = [0; MAX_THREADS];
    THREAD_ON_ALTSTACK = [false; MAX_THREADS];
}

unsafe extern "C" fn mock_spidermonkey_wasm_trap_handler(
    signum: i32,
    info_ptr: *mut LinuxSigInfo,
    ctx_ptr: *mut c_void,
) {
    let raw_ctx = ctx_ptr.cast::<u8>();
    let rbp = *(raw_ctx.add(120).cast::<i64>()) as usize;
    let rsp = *(raw_ctx.add(160).cast::<i64>()) as usize;
    let pc = *(raw_ctx.add(168).cast::<i64>()) as usize;
    let fpregs_ptr = *(raw_ctx.add(224).cast::<usize>());
    assert_eq!(fpregs_ptr, raw_ctx.add(424) as usize);

    let info = &*info_ptr;
    LAST_SEEN_RBP.store(rbp, Ordering::Release);
    LAST_SEEN_RSP.store(rsp, Ordering::Release);
    LAST_SEEN_SI_ADDR.store(info.si_addr, Ordering::Release);
    LAST_SEEN_SI_CODE.store(info.si_code as usize, Ordering::Release);

    if (WASM_CODE_BASE..WASM_CODE_END).contains(&pc) {
        *(raw_ctx.add(168).cast::<i64>()) = WASM_TRAP_TRAMPOLINE as i64;
        *(raw_ctx.add(40 + REG_RAX * 8).cast::<i64>()) = 0x1337_CAFE;
        *raw_ctx.add(424 + 160) = 0x7E;
    } else {
        let prev_ptr = if signum == SIGSEGV {
            (&raw const PREV_SEGV_ACTION).cast::<u8>()
        } else {
            (&raw const PREV_ILL_ACTION).cast::<u8>()
        };
        let rc = sigaction(signum, prev_ptr, core::ptr::null_mut());
        assert_eq!(rc, 0);
    }
}

unsafe extern "C" fn mock_recursive_faulting_handler(
    _signum: i32,
    _info_ptr: *mut LinuxSigInfo,
    _ctx_ptr: *mut c_void,
) {
    let prev_cnt = RECURSIVE_CALL_COUNT.fetch_add(1, Ordering::AcqRel);
    if prev_cnt == 0 {
        HANDLER_ACTUAL_RSP.store(crate::get_sp(), Ordering::Release);
    }
    let mut nested = blank_exception_frame();
    nested.trapno = TRAP_PF;
    nested.cr2 = 0xDEAD_0000;
    nested.rip = 0x0040_9999;
    nested.rsp = 0x0070_0000;
    let rc = libc_exception_signal_bridge(&mut nested);
    assert_eq!(rc, 0);
}

unsafe extern "C" fn mock_tls_checking_trap_handler(
    _signum: i32,
    _info_ptr: *mut LinuxSigInfo,
    ctx_ptr: *mut c_void,
) {
    FS_SEEN_IN_HANDLER.store(read_active_fs_base(), Ordering::Release);
    write_active_fs_base(0xDEAD_BEEF_0000);
    let raw_ctx = ctx_ptr.cast::<u8>();
    *(raw_ctx.add(168).cast::<i64>()) = WASM_TRAP_TRAMPOLINE as i64;
}

#[test]
fn test_glibc_x86_64_signal_abi_layouts_and_sigaltstack_validation() {
    let _guard = crate::test_mocks::lock_test();
    assert_eq!(core::mem::size_of::<LinuxSigAction>(), 152);
    assert_eq!(core::mem::offset_of!(LinuxSigAction, sa_flags), 136);
    assert_eq!(core::mem::size_of::<StackT>(), 24);
    assert_eq!(core::mem::size_of::<LinuxSigInfo>(), 128);
    assert_eq!(core::mem::offset_of!(LinuxSigInfo, si_addr), 16);
    assert_eq!(core::mem::size_of::<LinuxUContext>(), 968);
    assert_eq!(
        core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RBP * 8,
        120
    );
    assert_eq!(
        core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RSP * 8,
        160
    );
    assert_eq!(
        core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RIP * 8,
        168
    );
    assert_eq!(SA_SIGINFO | SA_NODEFER | SA_ONSTACK, 0x4800_0004);

    unsafe {
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = 0;

        let mut old_ss = StackT {
            ss_sp: 99,
            ss_flags: 0,
            _pad: 0,
            ss_size: 99,
        };
        assert_eq!(
            sigaltstack(core::ptr::null(), (&raw mut old_ss).cast::<u8>()),
            0
        );
        assert_eq!(old_ss.ss_flags, SS_DISABLE);

        let too_small = StackT {
            ss_sp: 0x9000_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 1024,
        };
        assert_eq!(
            sigaltstack((&raw const too_small).cast::<u8>(), core::ptr::null_mut()),
            -1
        );
        assert_eq!(*crate::__errno_location(), ENOMEM);

        let valid_ss = StackT {
            ss_sp: 0x9000_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        assert_eq!(
            sigaltstack(
                (&raw const valid_ss).cast::<u8>(),
                (&raw mut old_ss).cast::<u8>()
            ),
            0
        );
        assert_eq!(old_ss.ss_flags, SS_DISABLE);

        let mut cur_ss = StackT::disabled();
        assert_eq!(
            sigaltstack(core::ptr::null(), (&raw mut cur_ss).cast::<u8>()),
            0
        );
        assert_eq!(cur_ss.ss_sp, 0x9000_0000);
        assert_eq!(cur_ss.ss_size, 16384);
        assert_eq!(cur_ss.ss_flags, 0);

        // Reject SIGKILL (9) and SIGSTOP (19) installation
        let act = LinuxSigAction::default_dfl();
        assert_eq!(
            sigaction(
                SIGKILL,
                (&raw const act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            -1
        );
        assert_eq!(*crate::__errno_location(), EINVAL);
        assert_eq!(
            sigaction(
                SIGSTOP,
                (&raw const act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            -1
        );
        assert_eq!(signal(SIGKILL, SIG_IGN), SIG_ERR);
    }
}

#[test]
fn test_spidermonkey_wasm_trap_handler_pf_ud_recovery_and_non_wasm_fallthrough() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = 1;

        let prev_sentinel = signal(SIGSEGV, SIG_IGN);
        assert_eq!(prev_sentinel, SIG_DFL);

        let wasm_act = LinuxSigAction {
            sa_handler: mock_spidermonkey_wasm_trap_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: 0x4800_0004,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const wasm_act).cast::<u8>(),
                (&raw mut PREV_SEGV_ACTION).cast::<u8>(),
            ),
            0
        );
        assert_eq!(
            core::ptr::read(&raw const PREV_SEGV_ACTION.sa_handler),
            SIG_IGN
        );
        PREV_SEGV_ACTION.sa_handler = SIG_DFL;

        assert_eq!(
            sigaction(
                SIGILL,
                (&raw const wasm_act).cast::<u8>(),
                (&raw mut PREV_ILL_ACTION).cast::<u8>(),
            ),
            0
        );
        assert_eq!(
            core::ptr::read(&raw const PREV_ILL_ACTION.sa_handler),
            SIG_DFL
        );

        // 1. Wasm OOB memory access (#PF -> SIGSEGV, SEGV_MAPERR = 1) redirects RIP to trampoline
        let mut pf_frame = blank_exception_frame();
        pf_frame.trapno = TRAP_PF;
        pf_frame.err_code = 0; // not-present guard page -> SEGV_MAPERR
        pf_frame.cr2 = 0x0000_0090_8000_0004;
        pf_frame.rip = (WASM_CODE_BASE + 0x124) as u64;
        pf_frame.rbp = 0x953F_FE00;
        pf_frame.rsp = 0x953F_FD80;
        pf_frame.r12 = 0xAABB_CCDD_EEFF_0011;
        pf_frame.fxsave_area[32] = 0x5A;

        assert_eq!(libc_exception_signal_bridge(&mut pf_frame), 1);
        assert_eq!(pf_frame.rip, WASM_TRAP_TRAMPOLINE as u64);
        assert_eq!(pf_frame.rax, 0x1337_CAFE);
        assert_eq!(pf_frame.r12, 0xAABB_CCDD_EEFF_0011);
        assert_eq!(pf_frame.fxsave_area[32], 0x5A);
        assert_eq!(pf_frame.fxsave_area[160], 0x7E);
        assert_eq!(LAST_SEEN_RBP.load(Ordering::Acquire), 0x953F_FE00);
        assert_eq!(LAST_SEEN_RSP.load(Ordering::Acquire), 0x953F_FD80);
        assert_eq!(
            LAST_SEEN_SI_ADDR.load(Ordering::Acquire),
            0x0000_0090_8000_0004
        );
        assert_eq!(
            LAST_SEEN_SI_CODE.load(Ordering::Acquire),
            SEGV_MAPERR as usize
        );

        // 2. Wasm ud2 trap (#UD -> SIGILL, ILL_ILLOPN = 2) redirects RIP to trampoline
        let mut ud_frame = blank_exception_frame();
        ud_frame.trapno = TRAP_UD;
        ud_frame.rip = (WASM_CODE_BASE + 0x280) as u64;
        ud_frame.rbp = 0x953F_FC00;
        ud_frame.rsp = 0x953F_FB90;
        assert_eq!(libc_exception_signal_bridge(&mut ud_frame), 1);
        assert_eq!(ud_frame.rip, WASM_TRAP_TRAMPOLINE as u64);
        assert_eq!(
            LAST_SEEN_SI_ADDR.load(Ordering::Acquire),
            WASM_CODE_BASE + 0x280
        );
        assert_eq!(
            LAST_SEEN_SI_CODE.load(Ordering::Acquire),
            ILL_ILLOPN as usize
        );

        // 3. Non-Wasm crash: handler restores SIG_DFL without changing RIP -> returns 0 (no infinite loop!)
        let mut crash_frame = blank_exception_frame();
        crash_frame.trapno = TRAP_PF;
        crash_frame.err_code = 0x2 | 0x1; // write protection fault -> SEGV_ACCERR = 2
        crash_frame.cr2 = 0x0000_DEAD;
        crash_frame.rip = 0x0040_5500;
        crash_frame.rsp = 0x953F_FA00;
        assert_eq!(libc_exception_signal_bridge(&mut crash_frame), 0);
        assert_eq!(
            LAST_SEEN_SI_CODE.load(Ordering::Acquire),
            SEGV_ACCERR as usize
        );
        assert_eq!(SIGACTIONS[(SIGSEGV - 1) as usize].sa_handler, SIG_DFL);

        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = 0;
    }
}

#[test]
fn test_signal_reentrancy_ring3_isolation_and_trap_mapping() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = 2;

        let mut crash_frame = blank_exception_frame();
        crash_frame.trapno = TRAP_PF;
        crash_frame.cr2 = 0x0000_DEAD;
        crash_frame.rip = 0x0040_5500;
        crash_frame.rsp = 0x953F_FA00;

        // 1. Re-entrancy guard: handler without SA_NODEFER (or exceeding max depth) never loops infinitely
        RECURSIVE_CALL_COUNT.store(0, Ordering::Release);
        let rec_act = LinuxSigAction {
            sa_handler: mock_recursive_faulting_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const rec_act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        assert_eq!(libc_exception_signal_bridge(&mut crash_frame), 0);
        assert_eq!(RECURSIVE_CALL_COUNT.load(Ordering::Acquire), 1);

        // 2a. Without SA_ONSTACK + ALTSTACK, single-depth IST3 guard caps at depth 1 even with SA_NODEFER!
        RECURSIVE_CALL_COUNT.store(0, Ordering::Release);
        let rec_nodefer_act = LinuxSigAction {
            sa_handler: mock_recursive_faulting_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const rec_nodefer_act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        assert_eq!(libc_exception_signal_bridge(&mut crash_frame), 0);
        assert_eq!(RECURSIVE_CALL_COUNT.load(Ordering::Acquire), 1);

        // 2b. With SA_ONSTACK | SA_NODEFER and an enabled sigaltstack, outer handler pivots RSP onto ALTSTACK and caps at 2!
        let mut alt_backing = std::vec![0u8; 32768];
        let alt_base = alt_backing.as_mut_ptr() as usize;
        let alt_end = alt_base + alt_backing.len();
        let alt_ss = StackT {
            ss_sp: alt_base,
            ss_flags: 0,
            _pad: 0,
            ss_size: alt_backing.len(),
        };
        assert_eq!(
            sigaltstack((&raw const alt_ss).cast::<u8>(), core::ptr::null_mut()),
            0
        );
        RECURSIVE_CALL_COUNT.store(0, Ordering::Release);
        HANDLER_ACTUAL_RSP.store(0, Ordering::Release);
        let rec_onstack_act = LinuxSigAction {
            sa_handler: mock_recursive_faulting_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER | SA_ONSTACK,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const rec_onstack_act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        assert_eq!(libc_exception_signal_bridge(&mut crash_frame), 0);
        // Single-depth IST3 guard rejects nested re-entry even on SA_ONSTACK so outer
        // CpuExceptionFrame on TSS.ist3 can never be overwritten.
        assert_eq!(RECURSIVE_CALL_COUNT.load(Ordering::Acquire), 1);
        assert!(!is_in_signal_dispatch());
        let observed_rsp = HANDLER_ACTUAL_RSP.load(Ordering::Acquire);
        assert!(
            (alt_base..alt_end).contains(&observed_rsp),
            "SA_ONSTACK handler RSP ({observed_rsp:#x}) must pivot inside ALTSTACK [{alt_base:#x}, {alt_end:#x})"
        );
        // If a fault arrives while SIG_LOCK is already held on the same CPU, bridge fails closed (0) without deadlocking.
        {
            let _held = SigTableLockGuard::try_acquire().expect("SIG_LOCK must be free");
            assert_eq!(libc_exception_signal_bridge(&mut crash_frame), 0);
        }

        // 3. Ring-3 (CPL=3) faults never invoke or disarm Ring-0 SpiderMonkey signal handlers
        let wasm_restore = LinuxSigAction {
            sa_handler: mock_spidermonkey_wasm_trap_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: 0x4800_0004,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const wasm_restore).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        let mut ring3_gp = blank_exception_frame();
        ring3_gp.trapno = TRAP_GP;
        ring3_gp.cs = 0x23;
        ring3_gp.rip = 0x0040_0078;
        assert_eq!(libc_exception_signal_bridge(&mut ring3_gp), 0);
        assert_eq!(
            SIGACTIONS[(SIGSEGV - 1) as usize].sa_handler,
            mock_spidermonkey_wasm_trap_handler as *const () as usize
        );

        // 4. #DE -> SIGFPE (FPE_INTDIV) and Ring-0 #GP -> SIGSEGV (SI_KERNEL)
        assert_eq!(
            map_hardware_trap(&CpuExceptionFrame {
                trapno: TRAP_DE,
                rip: 0x1234,
                ..blank_exception_frame()
            }),
            Some((SIGFPE, FPE_INTDIV, 0x1234))
        );
        assert_eq!(
            map_hardware_trap(&CpuExceptionFrame {
                trapno: TRAP_GP,
                ..blank_exception_frame()
            }),
            Some((SIGSEGV, SI_KERNEL, 0))
        );

        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = 0;
    }
}

#[test]
fn test_sigset_128_byte_full_initialization_and_sigaction_roundtrip() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let _cleanup = SignalTestCleanupGuard {
            slot: 0,
            prev_slot: crate::pthread::CURRENT_SLOT,
            prev_tcb_fs: crate::pthread::TCB[0].fs_base,
        };
        reset_signal_state_for_test();

        let mut mask_words = [0xAAAA_AAAA_AAAA_AAAAu64; SIGSET_NWORDS];
        assert_eq!(sigemptyset(mask_words.as_mut_ptr()), 0);
        assert_eq!(mask_words, [0u64; SIGSET_NWORDS]);

        assert_eq!(sigaddset(mask_words.as_mut_ptr(), SIGILL), 0);
        assert_eq!(sigaddset(mask_words.as_mut_ptr(), SIGSEGV), 0);
        assert_eq!(sigaddset(mask_words.as_mut_ptr(), NSIG_MAX), 0);
        assert_eq!(sigaddset(mask_words.as_mut_ptr(), 0), -1);
        assert_eq!(sigaddset(mask_words.as_mut_ptr(), NSIG_MAX + 1), -1);
        assert_eq!(sigemptyset(core::ptr::null_mut()), -1);
        assert_eq!(sigfillset(core::ptr::null_mut()), -1);

        let expected_word0 = (1u64 << (SIGILL - 1))
            | (1u64 << (SIGSEGV - 1))
            | (1u64 << ((NSIG_MAX - 1) as usize % SIGSET_BITS_PER_WORD));
        let mut expected_sparse = [0u64; SIGSET_NWORDS];
        expected_sparse[0] = expected_word0;
        assert_eq!(mask_words, expected_sparse);

        let act_empty = LinuxSigAction {
            sa_handler: SIG_IGN,
            sa_mask: mask_words,
            sa_flags: SA_SIGINFO,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act_empty).cast::<u8>(),
                core::ptr::null_mut(),
            ),
            0
        );

        let mut fill_words = [0xAAAA_AAAA_AAAA_AAAAu64; SIGSET_NWORDS];
        assert_eq!(sigfillset(fill_words.as_mut_ptr()), 0);
        assert_eq!(fill_words, [!0u64; SIGSET_NWORDS]);

        let act_full = LinuxSigAction {
            sa_handler: SIG_DFL,
            sa_mask: fill_words,
            sa_flags: 0,
            _pad: 0,
            sa_restorer: 0,
        };
        let mut oldact = LinuxSigAction::default_dfl();
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act_full).cast::<u8>(),
                (&raw mut oldact).cast::<u8>(),
            ),
            0
        );
        assert_eq!(oldact.sa_mask, expected_sparse);

        let mut oldact_full = LinuxSigAction::default_dfl();
        assert_eq!(
            sigaction(
                SIGSEGV,
                core::ptr::null(),
                (&raw mut oldact_full).cast::<u8>(),
            ),
            0
        );
        assert_eq!(oldact_full.sa_mask, [!0u64; SIGSET_NWORDS]);

        // Unaligned 128-byte buffer safety across sigemptyset, sigaddset, and sigfillset
        let mut unaligned = [0xAAu8; 136];
        let unaligned_set = unaligned.as_mut_ptr().add(1).cast::<u64>();
        assert_eq!(sigemptyset(unaligned_set), 0);
        assert!(unaligned[1..129].iter().all(|&b| b == 0));
        assert_eq!(sigaddset(unaligned_set, SIGSEGV), 0);
        assert_eq!(unaligned[1 + 1], 1u8 << ((SIGSEGV - 1) - 8));
        assert_eq!(sigfillset(unaligned_set), 0);
        assert!(unaligned[1..129].iter().all(|&b| b == 0xFF));
        assert_eq!(unaligned[0], 0xAA);
        assert!(unaligned[129..136].iter().all(|&b| b == 0xAA));
    }
}

#[test]
fn test_signal_bridge_enforces_tcb_fs_base_and_restores_saved_fs_base() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let slot = 3usize;
        let _cleanup = SignalTestCleanupGuard {
            slot,
            prev_slot: crate::pthread::CURRENT_SLOT,
            prev_tcb_fs: crate::pthread::TCB[slot].fs_base,
        };
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = slot;
        crate::pthread::TCB[slot].fs_base = 0x7FFF_1234_5000;
        write_active_fs_base(0x7FFF_0000_1000);
        FS_SEEN_IN_HANDLER.store(0, Ordering::Release);

        let tls_act = LinuxSigAction {
            sa_handler: mock_tls_checking_trap_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const tls_act).cast::<u8>(),
                core::ptr::null_mut(),
            ),
            0
        );

        let mut frame = blank_exception_frame();
        frame.trapno = TRAP_PF;
        frame.cr2 = 0x0000_0090_8000_0010;
        frame.rip = (WASM_CODE_BASE + 0x40) as u64;
        frame.rsp = 0x953F_FD00;
        assert_eq!(libc_exception_signal_bridge(&mut frame), 1);
        assert_eq!(frame.rip, WASM_TRAP_TRAMPOLINE as u64);
        assert_eq!(FS_SEEN_IN_HANDLER.load(Ordering::Acquire), 0x7FFF_1234_5000);
        assert_eq!(read_active_fs_base(), 0x7FFF_0000_1000);

        // When pre-trap %fs was 0 and TCB[slot].fs_base != 0, keep expected_fs restored
        write_active_fs_base(0);
        FS_SEEN_IN_HANDLER.store(0, Ordering::Release);
        frame.rip = (WASM_CODE_BASE + 0x80) as u64;
        assert_eq!(libc_exception_signal_bridge(&mut frame), 1);
        assert_eq!(FS_SEEN_IN_HANDLER.load(Ordering::Acquire), 0x7FFF_1234_5000);
        assert_eq!(read_active_fs_base(), 0x7FFF_1234_5000);
    }
}

unsafe extern "C" fn mock_corrupt_mxcsr_handler(
    _signo: i32,
    _info: *mut LinuxSigInfo,
    uctx_void: *mut c_void,
) {
    let uctx = &mut *uctx_void.cast::<LinuxUContext>();
    uctx.__fpregs_mem[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    uctx.__fpregs_mem[28..32].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    uctx.uc_mcontext_gregs[REG_RIP] = WASM_TRAP_TRAMPOLINE as i64;
}

#[test]
fn test_gate_r_ucontext_writeback_masks_mxcsr_reserved_bits() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let slot = 2usize;
        let _cleanup = SignalTestCleanupGuard {
            slot,
            prev_slot: crate::pthread::CURRENT_SLOT,
            prev_tcb_fs: crate::pthread::TCB[slot].fs_base,
        };
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = slot;

        let act = LinuxSigAction {
            sa_handler: mock_corrupt_mxcsr_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );

        // Case 1: pre-trap fxsave_area[28..32] == 0 -> fallback mask 0x0000_FFBF
        let mut frame = blank_exception_frame();
        frame.trapno = TRAP_PF;
        frame.rip = (WASM_CODE_BASE + 0x20) as u64;
        assert_eq!(libc_exception_signal_bridge(&mut frame), 1);
        let masked_default = u32::from_le_bytes([
            frame.fxsave_area[24],
            frame.fxsave_area[25],
            frame.fxsave_area[26],
            frame.fxsave_area[27],
        ]);
        assert_eq!(masked_default, 0x0000_FFBF);

        // Case 2: pre-trap fxsave_area[28..32] == 0x0000_FFFF -> masked to 0x0000_FFFF, mask preserved
        let mut frame2 = blank_exception_frame();
        frame2.trapno = TRAP_PF;
        frame2.rip = (WASM_CODE_BASE + 0x24) as u64;
        frame2.fxsave_area[28..32].copy_from_slice(&0x0000_FFFFu32.to_le_bytes());
        assert_eq!(libc_exception_signal_bridge(&mut frame2), 1);
        let masked_custom = u32::from_le_bytes([
            frame2.fxsave_area[24],
            frame2.fxsave_area[25],
            frame2.fxsave_area[26],
            frame2.fxsave_area[27],
        ]);
        let preserved_mask = u32::from_le_bytes([
            frame2.fxsave_area[28],
            frame2.fxsave_area[29],
            frame2.fxsave_area[30],
            frame2.fxsave_area[31],
        ]);
        assert_eq!(masked_custom, 0x0000_FFFF);
        assert_eq!(preserved_mask, 0x0000_FFFF);
    }
}

unsafe extern "C" fn mock_non_canonical_rip_handler(
    _signo: i32,
    _info: *mut LinuxSigInfo,
    uctx_void: *mut c_void,
) {
    let uctx = &mut *uctx_void.cast::<LinuxUContext>();
    uctx.uc_mcontext_gregs[REG_RIP] = 0x0000_8000_0000_0000u64 as i64;
    uctx.uc_mcontext_gregs[REG_RSP] = 0x953F_FD00;
}

unsafe extern "C" fn mock_low_rsp_handler(
    _signo: i32,
    _info: *mut LinuxSigInfo,
    uctx_void: *mut c_void,
) {
    let uctx = &mut *uctx_void.cast::<LinuxUContext>();
    uctx.uc_mcontext_gregs[REG_RIP] = WASM_TRAP_TRAMPOLINE as i64;
    uctx.uc_mcontext_gregs[REG_RSP] = 0x0800;
}

#[test]
fn test_r6_ucontext_rejects_non_canonical_rip_and_low_rsp() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let slot = 1usize;
        let _cleanup = SignalTestCleanupGuard {
            slot,
            prev_slot: crate::pthread::CURRENT_SLOT,
            prev_tcb_fs: crate::pthread::TCB[slot].fs_base,
        };
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = slot;

        let act_bad_rip = LinuxSigAction {
            sa_handler: mock_non_canonical_rip_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act_bad_rip).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        let mut frame = blank_exception_frame();
        frame.trapno = TRAP_PF;
        frame.rip = (WASM_CODE_BASE + 0x10) as u64;
        frame.rsp = 0x953F_FD00;
        assert_eq!(libc_exception_signal_bridge(&mut frame), 0);
        assert_eq!(frame.rip, (WASM_CODE_BASE + 0x10) as u64);

        let act_bad_rsp = LinuxSigAction {
            sa_handler: mock_low_rsp_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO | SA_NODEFER,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act_bad_rsp).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
        assert_eq!(libc_exception_signal_bridge(&mut frame), 0);
        assert_eq!(frame.rsp, 0x953F_FD00);
    }
}

static mut TEST_SIGJMP_BUF: [u64; 25] = [0; 25];

unsafe extern "C" fn mock_siglongjmp_handler(
    _signum: i32,
    _info_ptr: *mut LinuxSigInfo,
    _ctx_ptr: *mut c_void,
) {
    siglongjmp((&raw mut TEST_SIGJMP_BUF).cast::<u8>(), 77);
}

#[test]
fn test_siglongjmp_and_longjmp_reset_thread_sig_depth_for_subsequent_traps() {
    let _serial = crate::test_mocks::lock_test();
    unsafe {
        let slot = 4usize;
        let _cleanup = SignalTestCleanupGuard {
            slot,
            prev_slot: crate::pthread::CURRENT_SLOT,
            prev_tcb_fs: crate::pthread::TCB[slot].fs_base,
        };
        reset_signal_state_for_test();
        crate::pthread::CURRENT_SLOT = slot;

        let act = LinuxSigAction {
            sa_handler: mock_siglongjmp_handler as *const () as usize,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_SIGINFO,
            _pad: 0,
            sa_restorer: 0,
        };
        assert_eq!(
            sigaction(
                SIGSEGV,
                (&raw const act).cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );

        let jmp_rc = sigsetjmp((&raw mut TEST_SIGJMP_BUF).cast::<u8>(), 1);
        if jmp_rc == 0 {
            let mut frame = blank_exception_frame();
            frame.trapno = TRAP_PF;
            frame.cr2 = 0xDEAD_0000;
            frame.rip = (WASM_CODE_BASE + 0x20) as u64;
            let bridge_rc = libc_exception_signal_bridge(&mut frame);
            panic!(
                "siglongjmp must unwind past libc_exception_signal_bridge (returned {bridge_rc})"
            );
        }
        assert_eq!(jmp_rc, 77);
        assert_eq!(
            THREAD_SIG_DEPTH[slot], 0,
            "siglongjmp must reset THREAD_SIG_DEPTH so subsequent signals are not dropped!"
        );
        assert_eq!(THREAD_SIG_ACTIVE_MASK[slot], 0);
        assert!(!THREAD_ON_ALTSTACK[slot]);

        // Second signal after siglongjmp must also dispatch cleanly instead of hitting depth >= 1!
        let jmp_rc2 = crate::servo_extras::_setjmp((&raw mut TEST_SIGJMP_BUF).cast::<u8>());
        if jmp_rc2 == 0 {
            THREAD_SIG_DEPTH[slot] = 1;
            THREAD_ON_ALTSTACK[slot] = true;
            crate::servo_extras::longjmp((&raw mut TEST_SIGJMP_BUF).cast::<u8>(), 0);
        }
        assert_eq!(jmp_rc2, 1);
        assert_eq!(THREAD_SIG_DEPTH[slot], 0);
        assert!(!THREAD_ON_ALTSTACK[slot]);
    }
}
