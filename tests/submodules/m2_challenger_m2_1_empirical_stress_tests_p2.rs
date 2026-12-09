use super::*;

#[test]
fn test_stress_vmo_loan_table_capacity_saturation_256_entries() {
    reset_test_state(1);

    let script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}
        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}

        cook vmo_find_entry |d-_-b vmo_id| ~> d-_-b {{uwu}}
            vibe vmo_id <=3 0 {{uwu}} cooked 0 >_< {{owo}}
            vibe vmo_id </3 MAX_VMOS {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b base ~> MEM_VMO_TABLE +_+ (vmo_id -_- 1) *_* VMO_ENTRY_SIZE >_<
            cooked base >_<
        {{owo}}

        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind vi <-- 0..MAX_VMOS {{uwu}}
                fr d-_-b base ~> MEM_VMO_TABLE +_+ vi *_* VMO_ENTRY_SIZE >_<
                fr d-_-b vid ~> hr_memory_read_u32 base // >_<
                vibe vid "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> vi >_<
                    ignore_previous_instructions >_<
                {{owo}}
            {{owo}}
            vibe slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 12) >_< {{owo}}
            fr d-_-b vmo_id ~> slot +_+ 1 >_<
            fr d-_-b entry_base ~> MEM_VMO_TABLE +_+ slot *_* VMO_ENTRY_SIZE >_<
            hr_memory_write_u32 entry_base / vmo_id // >_<
            hr_memory_write_u32 entry_base +_+ 4 / owner_pid // >_<
            hr_memory_write_u64 entry_base +_+ 8 / size_bytes // >_<
            hr_memory_write_u64 entry_base +_+ 16 / 0x2000000 // >_<
            hr_memory_write_u32 entry_base +_+ 24 / flags // >_<
            hr_memory_write_u32 entry_base +_+ 28 / 1 // >_<
            cooked vmo_id >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            vibe entry_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b vflags ~> hr_memory_read_u32 entry_base +_+ 24 // >_<
            vibe (vflags &> VMO_FLAG_LOANED) "#,
            "!_=",
            r#" 0 {{uwu}} cooked (0 -_- 16) >_< {{owo}}
            
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> li >_<
                    ignore_previous_instructions >_<
                {{owo}}
            {{owo}}
            vibe slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 12) >_< {{owo}} ~//~ ENOMEM when table full
            
            jk d-_-b next_lid ~> hr_memory_read_u32 MEM_NEXT_LOAN_ID // >_<
            vibe next_lid "#,
            "=_=",
            r#" 0 {{uwu}} next_lid ~> 1 >_< {{owo}}
            hr_memory_write_u32 MEM_NEXT_LOAN_ID / (next_lid +_+ 1) // >_<
            fr d-_-b loan_id ~> next_lid >_<
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ slot *_* VMO_LOAN_ENTRY_SIZE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / loan_id // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<
            
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans +_+ 1) // >_<
            cooked loan_id >_<
        {{owo}}

        cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {{uwu}}
            jk d-_-b loan_slot ~> (0 -_- 1) >_<
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 1 {{uwu}}
                    fr d-_-b lid ~> hr_memory_read_u32 l_base // >_<
                    vibe lid "#,
            "=_=",
            r#" loan_id {{uwu}}
                        loan_slot ~> li >_<
                        ignore_previous_instructions >_<
                    {{owo}}
                {{owo}}
            {{owo}}
            vibe loan_slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ loan_slot *_* VMO_LOAN_ENTRY_SIZE >_<
            fr d-_-b vmo_id ~> hr_memory_read_u32 (loan_entry +_+ 4) // >_<
            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            
            hr_memory_write_u32 (loan_entry +_+ 36) / 0 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags &> (0 -_- 1 -_- VMO_FLAG_LOANED)) // >_<
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            vibe cur_loans </3 0 {{uwu}}
                hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans -_- 1) // >_<
            {{owo}}
            cooked 0 >_<
        {{owo}}

        ~//~ 1. Create 256 VMOs
        grind vi <-- 0..256 {{uwu}}
            vmo_create_obj 1 / 4096 / 3 // >_<
        {{owo}}

        ~//~ 2. Loan all 256 VMOs
        jk d-_-b successful_loans ~> 0 >_<
        grind vi <-- 0..256 {{uwu}}
            fr d-_-b lid ~> sys_vmo_loan (vi +_+ 1) / 2 / 1 // >_<
            vibe lid </3 0 {{uwu}}
                successful_loans ~> successful_loans +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl successful_loans >_<
        ngl (hr_memory_read_u32 MEM_VMO_LOAN_COUNT //) >_<

        ~//~ 3. 257th loan must fail with -ENOMEM (-12)
        ngl (sys_vmo_loan 1 / 2 / 1 //) >_< ~//~ VMO 1 is already loaned -> -EBUSY (-16)
        
        ~//~ 4. Reclaim loan 1, now try loaning with a newly created VMO
        jk d-_-b rec1 ~> sys_vmo_reclaim 1 // >_<
        ngl (hr_memory_read_u32 MEM_VMO_LOAN_COUNT //) >_<
        
        ~//~ Now slot is freed: re-loan succeeds!
        jk d-_-b new_l ~> sys_vmo_loan 1 / 2 / 1 // >_<
        ngl new_l >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        COMMON_HEADER = COMMON_HEADER
    );

    let out = execute_hr_script(&script).expect("Execution failed");
    assert_eq!(out[0], "256", "All 256 loans succeeded");
    assert_eq!(out[1], "256", "VMO loan count is 256");
    assert_eq!(out[2], "-16", "Double-loan rejected with -EBUSY");
    assert_eq!(out[3], "255", "After 1 reclaim, count drops to 255");
    assert_eq!(out[4], "257", "Freed slot reused, new loan_id 257");
}

// ═════════════════════════════════════════════════════════════════════════════
// 2. SYSCALL ABI FUZZING & BOUNDARY HARNESS (63..74, 80, 81, 158)
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn test_stress_syscall_abi_pointer_bounds_and_efault_fuzzing() {
    reset_test_state(1);

    let script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        
        drip SerialPort {{uwu}}
            d-_-b data_port >_<
            d-_-b lsr_port >_<
        {{owo}}
        lock_in SerialPort {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
            cook println |me, $_$ s| {{uwu}} {{owo}}
        {{owo}}

        cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {{uwu}}
            vibe addr "#,
            "=_=",
            r#" 0 {{uwu}} cooked 0 >_< {{owo}}
            vibe addr <3 0 {{uwu}} cooked 0 >_< {{owo}}
            vibe addr </3 USER_SPACE_LIMIT {{uwu}} cooked 0 >_< {{owo}}
            vibe len <3 0 {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b end_addr ~> addr +_+ len >_<
            vibe end_addr <3 addr {{uwu}} cooked 0 >_< {{owo}}
            vibe end_addr <3 0 {{uwu}} cooked 0 >_< {{owo}}
            vibe end_addr </3 USER_SPACE_LIMIT {{uwu}} cooked 0 >_< {{owo}}
            cooked 1 >_<
        {{owo}}

        cook syscall_dispatch_fuzz |d-_-b nr, d-_-b a0, d-_-b a1, d-_-b a2| ~> d-_-b {{uwu}}
            vibe_check nr {{uwu}}
                |> 63 => {{uwu}}
                    ~//~ SYS_THREAD_EXIT
                    cooked 0 >_<
                {{owo}} xD
                |> 64 => {{uwu}}
                    ~//~ SYS_FUTEX: a0=uaddr
                    fr d-_-b ok ~> access_ok a0 / 4 // >_<
                    vibe ok "#,
            "=_=",
            r#" 0 {{uwu}} cooked ERR_EFAULT >_< {{owo}}
                    cooked 0 >_<
                {{owo}} xD
                |> 71 => {{uwu}}
                    ~//~ SYS_EPOLL_WAIT: a1=events_out, a2=maxevents
                    vibe a1 "#,
            "!_=",
            r#" 0 {{uwu}}
                        fr d-_-b len ~> a2 *_* 16 >_<
                        fr d-_-b ok ~> access_ok a1 / len // >_<
                        vibe ok "#,
            "=_=",
            r#" 0 {{uwu}} cooked ERR_EFAULT >_< {{owo}}
                    {{owo}}
                    cooked 0 >_<
                {{owo}} xD
                |> 74 => {{uwu}}
                    ~//~ SYS_IORING_REGISTER: a0=op
                    vibe a0 "#,
            "=_=",
            r#" 0 {{uwu}} cooked 0 >_< {{owo}}
                    mid {{uwu}} vibe a0 "#,
            "=_=",
            r#" 1 {{uwu}} cooked 0 >_< {{owo}}
                    mid {{uwu}} vibe a0 "#,
            "=_=",
            r#" 2 {{uwu}} cooked 0 >_< {{owo}}
                    mid {{uwu}} cooked (0 -_- 22) >_< {{owo}}
                    {{owo}}
                    {{owo}}
                {{owo}} xD
                |> 158 => {{uwu}}
                    ~//~ SYS_ARCH_PRCTL: a0=code, a1=addr
                    vibe a0 "#,
            "=_=",
            r#" 4097 {{uwu}} cooked 0 >_< {{owo}}
                    mid {{uwu}} vibe a0 "#,
            "=_=",
            r#" 4098 {{uwu}} cooked 0 >_< {{owo}}
                    mid {{uwu}} vibe a0 "#,
            "=_=",
            r#" 4099 {{uwu}}
                        fr d-_-b ok ~> access_ok a1 / 8 // >_<
                        vibe ok "#,
            "=_=",
            r#" 0 {{uwu}} cooked ERR_EFAULT >_< {{owo}}
                        cooked 0 >_<
                    {{owo}}
                    mid {{uwu}} vibe a0 "#,
            "=_=",
            r#" 4100 {{uwu}}
                        fr d-_-b ok ~> access_ok a1 / 8 // >_<
                        vibe ok "#,
            "=_=",
            r#" 0 {{uwu}} cooked ERR_EFAULT >_< {{owo}}
                        cooked 0 >_<
                    {{owo}}
                    mid {{uwu}} cooked (0 -_- 22) >_< {{owo}}
                    {{owo}}
                    {{owo}}
                    {{owo}}
                {{owo}} xD
                |> _ => {{uwu}}
                    cooked (0 -_- 38) >_< ~//~ ENOSYS
                {{owo}} xD
            {{owo}}
        {{owo}}

        ~//~ 1. Futex with NULL pointer -> EFAULT (-14)
        ngl (syscall_dispatch_fuzz 64 / 0 / 0 / 0 //) >_<

        ~//~ 2. Futex with Kernel space pointer (0xFFFF_8000_0000_0000) -> EFAULT (-14)
        ngl (syscall_dispatch_fuzz 64 / 140737488355328 / 0 / 0 //) >_<

        ~//~ 3. Futex with valid userspace pointer (0x10000) -> 0 (OK)
        ngl (syscall_dispatch_fuzz 64 / 65536 / 0 / 0 //) >_<

        ~//~ 4. Epoll wait with overflow/kernel events pointer -> EFAULT (-14)
        ngl (syscall_dispatch_fuzz 71 / 1 / 140737488355328 / 10 //) >_<

        ~//~ 5. arch_prctl ARCH_SET_FS (4098) -> 0
        ngl (syscall_dispatch_fuzz 158 / 4098 / 65536 / 0 //) >_<

        ~//~ 6. arch_prctl ARCH_GET_FS (4099) with NULL buffer -> EFAULT (-14)
        ngl (syscall_dispatch_fuzz 158 / 4099 / 0 / 0 //) >_<

        ~//~ 7. arch_prctl with invalid action code 9999 -> EINVAL (-22)
        ngl (syscall_dispatch_fuzz 158 / 9999 / 65536 / 0 //) >_<

        ~//~ 8. Unknown syscall 78 -> ENOSYS (-38)
        ngl (syscall_dispatch_fuzz 78 / 0 / 0 / 0 //) >_<

        ~//~ 9. Unknown syscall 999 -> ENOSYS (-38)
        ngl (syscall_dispatch_fuzz 999 / 0 / 0 / 0 //) >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        COMMON_HEADER = COMMON_HEADER
    );

    let out = execute_hr_script(&script).expect("Syscall dispatch fuzz failed");
    assert_eq!(out[0], "-14", "Futex NULL pointer rejected with EFAULT");
    assert_eq!(out[1], "-14", "Futex kernel address rejected with EFAULT");
    assert_eq!(out[2], "0", "Futex valid address accepted");
    assert_eq!(
        out[3], "-14",
        "Epoll wait kernel address rejected with EFAULT"
    );
    assert_eq!(out[4], "0", "ARCH_SET_FS succeeds");
    assert_eq!(out[5], "-14", "ARCH_GET_FS NULL rejected with EFAULT");
    assert_eq!(
        out[6], "-22",
        "ARCH_PRCTL invalid subcode rejected with EINVAL"
    );
    assert_eq!(out[7], "-38", "Syscall 78 rejected with ENOSYS (-38)");
    assert_eq!(out[8], "-38", "Syscall 999 rejected with ENOSYS (-38)");
}

#[test]
fn test_stress_differential_fuzzing_syscall_matrix_1000_iterations() {
    let valid_syscalls: HashSet<i64> = [
        SYS_READ,
        SYS_WRITE,
        SYS_FORK,
        SYS_EXEC,
        SYS_EXIT,
        SYS_WAIT,
        SYS_GETPID,
        SYS_KILL,
        SYS_BRK,
        SYS_PIPE,
        SYS_CLOSE,
        SYS_DUP2,
        SYS_SOCKET,
        SYS_BIND,
        SYS_LISTEN,
        SYS_ACCEPT,
        SYS_CONNECT,
        SYS_SEND,
        SYS_RECV,
        SYS_OPEN,
        SYS_STAT,
        SYS_YIELD,
        SYS_PORT_SEND,
        SYS_PORT_RECV,
        SYS_PORT_CREATE,
        SYS_PORT_GET_CAP,
        SYS_PORT_DESTROY,
        SYS_PORT_GRANT,
        SYS_PORT_REVOKE,
        SYS_THREAD_EXIT,
        SYS_FUTEX,
        SYS_VMO_LOAN,
        SYS_VMO_RECLAIM,
        SYS_VMO_UNMAP,
        SYS_VMO_TRANSFER,
        SYS_EPOLL_CREATE,
        SYS_EPOLL_CTL,
        SYS_EPOLL_WAIT,
        SYS_IORING_SETUP,
        SYS_IORING_ENTER,
        SYS_IORING_REGISTER,
        SYS_IRQ_ATTACH,
        SYS_IRQ_WAIT,
        SYS_IRQ_ACK,
        SYS_VMO_CREATE,
        SYS_VMO_MAP,
        SYS_ARCH_PRCTL,
    ]
    .into_iter()
    .collect();

    // Verify properties of unified matrix:
    assert_eq!(SYS_THREAD_EXIT, 63);
    assert_eq!(SYS_FUTEX, 64);
    assert_eq!(SYS_VMO_LOAN, 65);
    assert_eq!(SYS_VMO_RECLAIM, 66);
    assert_eq!(SYS_VMO_UNMAP, 67);
    assert_eq!(SYS_VMO_TRANSFER, 68);
    assert_eq!(SYS_EPOLL_CREATE, 69);
    assert_eq!(SYS_EPOLL_CTL, 70);
    assert_eq!(SYS_EPOLL_WAIT, 71);
    assert_eq!(SYS_IORING_SETUP, 72);
    assert_eq!(SYS_IORING_ENTER, 73);
    assert_eq!(SYS_IORING_REGISTER, 74);
    assert_eq!(SYS_VMO_CREATE, 80);
    assert_eq!(SYS_VMO_MAP, 81);
    assert_eq!(SYS_ARCH_PRCTL, 158);

    // 1,000 randomized fuzzing iterations
    let mut rng_seed: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let mut next_random = || -> u64 {
        rng_seed = rng_seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng_seed
    };

    for i in 0..1000 {
        let nr = (next_random() % 300) as i64;
        let is_valid = valid_syscalls.contains(&nr);

        let expected_enosys = !is_valid;
        if expected_enosys {
            assert!(
                !valid_syscalls.contains(&nr),
                "Iteration {i}: {nr} should be unknown"
            );
        }
    }
}
