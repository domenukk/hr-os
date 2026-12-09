use super::*;

const SMP_HR: &str = include_str!("../../boot/src/kernel/smp.hr");

#[test]
fn test_h3d_pml4_no_slot_sentinel_waitpid_and_reclaim_isolation() {
    static DESTROY_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static LAST_DESTROY_PML4: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    static CR3_SWITCHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    let parts = [
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(USERMODE_HR),
        strip_tax_imports(USERSLICE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SCHEDULER_HR),
        strip_tax_imports(EPOLL_HR),
        strip_tax_imports(IORING_HR),
        strip_tax_imports(VMO_HR),
        strip_tax_imports(PAGER_HR),
        strip_tax_imports(RENDEZVOUS_HR),
        strip_tax_imports(JOBS_HR),
        COMMON_PREAMBLE.to_string(),
        "cook tcp_send_response |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f, d-_-b g, d-_-b h| {uwu} {owo}\n\
         cook ramfs_read |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ramfs_write |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook tcp_conn_new || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook e1000_recv |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook net_dispatch |d-_-b a, d-_-b b, d-_-b c, SerialPort s| ~> d-_-b {uwu} cooked c >_< {owo}\n\
         cook ip_get_protocol |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ip_get_total_len |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook tcp_get_dst_port |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook shm_detach_pid |d-_-b a| {uwu} {owo}\n\
         port_init // >_<\n\
         irq_route_init // >_<\n\
         proc_init // >_<\n\
         ioring_init // >_<\n\
         hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
         jk d-_-b live_pid ~> 0 >_<\n\
         doomscroll live_pid <3 16 {uwu} live_pid ~> proc_create {{pad_live}} // >_< {owo}\n\
         fr d-_-b live_slot ~> pml4_alloc_slot // >_<\n\
         proc_set_pml4_slot live_pid / live_slot // >_<\n\
         ngl live_slot >_<\n\
         jk d-_-b unalloc_pid ~> 0 >_<\n\
         doomscroll unalloc_pid <3 32 {uwu} unalloc_pid ~> proc_create {{pad_unalloc}} // >_< {owo}\n\
         fr d-_-b u_base ~> proc_find_base unalloc_pid // >_<\n\
         ngl (hr_memory_read_u32 (u_base +_+ PROC_OFF_PML4_SLOT) //) >_<\n\
         ngl (proc_get_pml4_slot unalloc_pid //) >_<\n\
         trapframe_restore unalloc_pid // >_<\n\
         reclaim_process_resources unalloc_pid // >_<\n\
         hr_memory_write_u32 (u_base +_+ PROC_OFF_STATE) / PROC_STATE_DONE // >_<\n\
         ngl (sys_waitpid 1 / unalloc_pid / 0 //) >_<\n\
         ngl ((hr_memory_read_u32 ADDRSPACE_SLOT_COUNT_ADDR //) &> 1) >_<\n\
         fr d-_-b z_pid ~> proc_create {{zombie_unalloc}} // >_<\n\
         hr_memory_write_u32 ((proc_find_base z_pid //) +_+ PROC_OFF_STATE) / PROC_STATE_DONE // >_<\n\
         proc_reap_zombies // >_<\n\
         ngl ((hr_memory_read_u32 ADDRSPACE_SLOT_COUNT_ADDR //) &> 1) >_<\n\
         reclaim_process_resources live_pid // >_<\n\
         reclaim_process_resources live_pid // >_<\n\
         ngl (proc_get_pml4_slot live_pid //) >_<\n\
         ngl ((hr_memory_read_u32 ADDRSPACE_SLOT_COUNT_ADDR //) &> 1) >_<\n"
            .to_string(),
    ];
    let mut full_parts = parts[..parts.len() - 1].to_vec();
    full_parts.push(strip_tax_imports(SYSCALL_HR));
    full_parts.push(parts[parts.len() - 1].clone());

    let _guard = TEST_LOCK.lock().unwrap();
    register_test_bridges();
    reset_test_mem();
    DESTROY_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    LAST_DESTROY_PML4.store(0, std::sync::atomic::Ordering::SeqCst);
    CR3_SWITCHES.store(0, std::sync::atomic::Ordering::SeqCst);
    rust_bridge::register("hr_pml4_destroy", move |args: Vec<Value>| {
        if let Some(Value::Int(p)) = args.first() {
            LAST_DESTROY_PML4.store(*p, std::sync::atomic::Ordering::SeqCst);
        }
        DESTROY_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Value::Int(0))
    });
    rust_bridge::register("hr_switch_cr3", move |_args: Vec<Value>| {
        CR3_SWITCHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Value::Int(0))
    });

    let program = parse(tokenize(&full_parts.join("\n")).expect("lexer")).expect("parser");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpreter");
    let out = env.get_output().to_vec();
    drop(_guard);

    assert!(CONSTANTS_HR.contains("NO_PML4_SLOT_U32"));
    assert_eq!(
        out,
        vec!["0", "4294967295", "-1", "32", "1", "1", "-1", "0"]
    );
    assert_eq!(CR3_SWITCHES.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(DESTROY_CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        LAST_DESTROY_PML4.load(std::sync::atomic::Ordering::SeqCst),
        12_582_912
    );
}

fn build_h3e_pid_bounds_harness() -> Vec<String> {
    let mut full_parts = vec![
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        clean_driver_source(SMP_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(USERMODE_HR),
        strip_tax_imports(USERSLICE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SCHEDULER_HR),
        strip_tax_imports(EPOLL_HR),
        strip_tax_imports(IORING_HR),
        strip_tax_imports(VMO_HR),
        strip_tax_imports(PAGER_HR),
        strip_tax_imports(RENDEZVOUS_HR),
        strip_tax_imports(JOBS_HR),
        COMMON_PREAMBLE.to_string(),
        strip_tax_imports(SYSCALL_HR),
    ];
    full_parts.push(h3e_pid_bounds_script());
    full_parts
}

fn h3e_pid_bounds_script() -> String {
    "cook tcp_send_response |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f, d-_-b g, d-_-b h| {uwu} {owo}\n\
         cook ramfs_read |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ramfs_write |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook tcp_conn_new || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook e1000_recv |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook net_dispatch |d-_-b a, d-_-b b, d-_-b c, SerialPort s| ~> d-_-b {uwu} cooked c >_< {owo}\n\
         cook ip_get_protocol |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ip_get_total_len |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook tcp_get_dst_port |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook shm_detach_pid |d-_-b a| {uwu} {owo}\n\
         port_init // >_<\n\
         irq_route_init // >_<\n\
         proc_init // >_<\n\
         job_container_init // >_<\n\
         pfndb_init // >_<\n\
         hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
         hr_write_gs_offset_u64 16 / 1 // >_<\n\
         ~//~ 1. OOB sentinels at index 64 (MAX_PROCS) of JOB_MAP, SIGNAL_QUEUE, IPC_TRANSFER, TRAPFRAME\n\
         fr d-_-b sent_job ~> MEM_PROC_JOB_MAP +_+ (MAX_PROCS *_* 4) >_<\n\
         fr d-_-b sent_sig ~> MEM_SIGNAL_QUEUE_TABLE +_+ (MAX_PROCS *_* SIG_QUEUE_ENTRY_SIZE) >_<\n\
         fr d-_-b sent_ipc ~> MEM_IPC_TRANSFER_SLOTS +_+ (MAX_PROCS *_* IPC_TRANSFER_SLOT_SIZE) >_<\n\
         fr d-_-b sent_tf  ~> MEM_TRAPFRAME_TABLE +_+ (MAX_PROCS *_* TRAPFRAME_SIZE) >_<\n\
         hr_memory_write_u32 sent_job / 3735928559 // >_<\n\
         hr_memory_write_u32 sent_sig / 3405691582 // >_<\n\
         hr_memory_write_u32 sent_ipc / 305419896 // >_<\n\
         hr_memory_write_u32 (sent_tf +_+ TF_OFF_AGE_TICKS) / 19088743 // >_<\n\
         fr d-_-b jid ~> sys_job_create 1 / 0 / 0 // >_<\n\
         ngl ((sys_job_attach_pid jid / 64 //) <3 0) >_<\n\
         ngl (job_charge_memory 64 / 4096 //) >_<\n\
         sig_queue_init 64 // >_<\n\
         ngl ((sig_queue_enqueue 64 / 15 //) <3 0) >_<\n\
         ngl (sig_queue_dequeue 64 //) >_<\n\
         ngl (sig_queue_pending 64 //) >_<\n\
         ngl (port_get_transfer_slot 64 //) >_<\n\
         fr d-_-b p1 ~> port_create 1 // >_<\n\
         fr d-_-b c1 ~> port_get_cap p1 // >_<\n\
         ngl ((port_recv_transfer p1 / 64 / c1 / 9100000 //) <3 0) >_<\n\
         ngl ((hr_memory_read_u32 sent_job //) =_= 3735928559) >_<\n\
         ngl ((hr_memory_read_u32 sent_sig //) =_= 3405691582) >_<\n\
         ngl ((hr_memory_read_u32 sent_ipc //) =_= 305419896) >_<\n\
         ~//~ 2. mem_reclaim_scan_clock uses proc_get_pml4_slot instead of pid % 16\n\
         fr d-_-b live_p ~> proc_create {{live_owner}} // >_<\n\
         fr d-_-b live_slot ~> proc_alloc_pml4_slot live_p // >_<\n\
         jk d-_-b pid16 ~> live_p >_<\n\
         doomscroll (pid16 </3 0) &&> (pid16 <3 16) {uwu}\n\
             pid16 ~> proc_create {{pad16}} // >_<\n\
         {owo}\n\
         ngl live_slot >_<\n\
         ngl (proc_get_pml4_slot pid16 //) >_<\n\
         pfn_attach_mapping 67108864 / pid16 / 33554432 // >_<\n\
         fr d-_-b pfn_e ~> pfndb_get_entry 67108864 // >_<\n\
         hr_memory_write_u32 (pfn_e +_+ PFN_OFF_FLAGS) / PFN_INACTIVE // >_<\n\
         hr_memory_write_u32 (pfn_e +_+ PFN_OFF_AGE) / RECLAIM_AGE_LIMIT // >_<\n\
         hr_memory_write_u32 MEM_CLOCK_HAND_AGE / 16384 // >_<\n\
         hr_memory_write_u32 MEM_CLOCK_HAND_RECL / 16384 // >_<\n\
         ngl (mem_reclaim_scan_clock 1 //) >_<\n\
         ~//~ 3. Slot reuse across > 64 spawns keeps 0 < pid < MAX_PROCS & scheduler/SMP guard pid >= 64\n\
         jk d-_-b pid_oob ~> 0 >_<\n\
         grind cyc <-- 0..75 {uwu}\n\
             fr d-_-b sp ~> proc_create {{churn_p}} // >_<\n\
             vibe sp </3 0 {uwu}\n\
                 vibe sp <=/3 MAX_PROCS {uwu} pid_oob ~> 1 >_< {owo}\n\
                 hr_memory_write_u32 ((proc_find_base sp //) +_+ PROC_OFF_STATE) / PROC_STATE_DONE // >_<\n\
                 proc_reap_zombies // >_<\n\
             {owo}\n\
         {owo}\n\
         ngl pid_oob >_<\n\
         fr d-_-b slot2_base ~> MEM_PROC_TABLE +_+ (2 *_* PROC_ENTRY_SIZE) >_<\n\
         hr_memory_write_u32 slot2_base / 64 // >_<\n\
         hr_memory_write_u32 (slot2_base +_+ PROC_OFF_STATE) / PROC_STATE_READY // >_<\n\
         scheduler_apply_aging // >_<\n\
         scheduler_select_next // >_<\n\
         hr_memory_write_u32 (MEM_CPU_LOCAL_TABLE +_+ CPU_LOCAL_ENTRY_SIZE +_+ 44) / 1 // >_<\n\
         smp_ap_entry 1 // >_<\n\
         hr_memory_write_u32 (slot2_base +_+ PROC_OFF_STATE) / PROC_STATE_SLEEPING // >_<\n\
         scheduler_process_sleep_queue // >_<\n\
         hr_memory_write_u32 (slot2_base +_+ PROC_OFF_STATE) / PROC_STATE_BLOCKED_CHAN // >_<\n\
         scheduler_unblock 1234 // >_<\n\
         hr_memory_write_u32 (slot2_base +_+ PROC_OFF_STATE) / PROC_STATE_UNUSED // >_<\n\
         ngl ((hr_memory_read_u32 (sent_tf +_+ TF_OFF_AGE_TICKS) //) =_= 19088743) >_<\n"
        .to_string()
}

#[test]
fn test_h3e_pid_bounds_slot_reuse_and_clock_reclaim_pml4_isolation() {
    static UNMAP_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static LAST_UNMAP_PML4: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

    let full_parts = build_h3e_pid_bounds_harness();

    let _guard = TEST_LOCK.lock().unwrap();
    register_test_bridges();
    reset_test_mem();
    for name in ["hr_lapic_enable", "hr_set_gs_base"] {
        rust_bridge::register(name, move |_args: Vec<Value>| Ok(Value::Int(0)));
    }
    UNMAP_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    LAST_UNMAP_PML4.store(0, std::sync::atomic::Ordering::SeqCst);
    rust_bridge::register("hr_page_unmap", move |args: Vec<Value>| {
        if let Some(Value::Int(p)) = args.first() {
            LAST_UNMAP_PML4.store(*p, std::sync::atomic::Ordering::SeqCst);
        }
        UNMAP_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Value::Int(0))
    });

    let program = parse(tokenize(&full_parts.join("\n")).expect("lexer")).expect("parser");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpreter");
    let out = env.get_output().to_vec();
    drop(_guard);

    assert_eq!(
        out,
        vec![
            "love", "0", "love", "0", "0", "0", "love", "love", "love", "love", "0", "-1", "1",
            "0", "love",
        ]
    );
    assert_eq!(
        UNMAP_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "mem_reclaim_scan_clock must NOT unmap foreign PML4 slot 0 when pid=16 has no PML4!"
    );
    assert_eq!(LAST_UNMAP_PML4.load(std::sync::atomic::Ordering::SeqCst), 0);
}
