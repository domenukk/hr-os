use super::*;

const STRUCTS_R4_HR: &str = include_str!("../../boot/src/types/structs.hr");
const E1000_R4_HR: &str = include_str!("../../boot/src/drivers/e1000.hr");
const ETHERNET_R4_HR: &str = include_str!("../../boot/src/net/ethernet.hr");
const IPV4_R4_HR: &str = include_str!("../../boot/src/net/ipv4.hr");
const TCP_R4_HR: &str = include_str!("../../boot/src/net/tcp.hr");
const FS_SERVER_R4_HR: &str = include_str!("../../boot/src/userspace/fs/fs_server.hr");
const NET_DRV_R4_HR: &str = include_str!("../../boot/src/userspace/drivers/net_drv.hr");

fn run_r4_hr(source: &str) -> Vec<String> {
    let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_test_bridges();
    reset_test_mem();
    let tokens = match tokenize(source) {
        Ok(t) => t,
        Err(e) => {
            drop(guard);
            panic!("Lexer failed: {e:?}");
        }
    };
    let program = match parse(tokens) {
        Ok(p) => p,
        Err(e) => {
            drop(guard);
            panic!("Parser failed: {e:?}");
        }
    };
    let mut env = Env::new();
    if let Err(e) = interpret_with_env(&program, &mut env) {
        drop(guard);
        panic!("Interpreter failed: {e:?}");
    }
    let out = env.get_output().to_vec();
    drop(guard);
    out
}

fn build_r4_kernel_base() -> Vec<String> {
    vec![
        strip_tax_imports(STRUCTS_R4_HR),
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
        "cook smp_get_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}\n\
         cook ramfs_init || {uwu} {owo}\n\
         cook ramfs_lookup |d-_-b a| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}\n\
         cook ramfs_size |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ramfs_read |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook ramfs_write |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook hr_buddy_alloc |d-_-b meta, d-_-b order| ~> d-_-b {uwu} cooked 1879048192 >_< {owo}\n\
         cook hr_tlb_flush_range |d-_-b va, d-_-b sz| {uwu} {owo}\n\
         cook hr_broadcast_tlb_flush || {uwu} {owo}\n\
         lock_in SerialPort {uwu}\n\
             cook print |me, $_$ msg| {uwu} cooked >_< {owo}\n\
             cook println |me, $_$ msg| {uwu} cooked >_< {owo}\n\
             cook print_num |me, d-_-b num| {uwu} cooked >_< {owo}\n\
             cook print_hex |me, d-_-b num| {uwu} cooked >_< {owo}\n\
             cook newline |me| {uwu} cooked >_< {owo}\n\
             cook putchar |me, d-_-b ch| {uwu} cooked >_< {owo}\n\
             cook getchar |me| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}\n\
         {owo}\n"
            .to_string(),
    ]
}

#[test]
fn test_r4_c08_tcp_spoofed_ip_total_and_scratch_tx_bounds() {
    let mut parts = build_r4_kernel_base();
    parts.push("cook pci_find_e1000 |SerialPort s| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
                cook net_dispatch |d-_-b a, d-_-b b, TcpConn c, SerialPort s| ~> TcpConn {uwu} cooked c >_< {owo}\n"
        .to_string());
    parts.push(clean_driver_source(E1000_R4_HR));
    parts.push(strip_tax_imports(ETHERNET_R4_HR));
    parts.push(strip_tax_imports(IPV4_R4_HR));
    parts.push(strip_tax_imports(TCP_R4_HR));
    parts.push(strip_tax_imports(SYSCALL_HR));
    parts.push(
        "jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
         port_init // >_< irq_route_init // >_< proc_init // >_< epoll_init // >_<\n\
         ~//~ 1. Build 54-byte TCP packet with valid 40B checksum but spoofed ip_total = 60 (> pkt_len 54) & 65535\n\
         fr d-_-b pkt ~> 35000000 >_<\n\
         eth_write_header pkt / 82 / 84 / 0 / 18 / 52 / 86 / ETH_TYPE_IPV4 // >_<\n\
         ip_write_header (pkt +_+ 14) / IP_PROTO_TCP / 40 / 10 / 0 / 2 / 2 // >_<\n\
         fr d-_-b tcp_p ~> pkt +_+ 34 >_<\n\
         net_write_u16 tcp_p / 55555 // >_< net_write_u16 (tcp_p +_+ 2) / 8080 // >_<\n\
         net_write_u32 (tcp_p +_+ 4) / 1000 // >_< net_write_u32 (tcp_p +_+ 8) / 100 // >_<\n\
         hr_memory_write_u8 (tcp_p +_+ 12) / 80 // >_< hr_memory_write_u8 (tcp_p +_+ 13) / 16 // >_<\n\
         net_write_u16 (tcp_p +_+ 14) / 8192 // >_< net_write_u16 (tcp_p +_+ 16) / 0 // >_<\n\
         hr_memory_write_u32 (pkt +_+ 54) / 3735929054 // >_<\n\
         fr d-_-b cks60 ~> tcp_checksum tcp_p / 40 / OUR_IP_0 / OUR_IP_1 / OUR_IP_2 / OUR_IP_3 / 10 / 0 / 2 / 2 // >_<\n\
         net_write_u16 (tcp_p +_+ 16) / cks60 // >_<\n\
         jk TcpConn conn ~> TcpConn {| state: 2, our_seq: 100, peer_seq: 1000, peer_port: 55555, cwnd: 2880, ssthresh: 65535, dup_acks: 0, srtt: 0, rttvar: 0, rto: 100, send_time: 0 |} >_<\n\
         conn ~> tcp_handle conn / pkt / 54 / serial // >_<\n\
         ngl (conn's peer_seq =_= 1000) >_<\n\
         hr_memory_write_u8 (pkt +_+ 16) / 255 // >_< hr_memory_write_u8 (pkt +_+ 17) / 255 // >_<\n\
         ~//~ 2. Queue 54B spoofed frame in E1000 RX slot 0 & valid 58B 'PONG' in RX slot 1, then SYS_RECV\n\
         fr d-_-b mmio ~> 36000000 >_<\n\
         e1000_setup_rx mmio // >_< e1000_setup_tx mmio // >_<\n\
         hr_memory_write_u32 MEM_NET_MMIO_BASE / mmio // >_< hr_memory_write_u32 MEM_NET_ENABLED / 1 // >_<\n\
         hr_memcpy NET_RX_BUF_BASE / pkt / 54 // >_<\n\
         hr_memory_write_u32 (NET_PKT_SCRATCH +_+ 54) / 3735929054 // >_<\n\
         hr_memory_write_u32 (NET_RX_DESC_BASE +_+ 8) / 54 // >_< hr_memory_write_u32 (NET_RX_DESC_BASE +_+ 12) / 3 // >_<\n\
         fr d-_-b rx1 ~> NET_RX_BUF_BASE +_+ NET_PKT_BUF_SIZE >_<\n\
         eth_write_header rx1 / 82 / 84 / 0 / 18 / 52 / 86 / ETH_TYPE_IPV4 // >_<\n\
         ip_write_header (rx1 +_+ 14) / IP_PROTO_TCP / 24 / 10 / 0 / 2 / 2 // >_<\n\
         net_write_u16 (rx1 +_+ 34) / 55555 // >_< net_write_u16 (rx1 +_+ 36) / 8080 // >_<\n\
         hr_memory_write_u8 (rx1 +_+ 46) / 80 // >_< hr_memory_write_u8 (rx1 +_+ 47) / 24 // >_<\n\
         net_write_u16 (rx1 +_+ 48) / 8192 // >_<\n\
         hr_memory_write_u8 (rx1 +_+ 54) / 80 // >_< hr_memory_write_u8 (rx1 +_+ 55) / 79 // >_<\n\
         hr_memory_write_u8 (rx1 +_+ 56) / 78 // >_< hr_memory_write_u8 (rx1 +_+ 57) / 71 // >_<\n\
         hr_memory_write_u32 (NET_RX_DESC_BASE +_+ 24) / 58 // >_< hr_memory_write_u32 (NET_RX_DESC_BASE +_+ 28) / 3 // >_<\n\
         fr d-_-b upid ~> proc_create {{net_cli}} // >_< hr_write_gs_offset_u64 16 / upid // >_<\n\
         fr d-_-b uslot ~> proc_alloc_pml4_slot upid // >_<\n\
         fr d-_-b upml4 ~> MEM_USER_PML4_POOL +_+ (uslot *_* 4096) >_<\n\
         hr_page_map upml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
         vma_create upid / USER_CODE_BASE / (USER_CODE_BASE +_+ 4096) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
         fr d-_-b sfd ~> syscall_dispatch 20 / 2 / 1 / 0 / 0 / 0 // >_<\n\
         hr_memory_write_u8 (USER_CODE_BASE +_+ 2) / 31 // >_< hr_memory_write_u8 (USER_CODE_BASE +_+ 3) / 144 // >_<\n\
         syscall_dispatch 24 / sfd / USER_CODE_BASE / 16 / 0 / 0 // >_<\n\
         fr d-_-b got ~> syscall_dispatch 26 / sfd / (USER_CODE_BASE +_+ 64) / 128 / 0 / 0 // >_<\n\
         ngl (got =_= 4) >_<\n\
         ngl (((hr_memory_read_u8 (USER_CODE_BASE +_+ 64) //) =_= 80) &&> ((hr_memory_read_u32 (USER_CODE_BASE +_+ 68) //) =_= 0)) >_<\n\
         ~//~ 3. Scratch TX bounds when E1000 disabled + SYS_SEND negative rejection & MSS segmentation\n\
         hr_memory_write_u32 MEM_NET_ENABLED / 0 // >_<\n\
         hr_memory_write_u32 (NET_PKT_SCRATCH +_+ 2048) / 3405691582 // >_<\n\
         tcp_send_response pkt / 8080 / 55555 / 100 / 1000 / TCP_ACK / USER_CODE_BASE / 2000 // >_<\n\
         tcp_send_response pkt / 8080 / 55555 / 100 / 1000 / TCP_ACK / USER_CODE_BASE / 1000 // >_<\n\
         ngl ((hr_memory_read_u32 (NET_PKT_SCRATCH +_+ 2048) //) =_= 3405691582) >_<\n\
         hr_memory_write_u32 MEM_NET_ENABLED / 1 // >_<\n\
         fr d-_-b tx0 ~> e1000_get_tx_pkts // >_<\n\
         ngl ((syscall_dispatch 25 / sfd / USER_CODE_BASE / (0 -_- 5) / 0 / 0 //) <3 0) >_<\n\
         fr d-_-b sent_rc ~> syscall_dispatch 25 / sfd / USER_CODE_BASE / 3000 / 0 / 0 // >_<\n\
         ngl ((sent_rc =_= 3000) &&> (((e1000_get_tx_pkts //) -_- tx0) =_= 3)) >_<\n"
            .to_string(),
    );
    let out = run_r4_hr(&parts.join("\n"));
    assert_eq!(out, vec!["love"; 6]);
}

#[test]
fn test_r4_c10_ioring_ring_bounds_negative_submit_and_vmo_map_va() {
    let mut parts = build_r4_kernel_base();
    parts.push(
        "cook syscall_current_pid || ~> d-_-b {uwu} cooked (hr_read_gs_offset_u64 16 //) >_< {owo}\n\
         port_init // >_< irq_route_init // >_< proc_init // >_< ioring_init // >_<\n\
         fr d-_-b upid ~> proc_create {{io_cli}} // >_< hr_write_gs_offset_u64 16 / upid // >_<\n\
         ~//~ 1. Reject entries <= 0\n\
         ngl ((sys_ioring_setup 0 / 0 //) =_= (0 -_- 22)) >_<\n\
         ngl ((sys_ioring_setup (0 -_- 8) / 0 //) =_= (0 -_- 22)) >_<\n\
         ~//~ 2. Clamp entries = 256 to 64 so Ring r0 never overflows into adjacent Ring r1\n\
         fr d-_-b r0 ~> sys_ioring_setup 256 / 0 // >_<\n\
         fr d-_-b r1 ~> sys_ioring_setup 64 / 0 // >_<\n\
         fr d-_-b sq0_desc ~> MEM_IORING_SQ_TABLE +_+ ((ioring_find_slot r0 //) *_* 64) >_<\n\
         fr d-_-b sq1_desc ~> MEM_IORING_SQ_TABLE +_+ ((ioring_find_slot r1 //) *_* 64) >_<\n\
         fr d-_-b sq0_buf ~> hr_memory_read_u64 (sq0_desc +_+ 24) // >_<\n\
         fr d-_-b sq1_buf ~> hr_memory_read_u64 (sq1_desc +_+ 24) // >_<\n\
         ngl ((hr_memory_read_u32 (sq0_desc +_+ 8) //) =_= 64) >_<\n\
         hr_memory_write_u32 sq1_buf / 322420463 // >_<\n\
         hr_memory_write_u32 (sq0_buf +_+ (64 *_* 64)) / 99 // >_<\n\
         hr_memory_write_u32 sq1_buf / 322420463 // >_<\n\
         fr d-_-b cq0_desc ~> MEM_IORING_CQ_TABLE +_+ ((ioring_find_slot r0 //) *_* 64) >_<\n\
         fr d-_-b cq1_desc ~> MEM_IORING_CQ_TABLE +_+ ((ioring_find_slot r1 //) *_* 64) >_<\n\
         fr d-_-b cq1_buf ~> hr_memory_read_u64 (cq1_desc +_+ 24) // >_<\n\
         hr_memory_write_u32 cq1_buf / 322420463 // >_<\n\
         ~//~ CQ full (130 unread >= 128 cap) rejects overwrite with -28; advancing cq_head allows safe wrap\n\
         hr_memory_write_u32 (cq0_desc +_+ 16) / 130 // >_<\n\
         hr_memory_write_u32 (sq0_desc +_+ 12) / 130 // >_< hr_memory_write_u32 (sq0_desc +_+ 16) / 132 // >_<\n\
         fr d-_-b full_rc ~> sys_ioring_enter r0 / 2 / 0 / 0 // >_<\n\
         hr_memory_write_u32 (cq0_desc +_+ 12) / 130 // >_<\n\
         sys_ioring_enter r0 / 2 / 0 / 0 // >_<\n\
         ngl ((full_rc =_= (0 -_- 28)) &&> ((hr_memory_read_u32 sq1_buf //) =_= 322420463) &&> ((hr_memory_read_u32 cq1_buf //) =_= 322420463)) >_<\n\
         ~//~ 3. Reject negative to_submit & handle negative sq_head via bitmask\n\
         ngl ((sys_ioring_enter r0 / (0 -_- 1) / 0 / 0 //) =_= (0 -_- 22)) >_<\n\
         hr_memory_write_u32 (sq0_buf -_- 64) / 999 // >_<\n\
         hr_memory_write_u32 (sq0_desc +_+ 12) / (0 -_- 1) // >_< hr_memory_write_u32 (sq0_desc +_+ 16) / 0 // >_<\n\
         ngl ((sys_ioring_enter r0 / 1 / 0 / 0 //) =_= 1) >_<\n\
         ~//~ 4. Reject IORING_OP_VMO_MAP (opcode 4) targeting kernel table VA for user PID\n\
         fr d-_-b cq0_buf ~> hr_memory_read_u64 (cq0_desc +_+ 24) // >_<\n\
         fr d-_-b cur_h ~> hr_memory_read_u32 (sq0_desc +_+ 12) // >_<\n\
         fr d-_-b sqe_k ~> sq0_buf +_+ ((cur_h &> 63) *_* 64) >_<\n\
         hr_memory_write_u32 sqe_k / IORING_OP_VMO_MAP // >_<\n\
         hr_memory_write_u32 (sqe_k +_+ 8) / 1 // >_<\n\
         hr_memory_write_u64 (sqe_k +_+ 16) / KERNEL_TABLE_WINDOW_START // >_<\n\
         hr_memory_write_u64 (sqe_k +_+ 24) / 4096 // >_<\n\
         hr_memory_write_u64 (sqe_k +_+ 40) / 4242 // >_<\n\
         hr_memory_write_u32 (sq0_desc +_+ 16) / (cur_h +_+ 1) // >_<\n\
         fr d-_-b cq_t0 ~> hr_memory_read_u32 (cq0_desc +_+ 16) // >_<\n\
         sys_ioring_enter r0 / 1 / 0 / 0 // >_<\n\
         fr d-_-b cqe_k ~> cq0_buf +_+ ((cq_t0 &> 63) *_* 32) >_<\n\
         ngl ((hr_memory_read_u64 (cqe_k +_+ 8) //) =_= (0 -_- 14)) >_<\n"
            .to_string(),
    );
    let out = run_r4_hr(&parts.join("\n"));
    assert_eq!(out, vec!["love"; 7]);
}

#[test]
fn test_r4_c11_dma_cache_preserves_payload_and_sg_dtt_bounds() {
    let mut parts = build_r4_kernel_base();
    parts.push(
        "iommu_init 0 / 0 // >_<\n\
         ~//~ 1. Populate 0xDEADBEEF across multiple 64B cache lines and 64-bit high VA (> 4 GiB)\n\
         fr d-_-b dma_buf ~> 37000000 >_<\n\
         hr_memory_write_u32 dma_buf / 3735928559 // >_<\n\
         hr_memory_write_u32 (dma_buf +_+ 64) / 3735928559 // >_<\n\
         hr_memory_write_u32 (dma_buf +_+ 128) / 3735928559 // >_<\n\
         hr_memory_write_u32 (dma_buf +_+ 192) / 3735928559 // >_<\n\
         dma_cache_flush dma_buf / 256 // >_<\n\
         dma_cache_invalidate dma_buf / 256 // >_<\n\
         dma_cache_clean dma_buf / 256 // >_<\n\
         ngl (((hr_memory_read_u32 dma_buf //) =_= 3735928559) &&> ((hr_memory_read_u32 (dma_buf +_+ 64) //) =_= 3735928559) &&> ((hr_memory_read_u32 (dma_buf +_+ 128) //) =_= 3735928559) &&> ((hr_memory_read_u32 (dma_buf +_+ 192) //) =_= 3735928559)) >_<\n\
         ~//~ Verify 64-bit address (4296015936 = 0x1_0010_0040) never truncates to 0x0010_0040 (1048640)\n\
         hr_memory_write_u32 1048640 / 3405691582 // >_<\n\
         jk d-_-b hi64_ok ~> 0 >_<\n\
         vibe (hr_memory_read_u32 dma_buf //) =_= 3735928559 {uwu}\n\
             dma_cache_invalidate 4296015936 / 64 // >_<\n\
             dma_cache_flush 4296015936 / 64 // >_<\n\
             dma_cache_clean (dma_buf +_+ 12) / 128 // >_<\n\
             vibe ((hr_memory_read_u32 1048640 //) =_= 3405691582) &&> ((hr_memory_read_u32 dma_buf //) =_= 3735928559) {uwu} hi64_ok ~> 1 >_< {owo}\n\
         {owo}\n\
         ngl (hi64_ok =_= 1) >_<\n\
         ~//~ 2. Enforce SG segment bounds (idx >= 15 -> -22) & SG table capacity (16 tables -> -12)\n\
         hr_memory_write_u32 MEM_SG_COUNT / 0 // >_<\n\
         fr d-_-b sg0 ~> dma_sg_create 4 // >_<\n\
         fr d-_-b sg1 ~> dma_sg_create 4 // >_<\n\
         ngl ((sg0 =_= 0) &&> (sg1 =_= 1)) >_<\n\
         ngl ((dma_sg_add_segment sg0 / 14 / 4096 / 0 / 4096 //) =_= 1) >_<\n\
         ngl ((dma_sg_add_segment sg0 / 15 / 8192 / 0 / 4096 //) =_= (0 -_- 22)) >_<\n\
         ngl ((dma_sg_add_segment sg0 / (0 -_- 1) / 8192 / 0 / 4096 //) =_= (0 -_- 22)) >_<\n\
         ngl ((hr_memory_read_u32 (MEM_SG_TABLE +_+ 512) //) =_= 4) >_<\n\
         hr_memory_write_u32 MEM_SG_COUNT / 16 // >_<\n\
         ngl ((dma_sg_create 2 //) =_= (0 -_- 12)) >_<\n\
         ~//~ 3. Enforce DTT table capacity (MAX_DTT_ENTRIES = 256 -> -12 when full)\n\
         jk d-_-b di ~> 0 >_<\n\
         hr_memory_write_u32 MEM_DTT_COUNT / 0 // >_<\n\
         doomscroll di <3 MAX_DTT_ENTRIES {uwu}\n\
             dtt_map_iova (4096 *_* (di +_+ 1)) / 0 / 8192 / 0 / 4096 / 0 / DTT_FLAG_READ / 0 // >_<\n\
             di ~> di +_+ 1 >_<\n\
         {owo}\n\
         ngl ((dtt_map_iova 99999744 / 0 / 8192 / 0 / 4096 / 0 / DTT_FLAG_READ / 0 //) =_= (0 -_- 12)) >_<\n"
            .to_string(),
    );
    let out = run_r4_hr(&parts.join("\n"));
    assert_eq!(out, vec!["love"; 9]);
}

#[test]
fn test_r4_m02_fs_server_unsandboxed_userslice_and_64bit_caps() {
    let mut parts = build_r4_kernel_base();
    parts.push(
        "cook syscall_current_pid || ~> d-_-b {uwu} cooked (hr_read_gs_offset_u64 16 //) >_< {owo}\n\
         cook pci_find_e1000 |SerialPort s| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_init || {uwu} {owo}\n\
         cook vfs_mount_exfat || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_unmount || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_open |d-_-b a| ~> d-_-b {uwu} cooked 3 >_< {owo}\n\
         cook vfs_read |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {uwu} hr_memory_write_u32 b / 1111 // >_< cooked 4 >_< {owo}\n\
         cook vfs_write |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {uwu} cooked c >_< {owo}\n\
         cook vfs_close |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_stat |d-_-b a, d-_-b b| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_seek |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_fstat |d-_-b a, d-_-b b| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_sync || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_delete |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_truncate |d-_-b a, d-_-b b| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_mkdir |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_readdir |d-_-b a, d-_-b b| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook vfs_readdir_bounded |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         cook exfat_bcache_get_dirty_count || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
         og d-_-b MEM_EXFAT_BCACHE_STATS ~> 12417536 >_<\n"
            .to_string(),
    );
    parts.push(clean_driver_source(E1000_R4_HR));
    parts.push(clean_driver_source(FS_SERVER_R4_HR));
    parts.push(clean_driver_source(NET_DRV_R4_HR));
    parts.push(
        "port_init // >_< irq_route_init // >_< proc_init // >_<\n\
         fr d-_-b fs_pid ~> proc_create {{fs_srv}} // >_<\n\
         fr d-_-b net_pid ~> proc_create {{net_drv}} // >_<\n\
         fr d-_-b user_pid ~> proc_create {{unsandboxed_app}} // >_<\n\
         ~//~ Confirm user_pid > 1 and NOT sandboxed (sandbox_find_slot == -1)\n\
         ngl ((user_pid </3 1) &&> ((sandbox_find_slot user_pid //) =_= (0 -_- 1))) >_<\n\
         fs_server_init fs_pid // >_<\n\
         fr d-_-b fs_port ~> fs_server_get_port // >_<\n\
         fr d-_-b u_port ~> port_create user_pid // >_< fr d-_-b u_cap ~> port_get_cap u_port // >_<\n\
         proc_add_port user_pid / u_port // >_<\n\
         port_grant_rights u_port / user_pid / 0 / fs_pid / RIGHT_WRITE // >_<\n\
         fr d-_-b u_fs_cap ~> port_grant_badged fs_port / fs_pid / user_pid / 3 / 777 // >_<\n\
         fr d-_-b orig_sec ~> hr_memory_read_u64 MEM_CAP_SECRET // >_<\n\
         hr_memory_write_u32 MEM_EXFAT_BCACHE_STATS / 4294967295 // >_<\n\
         ~//~ Unsandboxed user_pid > 1 attempts FS_MSG_CACHE_STATS & FS_MSG_READ onto MEM_CAP_SECRET\n\
         port_send fs_port / user_pid / u_fs_cap / FS_MSG_CACHE_STATS / MEM_CAP_SECRET / 0 / 0 / 0 // >_<\n\
         fs_server_poll // >_<\n\
         port_recv u_port / user_pid / u_cap / 38000000 / 38000008 / 38000016 / 38000024 / 38000032 // >_<\n\
         ngl ((hr_memory_read_u32 38000000 //) =_= FS_RESP_ERROR) >_<\n\
         port_send fs_port / user_pid / u_fs_cap / FS_MSG_READ / 0 / MEM_CAP_SECRET / 4 / 0 // >_<\n\
         fs_server_poll // >_<\n\
         port_recv u_port / user_pid / u_cap / 38000000 / 38000008 / 38000016 / 38000024 / 38000032 // >_<\n\
         ngl ((hr_memory_read_u32 38000000 //) =_= FS_RESP_ERROR) >_<\n\
         ngl ((hr_memory_read_u64 MEM_CAP_SECRET //) =_= orig_sec) >_<\n\
         ~//~ 2. Verify e1000_queue_async_packet delivers via full 64-bit client_cap (> 2^32)\n\
         net_drv_init net_pid // >_<\n\
         fr d-_-b net_cli_cap ~> port_grant_rights u_port / user_pid / 0 / net_pid / RIGHT_WRITE // >_<\n\
         ngl ((net_cli_cap <>> 32) </3 0) >_<\n\
         net_drv_register_client u_port / net_cli_cap // >_<\n\
         fr d-_-b q_rc ~> e1000_queue_async_packet 38100000 / 64 // >_<\n\
         ngl ((q_rc =_= 1) &&> ((port_msg_count u_port //) =_= 1)) >_<\n"
            .to_string(),
    );
    let out = run_r4_hr(&parts.join("\n"));
    assert_eq!(out, vec!["love"; 6]);
}

#[test]
fn test_r4_c13_virtio_net_rx_used_len_overflow_and_underflow_clamped() {
    let vring = strip_tax_imports(include_str!("../../boot/src/drivers/virtio_ring.hr"));
    let vnet = strip_tax_imports(include_str!("../../boot/src/drivers/virtio_net.hr"));
    let mut parts = build_r4_kernel_base();
    parts.push(vring);
    parts.push(vnet);
    parts.push(
        "~//~ Set up initialized VirtIO-Net state + RX virtqueue with 16 descriptors\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ 0) / 37000000 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ 24) / 1 // >_<\n\
         virtqueue_init_split MEM_VIRTIO_NET_RX_VQ / 0 / 16 / MEM_VIRTIO_NET_RX_DESC / MEM_VIRTIO_NET_RX_AVAIL / MEM_VIRTIO_NET_RX_USED / 0 // >_<\n\
         fr d-_-b out_buf ~> 39000000 >_<\n\
         hr_memory_write_u32 (out_buf +_+ 0) / 305419896 // >_<\n\
         hr_memory_write_u32 (out_buf +_+ 64) / 3405691582 // >_<\n\
         hr_memory_write_u32 (out_buf +_+ 2048) / 3735928559 // >_<\n\
         ~//~ 1. Malicious hypervisor returns used.len = 65535 (> VIRTIO_NET_BUF_SIZE = 2048) -> dropped, canaries intact!\n\
         hr_memory_write_u16 (MEM_VIRTIO_NET_RX_USED +_+ 2) / 1 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 4) / 0 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 8) / 65535 // >_<\n\
         fr d-_-b ov_rc ~> virtio_net_receive_packet out_buf // >_<\n\
         ngl (ov_rc <=3 0) >_<\n\
         ngl (((hr_memory_read_u32 out_buf //) =_= 305419896) &&> ((hr_memory_read_u32 (out_buf +_+ 2048) //) =_= 3735928559)) >_<\n\
         ~//~ 2. Malicious hypervisor returns used.len = 4 (< 10B virtio_net_hdr) -> dropped without underflow!\n\
         hr_memory_write_u16 (MEM_VIRTIO_NET_RX_USED +_+ 2) / 2 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 12) / 1 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 16) / 4 // >_<\n\
         fr d-_-b uf_rc ~> virtio_net_receive_packet out_buf // >_<\n\
         ngl (uf_rc <=3 0) >_<\n\
         ~//~ 3. Valid used.len = VIRTIO_NET_HDR_SIZE + 64 copies strictly 64B, preserving +64 canary!\n\
         fr d-_-b rx2 ~> MEM_VIRTIO_NET_RX_BUFS +_+ (2 *_* VIRTIO_NET_BUF_SIZE) >_<\n\
         hr_memory_write_u32 (rx2 +_+ VIRTIO_NET_HDR_SIZE) / 4277009102 // >_<\n\
         hr_memory_write_u32 (rx2 +_+ VIRTIO_NET_HDR_SIZE +_+ 64) / 2576980377 // >_<\n\
         hr_memory_write_u16 (MEM_VIRTIO_NET_RX_USED +_+ 2) / 3 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 20) / 2 // >_<\n\
         hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 24) / (VIRTIO_NET_HDR_SIZE +_+ 64) // >_<\n\
         fr d-_-b ok_len ~> virtio_net_receive_packet out_buf // >_<\n\
         ngl (ok_len =_= 64) >_<\n\
         ngl (((hr_memory_read_u32 out_buf //) =_= 4277009102) &&> ((hr_memory_read_u32 (out_buf +_+ 64) //) =_= 3405691582)) >_<\n"
            .to_string(),
    );
    let out = run_r4_hr(&parts.join("\n"));
    assert_eq!(out, vec!["love"; 5]);
}
