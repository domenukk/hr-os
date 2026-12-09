//! Track H.3 (`worker-h3f`) Gate R Security Regression Suite:
//! 1. `MSG_TYPE_VMO_TRANSFER` / `MSG_TYPE_VMO_GRANT` ownership hijack & `!VMO_FLAG_LOANED` enforcement
//! 2. `768`-page (`3 MiB`) VMO non-aliasing radix, `[0x7000_0000..0x9000_0000)` CoW refcounts, & 64-bit overflow bounds
//! 3. Ring-0 daemon IPC `userslice_check_*` confinement (`fs_server`, `usb_msd_drv`, `net_drv`) & `SYS_SOCKET` OOB/hijack fixes

use super::{run_kernel_hr, run_kernel_hr_from_pa};

fn strip_daemon_src(src: &str) -> String {
    let mut out = Vec::new();
    let mut in_jb = false;
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with("tax ") {
            continue;
        }
        if t.starts_with("jailbreak") {
            in_jb = true;
            continue;
        }
        if in_jb {
            if t == "{owo}" {
                in_jb = false;
            }
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

#[test]
fn test_h3f_blocker1_vmo_transfer_and_grant_hijack_denied() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
        fr d-_-b exfat_pid ~> proc_create {{exfat_service}} // >_<\n\
        fr d-_-b usb_pid ~> proc_create {{usb_storage_srv}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{cosmobrowse.elf}} // >_<\n\
        ~//~ Confine cosmobrowse.elf with SB_W1_BROWSER (includes SYS_PORT_SEND=52, SYS_PORT_CREATE=57, SYS_PORT_GET_CAP=58)\n\
        sandbox_enter_ext rogue_pid / 5443 / 2184183936 / 67617023 / 0 / SANDBOX_DENY_SIGSYS // >_<\n\
        fr d-_-b priv_vmo ~> vmo_create_obj exfat_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b priv_eb ~> vmo_find_entry priv_vmo // >_<\n\
        hr_memory_write_u32 (hr_memory_read_u64 (priv_eb +_+ 16) //) / 3735928559 // >_<\n\
        ~//~ Rogue cosmobrowse.elf creates its own port & sends MSG_TYPE_VMO_TRANSFER(5) / GRANT(4) targeting priv_vmo\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        fr d-_-b r_port ~> syscall_dispatch 57 / 0 / 0 / 0 / 0 / 0 // >_<\n\
        fr d-_-b r_cap ~> syscall_dispatch 58 / r_port / 0 / 0 / 0 / 0 // >_<\n\
        fr d-_-b ubuf ~> USER_CODE_BASE +_+ 4096 >_<\n\
        hr_memory_write_u64 (ubuf +_+ 8) / r_cap // >_<\n\
        hr_memory_write_u32 (ubuf +_+ 16) / MSG_TYPE_VMO_TRANSFER // >_<\n\
        hr_memory_write_u32 (ubuf +_+ 24) / priv_vmo // >_<\n\
        ngl ((syscall_dispatch 52 / r_port / ubuf / 56 / 0 / 0 //) <3 0) >_<\n\
        hr_memory_write_u32 (ubuf +_+ 16) / MSG_TYPE_VMO_GRANT // >_<\n\
        ngl ((syscall_dispatch 52 / r_port / ubuf / 56 / 0 / 0 //) <3 0) >_<\n\
        ~//~ Out-of-bounds p0 == 0 and p0 == 999 rejected\n\
        hr_memory_write_u32 (ubuf +_+ 24) / 0 // >_<\n\
        ngl ((syscall_dispatch 52 / r_port / ubuf / 56 / 0 / 0 //) <3 0) >_<\n\
        hr_memory_write_u32 (ubuf +_+ 24) / 999 // >_<\n\
        ngl ((syscall_dispatch 52 / r_port / ubuf / 56 / 0 / 0 //) <3 0) >_<\n\
        ~//~ Verify priv_vmo owner_pid is still exfat_pid, refcount still 1, queue empty, & SYS_VMO_MAP(81) denied!\n\
        ngl ((hr_memory_read_u32 (priv_eb +_+ 4) //) =_= exfat_pid) >_<\n\
        ngl ((hr_memory_read_u32 (priv_eb +_+ 28) //) =_= 1) >_<\n\
        ngl ((port_msg_count r_port //) =_= 0) >_<\n\
        ngl ((syscall_dispatch 81 / priv_vmo / 50331648 / VMO_FLAG_WRITABLE / 0 / 0 //) <3 0) >_<\n\
        ~//~ Loaned VMO owned by rogue_pid MUST NOT be transferred via MSG_TYPE_VMO_TRANSFER(5)\n\
        fr d-_-b r_own ~> vmo_create_obj rogue_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b r_loan ~> sys_vmo_loan r_own / rogue_pid / VMO_FLAG_READABLE // >_<\n\
        ngl (r_loan </3 0) >_<\n\
        hr_memory_write_u32 (ubuf +_+ 16) / MSG_TYPE_VMO_TRANSFER // >_<\n\
        hr_memory_write_u32 (ubuf +_+ 24) / r_own // >_<\n\
        ngl ((syscall_dispatch 52 / r_port / ubuf / 56 / 0 / 0 //) <3 0) >_<\n\
        ~//~ Legitimate owner exfat_pid CAN grant and transfer its unloaned VMO to usb_pid\n\
        fr d-_-b u_port ~> port_create usb_pid // >_<\n\
        fr d-_-b ex_to_u ~> port_grant_rights u_port / usb_pid / 0 / exfat_pid / RIGHT_WRITE // >_<\n\
        ngl (port_send u_port / exfat_pid / ex_to_u / MSG_TYPE_VMO_GRANT / priv_vmo / 0 / 0 / 0 //) >_<\n\
        ngl ((hr_memory_read_u32 (priv_eb +_+ 28) //) =_= 2) >_<\n\
        ngl (port_send u_port / exfat_pid / ex_to_u / MSG_TYPE_VMO_TRANSFER / priv_vmo / 0 / 0 / 0 //) >_<\n\
        ngl ((hr_memory_read_u32 (priv_eb +_+ 4) //) =_= usb_pid) >_<\n",
    );
    assert_eq!(
        out,
        vec![
            "love", "love", "love", "love", "love", "love", "love", "love", "love", "love", "0",
            "love", "0", "love",
        ]
    );
}

#[test]
fn test_h3f_blocker2_768page_radix_high_pa_cow_refcount_and_64bit_overflow() {
    let high_buddy_start: i64 = 0x8500_0000;
    let (out, _maps) = run_kernel_hr_from_pa(
        "\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        pager_init // >_<\n\
        hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
        fr d-_-b gpu_pid ~> proc_create {{gpu_drv}} // >_<\n\
        fr d-_-b cli_pid ~> proc_create {{client}} // >_<\n\
        ~//~ 1. 768-page (3 MiB = FB_SIZE_BYTES) VMO resolves distinct non-aliasing pages 0..767\n\
        fr d-_-b fb_vmo ~> vmo_create_obj gpu_pid / 3145728 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE |> VMO_FLAG_SHARED) // >_<\n\
        ngl (fb_vmo </3 0) >_<\n\
        fr d-_-b fb_eb ~> vmo_find_entry fb_vmo // >_<\n\
        fr d-_-b fb_pa ~> hr_memory_read_u64 (fb_eb +_+ 16) // >_<\n\
        fr d-_-b p0 ~> vmo_resolve_checked_page fb_vmo / fb_pa / 0 / 0 // >_<\n\
        fr d-_-b p64 ~> vmo_resolve_checked_page fb_vmo / fb_pa / 0 / 64 // >_<\n\
        fr d-_-b p767 ~> vmo_resolve_checked_page fb_vmo / fb_pa / 0 / 767 // >_<\n\
        fr d-_-b p768 ~> vmo_resolve_checked_page fb_vmo / fb_pa / 0 / 768 // >_<\n\
        ngl ((p0 !_= 0) &&> (p0 !_= p64)) >_<\n\
        ngl ((p64 =_= (p0 +_+ (64 *_* 4096))) &&> (p767 =_= (p0 +_+ (767 *_* 4096)))) >_<\n\
        ngl (p768 =_= 0) >_<\n\
        ~//~ CoW clone requires explicit grant on VMO_FLAG_SHARED, with offset_bytes = 262144 & radix page 700\n\
        fr d-_-b ungranted ~> sys_vmo_clone cli_pid / fb_vmo / 262144 / 2883584 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ipc_record_vmo_grant fb_vmo / cli_pid / 1 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b sub_clone ~> sys_vmo_clone cli_pid / fb_vmo / 262144 / 2883584 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((ungranted <3 0) &&> (sub_clone </3 0)) >_<\n\
        ngl ((vmo_resolve_checked_page sub_clone / 0 / 1 / 0 //) =_= p64) >_<\n\
        ngl ((vmo_resolve_checked_page sub_clone / 0 / 1 / 703 //) =_= p767) >_<\n\
        ngl ((vmo_resolve_checked_page sub_clone / 0 / 1 / 704 //) =_= 0) >_<\n\
        ngl (vmo_radix_insert sub_clone / 700 / (p0 +_+ 4096) //) >_<\n\
        ngl ((vmo_radix_lookup sub_clone / 60 //) =_= 0) >_<\n\
        ~//~ 2. High buddy PA (> 0x72BF_2000, starting >= 0x8500_0000) preserves CoW refcount >= 2 & copies on #PF\n\
        hr_write_gs_offset_u64 16 / cli_pid // >_<\n\
        fr d-_-b hi_vmo ~> vmo_create_obj cli_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b hi_pa ~> hr_memory_read_u64 ((vmo_find_entry hi_vmo //) +_+ 16) // >_<\n\
        ngl (hi_pa </3 1925120000) >_<\n\
        hr_memory_write_u32 hi_pa / 3405691582 // >_<\n\
        ngl (vmo_map_obj hi_vmo / cli_pid / 1073741824 / VMO_FLAG_WRITABLE //) >_<\n\
        fr d-_-b hi_clone ~> sys_vmo_clone cli_pid / hi_vmo / 0 / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl (hi_clone </3 0) >_<\n\
        ngl ((frame_refcount_get hi_pa //) =_= 2) >_<\n\
        ngl (handle_page_fault 1073741824 / 3 / USER_CODE_BASE //) >_<\n\
        ngl ((frame_refcount_get hi_pa //) =_= 1) >_<\n\
        fr d-_-b c_pml4 ~> MEM_USER_PML4_POOL +_+ ((proc_get_pml4_slot cli_pid //) *_* 4096) >_<\n\
        fr d-_-b new_pa ~> (hr_page_get_pte c_pml4 / 1073741824 //) &> PTE_PHYS_ADDR_MASK >_<\n\
        ngl ((new_pa !_= 0) &&> (new_pa !_= hi_pa)) >_<\n\
        ngl ((hr_memory_read_u32 new_pa //) =_= 3405691582) >_<\n\
        ~//~ 3. 64-bit signed overflow & bounds rejection in vmo_create_obj & sys_vmo_clone\n\
        ngl ((vmo_create_obj cli_pid / 9223372036854771713 / 3 //) <3 0) >_<\n\
        ngl ((vmo_create_obj cli_pid / 4194305 / 3 //) <3 0) >_<\n\
        ngl ((sys_vmo_clone cli_pid / hi_vmo / 4096 / 9223372036854771712 / 3 //) <3 0) >_<\n\
        ngl ((sys_vmo_clone cli_pid / hi_vmo / 4096 / 4096 / 3 //) <3 0) >_<\n",
        high_buddy_start,
    );
    assert_eq!(
        out,
        vec![
            "love", "love", "love", "love", "love", "love", "love", "love", "0", "love", "love",
            "0", "love", "love", "0", "love", "love", "love", "love", "love", "love", "love",
        ]
    );
}

fn blocker3_daemon_and_socket_script(fs_srv: &str, usb_drv: &str, net_drv: &str) -> String {
    format!(
        "\
        cook vfs_init || {{uwu}} {{owo}}\n\
        cook vfs_mount_exfat || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_unmount || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_open |d-_-b a| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
        cook vfs_read |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} hr_memory_write_u32 b / 4294967295 // >_< cooked 4 >_< {{owo}}\n\
        cook vfs_write |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked c >_< {{owo}}\n\
        cook vfs_close |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_stat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} hr_memory_write_u32 b / 4294967295 // >_< cooked 0 >_< {{owo}}\n\
        cook vfs_seek |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_fstat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} hr_memory_write_u32 b / 4294967295 // >_< cooked 0 >_< {{owo}}\n\
        cook vfs_sync || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_delete |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_truncate |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_mkdir |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_readdir |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} hr_memory_write_u32 b / 4294967295 // >_< cooked 1 >_< {{owo}}\n\
        cook vfs_readdir_bounded |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} hr_memory_write_u32 b / 4294967295 // >_< cooked 1 >_< {{owo}}\n\
        cook exfat_bcache_get_dirty_count || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        og d-_-b MEM_EXFAT_BCACHE_STATS ~> 12417536 >_<\n\
        cook e1000_read |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook e1000_write |d-_-b a, d-_-b b, d-_-b c| {{uwu}} {{owo}}\n\
        cook e1000_send |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
        cook smp_get_current_pid || ~> d-_-b {{uwu}} cooked (syscall_current_pid //) >_< {{owo}}\n\
        {fs_srv}\n\
        {usb_drv}\n\
        {net_drv}\n\
        jk SerialPort serial ~> SerialPort {{| data_port: 1016, lsr_port: 1021 |}} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        fr d-_-b fs_pid ~> proc_create {{{{exfat_service}}}} // >_<\n\
        fr d-_-b usb_pid ~> proc_create {{{{usb_storage_srv}}}} // >_<\n\
        fr d-_-b net_pid ~> proc_create {{{{net_drv}}}} // >_<\n\
        fr d-_-b srv_pid ~> proc_create {{{{net_server}}}} // >_<\n\
        fr d-_-b browser_pid ~> proc_create {{{{cosmobrowse.elf}}}} // >_<\n\
        fr d-_-b other_pid ~> proc_create {{{{tenant_other}}}} // >_<\n\
        proc_grant_irq_priv usb_pid // >_<\n\
        proc_grant_irq_priv net_pid // >_<\n\
        fs_server_init fs_pid // >_<\n\
        fr d-_-b fs_port ~> fs_server_get_port // >_<\n\
        fr d-_-b usb_port ~> usb_msd_init usb_pid // >_<\n\
        fr d-_-b net_port ~> net_drv_init net_pid // >_<\n\
        fr d-_-b b_port ~> port_create browser_pid // >_<\n\
        proc_add_port browser_pid / b_port // >_<\n\
        port_grant_rights b_port / browser_pid / 0 / fs_pid / RIGHT_WRITE // >_<\n\
        port_grant_rights b_port / browser_pid / 0 / usb_pid / RIGHT_WRITE // >_<\n\
        fr d-_-b b_fs_cap ~> port_grant_badged fs_port / fs_pid / browser_pid / 3 / 10003 // >_<\n\
        fr d-_-b b_usb_cap ~> port_grant_badged usb_port / usb_pid / browser_pid / 3 / 10005 // >_<\n\
        fr d-_-b b_net_cap ~> port_grant_badged net_port / net_pid / browser_pid / 3 / 10002 // >_<\n\
        ~//~ Confine browser_pid (SYS_KILL=9 denied; allow socket syscalls 20..26 = 133169152)\n\
        sandbox_enter_ext browser_pid / (5443 |> 133169152) / 2184183936 / 67617023 / 0 / SANDBOX_DENY_EPERM // >_<\n\
        fr d-_-b sb_slot ~> sandbox_find_slot browser_pid // >_<\n\
        fr d-_-b sb_mask_addr ~> MEM_SANDBOX_TABLE +_+ (sb_slot *_* SANDBOX_ENTRY_SIZE) +_+ SANDBOX_OFF_MASK_LO >_<\n\
        fr d-_-b orig_mask ~> hr_memory_read_u32 sb_mask_addr // >_<\n\
        ~//~ Fill MEM_EXFAT_BCACHE_STATS with 0xFFFFFFFF so an unvalidated memcpy would enable ALL syscalls!\n\
        hr_memory_write_u32 MEM_EXFAT_BCACHE_STATS / 4294967295 // >_<\n\
        hr_memory_write_u32 (MEM_EXFAT_BCACHE_STATS +_+ 4) / 4294967295 // >_<\n\
        ~//~ 1. Confined browser_pid attempts FS_MSG_CACHE_STATS / READ / STAT / FSTAT / READDIR / OPEN on sb_mask_addr\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_CACHE_STATS / sb_mask_addr / 0 / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READ / 0 / sb_mask_addr / 4 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_STAT / USER_CODE_BASE / sb_mask_addr / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_FSTAT / 0 / sb_mask_addr / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / USER_CODE_BASE / sb_mask_addr / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_OPEN / sb_mask_addr / 0 / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        ngl ((hr_memory_read_u32 sb_mask_addr //) =_= orig_mask) >_<\n\
        hr_write_gs_offset_u64 16 / browser_pid // >_<\n\
        ngl ((syscall_dispatch 9 / fs_pid / 9 / 0 / 0 / 0 //) <3 0) >_<\n\
        ~//~ 2. Confined browser_pid attempts USB_MSG_READ_SECTOR & WRITE_SECTOR on sb_mask_addr\n\
        hr_memory_write_u32 MEM_USB_RAMDISK_BASE / 4294967295 // >_<\n\
        port_send usb_port / browser_pid / b_usb_cap / USB_MSG_READ_SECTOR / 0 / sb_mask_addr / 0 / 0 // >_<\n\
        usb_msd_poll // >_<\n\
        port_send usb_port / browser_pid / b_usb_cap / USB_MSG_WRITE_SECTOR / 1 / MEM_CAP_SECRET / 0 / 0 // >_<\n\
        usb_msd_poll // >_<\n\
        ngl ((hr_memory_read_u32 sb_mask_addr //) =_= orig_mask) >_<\n\
        ngl ((hr_memory_read_u32 (MEM_USB_DRV_STATE +_+ 20) //) =_= 0) >_<\n\
        ~//~ 3. Confined browser_pid attempts NET_MSG_SEND_PKT on MEM_CAP_SECRET & NET_MSG_REGISTER hijack\n\
        port_send net_port / browser_pid / b_net_cap / NET_MSG_SEND_PKT / MEM_CAP_SECRET / 64 / 0 / 0 // >_<\n\
        net_drv_daemon_step net_port / net_pid // >_<\n\
        port_send net_port / browser_pid / b_net_cap / NET_MSG_REGISTER / b_port / 12345 / 1 / 0 // >_<\n\
        net_drv_daemon_step net_port / net_pid // >_<\n\
        ngl ((hr_memory_read_u32 (MEM_NET_DRV_STATE +_+ 16) //) =_= 0) >_<\n\
        ngl ((net_drv_get_client_cap //) =_= 0) >_<\n\
        ~//~ Unsandboxed net_server (srv_pid) CAN register via NET_MSG_REGISTER\n\
        fr d-_-b srv_net_cap ~> port_grant_rights net_port / net_pid / 0 / srv_pid / RIGHT_WRITE // >_<\n\
        fr d-_-b srv_port ~> port_create srv_pid // >_<\n\
        port_send net_port / srv_pid / srv_net_cap / NET_MSG_REGISTER / srv_port / 99 / 2 / 0 // >_<\n\
        net_drv_daemon_step net_port / net_pid // >_<\n\
        ngl ((net_drv_get_client_cap //) =_= ((2 <<> 32) |> 99)) >_<\n\
        ~//~ 4. SYS_SOCKET(20) succeeds at sk_count==0, fd=116 (idx=16) OOB rejected, & foreign PID rejected\n\
        hr_memory_write_u32 MEM_SOCKET_COUNT / 0 // >_<\n\
        fr d-_-b b_slot ~> proc_alloc_pml4_slot browser_pid // >_<\n\
        fr d-_-b b_pml4 ~> MEM_USER_PML4_POOL +_+ (b_slot *_* 4096) >_<\n\
        hr_page_map b_pml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
        vma_create browser_pid / USER_CODE_BASE / (USER_CODE_BASE +_+ 4096) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
        hr_write_gs_offset_u64 16 / browser_pid // >_<\n\
        fr d-_-b sock_fd ~> syscall_dispatch 20 / 2 / 1 / 0 / 0 / 0 // >_<\n\
        ngl (sock_fd =_= 100) >_<\n\
        ngl ((hr_memory_read_u32 (MEM_SOCKET_TABLE +_+ 4) //) =_= browser_pid) >_<\n\
        ~//~ Sentinel past MAX_SOCKETS: MEM_SOCKET_RX_LEN + 16*4 == MEM_SOCKET_PKT_HDR\n\
        hr_memory_write_u32 MEM_SOCKET_PKT_HDR / 11223344 // >_<\n\
        ngl ((syscall_dispatch 23 / 116 / 0 / 0 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        ngl ((syscall_dispatch 26 / 116 / USER_CODE_BASE / 4 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        ngl ((syscall_dispatch 21 / 116 / 8080 / 0 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        ngl ((syscall_dispatch 22 / 116 / 0 / 0 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        hr_memory_write_u8 (USER_CODE_BASE +_+ 2) / 31 // >_<\n\
        hr_memory_write_u8 (USER_CODE_BASE +_+ 3) / 144 // >_<\n\
        ngl ((syscall_dispatch 24 / 116 / USER_CODE_BASE / 16 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        ngl ((syscall_dispatch 25 / 116 / USER_CODE_BASE / 4 / 0 / 0 //) =_= (0 -_- 9)) >_<\n\
        ngl ((hr_memory_read_u32 MEM_SOCKET_PKT_HDR //) =_= 11223344) >_<\n\
        ~//~ SYS_CONNECT(24) rejects addrlen < 4 with -22 (EINVAL), succeeds for owner with addrlen == 16\n\
        ngl ((syscall_dispatch 24 / 100 / USER_CODE_BASE / 2 / 0 / 0 //) =_= (0 -_- 22)) >_<\n\
        ngl ((syscall_dispatch 24 / 100 / USER_CODE_BASE / 16 / 0 / 0 //) =_= 0) >_<\n\
        ~//~ Foreign PID (other_pid) denied SYS_BIND / LISTEN / CONNECT / SEND / RECV on browser_pid's fd=100\n\
        hr_memory_write_u32 MEM_SOCKET_RX_LEN / 4 // >_<\n\
        hr_write_gs_offset_u64 16 / other_pid // >_<\n\
        ngl ((syscall_dispatch 21 / 100 / 9090 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 22 / 100 / 0 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 24 / 100 / USER_CODE_BASE / 16 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 25 / 100 / USER_CODE_BASE / 4 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 26 / 100 / USER_CODE_BASE / 4 / 0 / 0 //) <3 0) >_<\n"
    )
}

#[test]
fn test_h3f_blocker3_ring0_daemon_ipc_userslice_and_sys_socket_bounds() {
    let fs_srv = strip_daemon_src(include_str!("../../boot/src/userspace/fs/fs_server.hr"));
    let usb_drv = strip_daemon_src(include_str!(
        "../../boot/src/userspace/drivers/usb_msd_drv.hr"
    ));
    let net_drv = strip_daemon_src(include_str!("../../boot/src/userspace/drivers/net_drv.hr"));
    let script = blocker3_daemon_and_socket_script(&fs_srv, &usb_drv, &net_drv);
    let out = run_kernel_hr(&script);
    assert_eq!(out, vec!["love"; 23]);
}

fn build_real_exfat_fs_stack() -> String {
    let exfat_read = strip_daemon_src(include_str!("../../boot/src/userspace/fs/exfat_read.hr"));
    let exfat_write = strip_daemon_src(include_str!("../../boot/src/userspace/fs/exfat_write.hr"));
    let exfat_wal = strip_daemon_src(include_str!("../../boot/src/userspace/fs/exfat_wal.hr"));
    let exfat_ls = strip_daemon_src(include_str!("../../boot/src/userspace/fs/exfat_ls.hr"));
    let vfs_src = strip_daemon_src(include_str!("../../boot/src/userspace/fs/vfs.hr"));
    let fs_srv = strip_daemon_src(include_str!("../../boot/src/userspace/fs/fs_server.hr"));
    let fs_cli = strip_daemon_src(include_str!("../../boot/src/userspace/fs/fs_client.hr"));
    format!(
        "\
        cook smp_get_current_pid || ~> d-_-b {{uwu}} cooked (syscall_current_pid //) >_< {{owo}}\n\
        og d-_-b TEST_EXFAT_RAMDISK ~> 30000000 >_<\n\
        cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}\n\
            hr_memcpy buf / (TEST_EXFAT_RAMDISK +_+ (lba *_* 512)) / 512 // >_<\n\
            cooked 0 >_<\n\
        {{owo}}\n\
        cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}\n\
            hr_memcpy (TEST_EXFAT_RAMDISK +_+ (lba *_* 512)) / buf / 512 // >_<\n\
            cooked 0 >_<\n\
        {{owo}}\n\
        cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}}\n\
            hr_memcpy buf / (TEST_EXFAT_RAMDISK +_+ (lba *_* 512)) / (cnt *_* 512) // >_<\n\
            cooked 0 >_<\n\
        {{owo}}\n\
        cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}}\n\
            hr_memcpy (TEST_EXFAT_RAMDISK +_+ (lba *_* 512)) / buf / (cnt *_* 512) // >_<\n\
            cooked 0 >_<\n\
        {{owo}}\n\
        {exfat_read}\n\
        {exfat_write}\n\
        {exfat_wal}\n\
        {exfat_ls}\n\
        {vfs_src}\n\
        {fs_srv}\n\
        {fs_cli}\n"
    )
}

fn h3g_readdir_setup_body() -> &'static str {
    "\
    jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
    csprng_init // >_<\n\
    port_init // >_<\n\
    irq_route_init // >_<\n\
    proc_init // >_<\n\
    hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
    ~//~ Format real ExFAT boot sector at LBA 0 & FAT at LBA 1 (root cluster = 2, 1024B clusters)\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 3) / 69 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 4) / 88 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 5) / 70 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 6) / 65 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 7) / 84 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 80) / 1 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 84) / 1 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 88) / 2 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 92) / 32 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 96) / 2 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 108) / 9 // >_<\n\
    hr_memory_write_u8 (TEST_EXFAT_RAMDISK +_+ 109) / 1 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 512) / 4177526528 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 516) / 4294967295 // >_<\n\
    hr_memory_write_u32 (TEST_EXFAT_RAMDISK +_+ 520) / 4294967295 // >_<\n\
    fr d-_-b fs_pid ~> proc_create {{exfat_service}} // >_<\n\
    fr d-_-b browser_pid ~> proc_create {{cosmobrowse.elf}} // >_<\n\
    ngl ((fs_server_init fs_pid //) =_= 0) >_<\n\
    fr d-_-b fs_port ~> fs_server_get_port // >_<\n\
    fr d-_-b b_port ~> port_create browser_pid // >_<\n\
    fr d-_-b b_own_cap ~> port_get_cap b_port // >_<\n\
    proc_add_port browser_pid / b_port // >_<\n\
    port_grant_rights b_port / browser_pid / 0 / fs_pid / RIGHT_WRITE // >_<\n\
    fr d-_-b b_fs_cap ~> port_grant_badged fs_port / fs_pid / browser_pid / 3 / 10003 // >_<\n\
    sandbox_enter_ext browser_pid / 5443 / 2184183936 / 67617023 / 0 / SANDBOX_DENY_EPERM // >_<\n\
    ~//~ Map USER_CODE_BASE and USER_STACK_TOP-4096 with PTE_USER_RW for browser_pid\n\
    fr d-_-b bg_slot ~> proc_alloc_pml4_slot browser_pid // >_<\n\
    fr d-_-b bg_pml4 ~> MEM_USER_PML4_POOL +_+ (bg_slot *_* 4096) >_<\n\
    hr_page_map bg_pml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
    hr_page_map bg_pml4 / (USER_STACK_TOP -_- 4096) / 1900023808 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
    vma_create browser_pid / USER_CODE_BASE / (USER_CODE_BASE +_+ 4096) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
    vma_create browser_pid / (USER_STACK_TOP -_- 4096) / USER_STACK_TOP / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
    fr d-_-b root_path ~> USER_CODE_BASE +_+ 128 >_<\n\
    hr_memory_write_u8 root_path / 47 // >_<\n\
    hr_memory_write_u8 (root_path +_+ 1) / 0 // >_<\n\
    ~//~ Write 3 directory names ('dir_a', 'dir_b', 'dir_c') in USER_CODE_BASE and create via FS_MSG_MKDIR\n\
    jk d-_-b di ~> 0 >_<\n\
    doomscroll di <3 3 {uwu}\n\
        fr d-_-b pbase ~> USER_CODE_BASE +_+ (di *_* 16) >_<\n\
        hr_memory_write_u8 pbase / 100 // >_<\n\
        hr_memory_write_u8 (pbase +_+ 1) / 105 // >_<\n\
        hr_memory_write_u8 (pbase +_+ 2) / 114 // >_<\n\
        hr_memory_write_u8 (pbase +_+ 3) / 95 // >_<\n\
        hr_memory_write_u8 (pbase +_+ 4) / (97 +_+ di) // >_<\n\
        hr_memory_write_u8 (pbase +_+ 5) / 0 // >_<\n\
        port_send fs_port / browser_pid / b_fs_cap / FS_MSG_MKDIR / pbase / 0 / 0 / 0 // >_<\n\
        fs_server_poll // >_<\n\
        port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
        ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_OK) >_<\n\
        di ~> di +_+ 1 >_<\n\
    {owo}\n\
    ~//~ 0. USER_STACK_TOP - 64 with p2 = 0 (24,000B crossing past stack VMA) MUST be rejected!\n\
    fr d-_-b stk_edge ~> USER_STACK_TOP -_- 64 >_<\n\
    hr_memory_write_u32 stk_edge / 19088743 // >_<\n\
    hr_memory_write_u32 USER_STACK_TOP / 1985229328 // >_<\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / stk_edge / 0 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    ngl ((hr_memory_read_u32 stk_edge //) =_= 19088743) >_<\n\
    ngl ((hr_memory_read_u32 USER_STACK_TOP //) =_= 1985229328) >_<\n\
    ~//~ While p1 = USER_STACK_TOP - 64, p2 = 64 writes strictly 1 entry without touching USER_STACK_TOP!\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / 0 / stk_edge / 64 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300004 //) =_= 1) >_<\n\
    ngl ((hr_memory_read_u32 USER_STACK_TOP //) =_= 1985229328) >_<\n\
    ~//~ Map 1-page RW VMO at [USER_STANDALONE_VMA_END - 4096 .. USER_STANDALONE_VMA_END) & verify low VA 8384512 rejected\n\
    hr_write_gs_offset_u64 16 / browser_pid // >_<\n\
    fr d-_-b win_edge_page ~> USER_STANDALONE_VMA_END -_- 4096 >_<\n\
    fr d-_-b edge_vmo ~> syscall_dispatch 80 / 4096 / 3 / 0 / 0 / 0 // >_<\n\
    ngl (((syscall_dispatch 81 / edge_vmo / 8384512 / 3 / 0 / 0 //) <3 0) &&> ((syscall_dispatch 81 / edge_vmo / win_edge_page / 3 / 0 / 0 //) =_= 0)) >_<\n\
    ~//~ Map RW VMO at [1124073472 .. 1124077568) adjacent to RO VMO at [1124077568 .. 1124081664)\n\
    fr d-_-b rw_vmo ~> syscall_dispatch 80 / 4096 / 3 / 0 / 0 / 0 // >_<\n\
    fr d-_-b ro_vmo ~> syscall_dispatch 80 / 4096 / 1 / 0 / 0 / 0 // >_<\n\
    ngl ((syscall_dispatch 81 / rw_vmo / 1124073472 / 3 / 0 / 0 //) =_= 0) >_<\n\
    ngl ((syscall_dispatch 81 / ro_vmo / 1124077568 / 1 / 0 / 0 //) =_= 0) >_<\n"
}

fn h3g_readdir_attacks_body() -> &'static str {
    "\
    ~//~ Plant sentinels at USER_STANDALONE_VMA_END, KERNEL_TABLE_WINDOW_START, edge_p1, and RO VMA\n\
    fr d-_-b edge_p1 ~> USER_STANDALONE_VMA_END -_- 64 >_<\n\
    hr_memory_write_u32 USER_STANDALONE_VMA_END / 305419896 // >_<\n\
    hr_memory_write_u32 (USER_STANDALONE_VMA_END +_+ 64) / 3735928559 // >_<\n\
    hr_memory_write_u32 KERNEL_TABLE_WINDOW_START / 305419896 // >_<\n\
    hr_memory_write_u32 edge_p1 / 2004318071 // >_<\n\
    hr_memory_write_u32 1124077568 / 2864434397 // >_<\n\
    ~//~ 1. p1 = USER_STANDALONE_VMA_END - 64, p2 = 0 MUST be rejected with 0 bytes written!\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / edge_p1 / 0 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    ngl ((hr_memory_read_u32 edge_p1 //) =_= 2004318071) >_<\n\
    ngl ((hr_memory_read_u32 USER_STANDALONE_VMA_END //) =_= 305419896) >_<\n\
    ngl ((hr_memory_read_u32 (USER_STANDALONE_VMA_END +_+ 64) //) =_= 3735928559) >_<\n\
    ~//~ 2. p2 = 32 (< 64) and negative p2 (-1) MUST be rejected with EINVAL!\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / edge_p1 / 32 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / edge_p1 / (0 -_- 1) / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    ngl ((hr_memory_read_u32 edge_p1 //) =_= 2004318071) >_<\n\
    ~//~ 3. RW -> RO VMA boundary crossing (p1 = 1124077504, p2 = 128) & invalid p0 MUST be rejected!\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / 1124077504 / 128 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    ngl ((hr_memory_read_u32 1124077568 //) =_= 2864434397) >_<\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / KERNEL_TABLE_WINDOW_START / 1124073472 / 64 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_ERROR) >_<\n\
    ~//~ 4. p1 = edge_p1, p2 = 64 writes STRICTLY 1 entry (64B), leaving USER_STANDALONE_VMA_END 100% intact!\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / 0 / edge_p1 / 64 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_OK) >_<\n\
    ngl ((hr_memory_read_u32 9300004 //) =_= 1) >_<\n\
    ngl ((hr_memory_read_u32 edge_p1 //) =_= 16) >_<\n\
    ngl ((hr_memory_read_u8 (edge_p1 +_+ 12) //) =_= 97) >_<\n\
    ngl ((hr_memory_read_u32 USER_STANDALONE_VMA_END //) =_= 305419896) >_<\n\
    ngl ((hr_memory_read_u32 (USER_STANDALONE_VMA_END +_+ 64) //) =_= 3735928559) >_<\n\
    ~//~ 5. p1 = 1124073472, p2 = 140 (2 entries) writes strictly 2 entries without touching +128 sentinel\n\
    hr_memory_write_u32 (1124073472 +_+ 128) / 1431655765 // >_<\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / 1124073472 / 140 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300004 //) =_= 2) >_<\n\
    ngl ((hr_memory_read_u32 (1124073472 +_+ 128) //) =_= 1431655765) >_<\n\
    ~//~ 6. 6-page (24,576-byte) RW VMO at 1128267776 with p2 = 0 & fs_client_readdir_bounded!\n\
    fr d-_-b full_vmo ~> syscall_dispatch 80 / 24576 / 3 / 0 / 0 / 0 // >_<\n\
    ngl ((syscall_dispatch 81 / full_vmo / 1128267776 / 3 / 0 / 0 //) =_= 0) >_<\n\
    port_send fs_port / browser_pid / b_fs_cap / FS_MSG_READDIR / root_path / 1128267776 / 0 / 0 // >_<\n\
    fs_server_poll // >_<\n\
    port_recv b_port / browser_pid / b_own_cap / 9300000 / 9300004 / 9300008 / 9300012 / 9300016 // >_<\n\
    ngl ((hr_memory_read_u32 9300000 //) =_= FS_RESP_OK) >_<\n\
    ngl ((hr_memory_read_u32 9300004 //) =_= 3) >_<\n\
    ~//~ Verify fs_client_readdir_bounded / vfs_readdir_bounded / vfs_readdir / exfat_list_root_dir\n\
    ngl ((fs_client_readdir_bounded root_path / edge_p1 / 32 //) =_= (0 -_- 22)) >_<\n\
    ngl ((vfs_readdir_bounded root_path / edge_p1 / 32 //) =_= (0 -_- 22)) >_<\n\
    ngl ((vfs_readdir root_path / 1128267776 //) =_= 3) >_<\n\
    ngl ((exfat_list_root_dir 1128267776 //) =_= 3) >_<\n"
}

#[test]
fn test_h3g_gate_r_fs_msg_readdir_ring0_oob_overwrite_blocked() {
    let stack = build_real_exfat_fs_stack();
    let script = format!(
        "{stack}\n{}{}",
        h3g_readdir_setup_body(),
        h3g_readdir_attacks_body()
    );
    let out = run_kernel_hr(&script);
    assert_eq!(out, vec!["love"; 37]);
}
