//! Capability Access Control & Token Revocation Security Tests (TEST-01)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapToken {
    pub badge: u64,
    pub owner_pid: u32,
    pub permissions: u32,
}

pub struct CapTable {
    tokens: Vec<CapToken>,
}

impl Default for CapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTable {
    pub fn new() -> Self {
        Self { tokens: Vec::new() }
    }

    pub fn grant(&mut self, owner_pid: u32, permissions: u32, epoch: u32) -> u64 {
        let idx = self.tokens.len() as u32;
        let badge = ((epoch as u64) << 32) | (idx as u64);
        self.tokens.push(CapToken {
            badge,
            owner_pid,
            permissions,
        });
        badge
    }

    pub fn get_cap_sec(&self, caller_pid: u32, badge: u64) -> u32 {
        for token in &self.tokens {
            if token.badge == badge {
                if token.owner_pid == caller_pid {
                    return token.permissions;
                } else {
                    return 0; // CAP_TOKEN_NONE for unauthorized caller
                }
            }
        }
        0 // CAP_TOKEN_NONE
    }

    pub fn revoke(&mut self, caller_pid: u32, badge: u64) -> bool {
        if let Some(pos) = self
            .tokens
            .iter()
            .position(|t| t.badge == badge && t.owner_pid == caller_pid)
        {
            self.tokens.swap_remove(pos); // Compact freelist without capacity leak
            true
        } else {
            false
        }
    }
}

#[test]
fn test_capability_authorization_and_unauthorized_rejection() {
    let mut table = CapTable::new();
    let badge_pid1 = table.grant(1, 0x07, 1); // PID 1 granted RWX capability badge

    // Authorized caller (PID 1) receives permissions 0x07
    assert_eq!(table.get_cap_sec(1, badge_pid1), 0x07);

    // Unauthorized caller (PID 2) attempting SYS_PORT_GET_CAP receives CAP_TOKEN_NONE (0)
    assert_eq!(table.get_cap_sec(2, badge_pid1), 0);

    // Unauthorized revocation attempt (PID 2 trying to revoke PID 1's token)
    assert!(!table.revoke(2, badge_pid1));
    assert_eq!(table.get_cap_sec(1, badge_pid1), 0x07);

    // Authorized revocation (PID 1 revokes its own token)
    assert!(table.revoke(1, badge_pid1));
    assert_eq!(table.get_cap_sec(1, badge_pid1), 0);
}

// ─── Real HR-Lang Kernel Capability, Badge, Pager, Job & W^X Security Tests ──

use std::sync::{Mutex, Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

type PageMapRecord = (i64, i64, i64, i64);
type PteKey = (i64, i64);
type PteEntry = (i64, i64);
type PteTable = std::collections::HashMap<PteKey, PteEntry>;
type KernelRunResult = (Vec<String>, Vec<PageMapRecord>);

static CAP_SEC_LOCK: Mutex<()> = Mutex::new(());
static RECORDED_PAGE_MAPS: Mutex<Vec<PageMapRecord>> = Mutex::new(Vec::new());
static ACTIVE_PTE_MAP: Mutex<Option<PteTable>> = Mutex::new(None);
static SPARSE_MEM64: Mutex<Option<std::collections::HashMap<i64, u8>>> = Mutex::new(None);
static NEXT_BUDDY_PA: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(1_900_019_712);

fn register_sparse_mem64_bridge() {
    let read_n = |addr: i64, n: usize| -> u64 {
        let mut guard = SPARSE_MEM64.lock().unwrap_or_else(|e| e.into_inner());
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        let mut out = 0u64;
        for i in 0..n {
            let b = map.get(&(addr + i as i64)).map_or(0, |&v| v) as u64;
            out |= b << (i * 8);
        }
        out
    };
    let write_n = |addr: i64, val: u64, n: usize| {
        if addr < 0 {
            return;
        }
        let mut guard = SPARSE_MEM64.lock().unwrap_or_else(|e| e.into_inner());
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        for i in 0..n {
            let b = ((val >> (i * 8)) & 0xFF) as u8;
            if b == 0 {
                map.remove(&(addr + i as i64));
            } else {
                map.insert(addr + i as i64, b);
            }
        }
    };
    for (rname, rsz) in [
        ("hr_memory_read_u8", 1usize),
        ("hr_memory_read_u16", 2),
        ("hr_memory_read_u32", 4),
        ("hr_memory_read_u64", 8),
    ] {
        rust_bridge::register(rname, move |args: Vec<Value>| match args.first() {
            Some(Value::Int(a)) => Ok(Value::Int(read_n(*a, rsz) as i64)),
            _ => Ok(Value::Int(0)),
        });
    }
    for (wname, wsz) in [
        ("hr_memory_write_u8", 1usize),
        ("hr_memory_write_u16", 2),
        ("hr_memory_write_u32", 4),
        ("hr_memory_write_u64", 8),
    ] {
        rust_bridge::register(wname, move |args: Vec<Value>| {
            if let [Value::Int(a), Value::Int(v), ..] = args.as_slice() {
                write_n(*a, *v as u64, wsz);
            }
            Ok(Value::Void)
        });
    }
    rust_bridge::register("hr_memcpy", move |args: Vec<Value>| {
        if let [Value::Int(dst), Value::Int(src), Value::Int(len), ..] = args.as_slice() {
            if *len > 0 && *dst >= 0 && *src >= 0 {
                let mut guard = SPARSE_MEM64.lock().unwrap_or_else(|e| e.into_inner());
                let map = guard.get_or_insert_with(std::collections::HashMap::new);
                let mut tmp = vec![0u8; *len as usize];
                for (i, slot) in tmp.iter_mut().enumerate() {
                    *slot = map.get(&(*src + i as i64)).map_or(0, |&v| v);
                }
                for (i, b) in tmp.into_iter().enumerate() {
                    if b == 0 {
                        map.remove(&(*dst + i as i64));
                    } else {
                        map.insert(*dst + i as i64, b);
                    }
                }
            }
        }
        Ok(Value::Int(0))
    });
}

fn init_cap_sec_bridges() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        hr_os::host_os::runner::HostOsRunner::register_default_bridge();
        register_sparse_mem64_bridge();
        for (fname, is_inc) in [("hr_frame_ref_inc", true), ("hr_frame_ref_dec", false)] {
            rust_bridge::register(fname, move |args: Vec<Value>| {
                let Some(Value::Int(phys)) = args.first() else {
                    return Ok(Value::Int(0));
                };
                if *phys < 0 {
                    return Ok(Value::Int(0));
                }
                let page = *phys & !4095;
                if (rust_bridge::SIM_REFCOUNT_MIN_PHYS..rust_bridge::SIM_REFCOUNT_MAX_PHYS)
                    .contains(&page)
                {
                    let slot = rust_bridge::SIM_REFCOUNT_BASE
                        + ((page - rust_bridge::SIM_REFCOUNT_MIN_PHYS) / 4096) * 4;
                    let mut guard = SPARSE_MEM64.lock().unwrap_or_else(|e| e.into_inner());
                    let map = guard.get_or_insert_with(std::collections::HashMap::new);
                    let mut cur: u32 = 0;
                    for i in 0..4usize {
                        cur |= (map.get(&(slot + i as i64)).map_or(0, |&v| v) as u32) << (i * 8);
                    }
                    let next = if is_inc {
                        cur.saturating_add(1)
                    } else {
                        cur.saturating_sub(1)
                    };
                    for i in 0..4usize {
                        let b = ((next >> (i * 8)) & 0xFF) as u8;
                        if b == 0 {
                            map.remove(&(slot + i as i64));
                        } else {
                            map.insert(slot + i as i64, b);
                        }
                    }
                    return Ok(Value::Int(next as i64));
                }
                Ok(Value::Int(1))
            });
        }
        for name in [
            "hr_enable_interrupts",
            "hr_disable_interrupts",
            "hr_save_cli",
            "hr_restore_flags",
            "hr_tlb_flush_range",
            "hr_broadcast_tlb_flush",
            "hr_pit_init",
            "hr_cpu_pause",
            "hr_thread_launch_slot",
            "hr_host_net_recv",
            "hr_host_net_send",
        ] {
            rust_bridge::register(name, move |_args: Vec<Value>| Ok(Value::Int(0)));
        }
        rust_bridge::register("hr_pml4_create", move |args: Vec<Value>| {
            if let [Value::Int(pool), Value::Int(slot), ..] = args.as_slice() {
                return Ok(Value::Int(*pool + (*slot * 4096)));
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_map", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va), Value::Int(pa), Value::Int(fl), ..] =
                args.as_slice()
            {
                RECORDED_PAGE_MAPS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((*pml4, *va, *pa, *fl));
                ACTIVE_PTE_MAP
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .insert((*pml4, *va), (*pa, *fl));
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_unmap", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va), ..] = args.as_slice() {
                ACTIVE_PTE_MAP
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .remove(&(*pml4, *va));
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_get_pte", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va), ..] = args.as_slice() {
                if let Some(&(pa, fl)) = ACTIVE_PTE_MAP
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .get(&(*pml4, *va))
                {
                    let pte = (pa & 0x000F_FFFF_FFFF_F000) | (fl & !0x000F_FFFF_FFFF_F000) | 1;
                    return Ok(Value::Int(pte));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| {
            Ok(Value::Int(1000))
        });
        rust_bridge::register("hr_buddy_alloc", move |args: Vec<Value>| {
            let order = match args.get(1) {
                Some(Value::Int(o)) => *o as u32,
                _ => 0,
            };
            Ok(Value::Int(NEXT_BUDDY_PA.fetch_add(
                4096 << order,
                std::sync::atomic::Ordering::SeqCst,
            )))
        });
    });
}

fn strip_tax(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim_start().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_kernel_hr_from_pa(body: &str, start_pa: i64) -> KernelRunResult {
    let _guard = CAP_SEC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    init_cap_sec_bridges();
    NEXT_BUDDY_PA.store(start_pa, std::sync::atomic::Ordering::SeqCst);
    RECORDED_PAGE_MAPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    if let Some(map) = ACTIVE_PTE_MAP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        map.clear();
    }
    if let Some(mem) = SPARSE_MEM64
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        mem.clear();
    }
    rust_bridge::clear_simulated_memory();
    hr_os::host_os::runner::clear_host_mem();

    let preamble = "\
        drip SerialPort {uwu} d-_-b data_port >_< d-_-b lsr_port >_< {owo}\n\
        lock_in SerialPort {uwu}\n\
            cook print |me, $_$ msg| {uwu} cooked >_< {owo}\n\
            cook println |me, $_$ msg| {uwu} cooked >_< {owo}\n\
            cook print_num |me, d-_-b num| {uwu} cooked >_< {owo}\n\
            cook print_hex |me, d-_-b num| {uwu} cooked >_< {owo}\n\
            cook newline |me| {uwu} cooked >_< {owo}\n\
            cook putchar |me, d-_-b ch| {uwu} cooked >_< {owo}\n\
            cook getchar |me| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}\n\
        {owo}\n\
        cook ramfs_init || {uwu} {owo}\n\
        og d-_-b TCP_STATE_ESTABLISHED ~> 4 >_<\n\
        drip TcpConn {uwu} d-_-b state >_< d-_-b our_seq >_< d-_-b peer_seq >_< d-_-b peer_port >_< d-_-b cwnd >_< d-_-b ssthresh >_< d-_-b dup_acks >_< d-_-b srtt >_< d-_-b rttvar >_< d-_-b rto >_< d-_-b send_time >_< {owo}\n\
        cook ramfs_lookup |d-_-b a| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}\n\
        cook ramfs_size |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook ramfs_read |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook ramfs_write |d-_-b i, d-_-b o, d-_-b b, d-_-b l| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook tcp_conn_new || ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook tcp_send_response |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f, d-_-b g, d-_-b h| {uwu} {owo}\n\
        cook e1000_recv |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook net_dispatch |d-_-b a, d-_-b b, d-_-b c, SerialPort s| ~> d-_-b {uwu} cooked c >_< {owo}\n\
        cook ip_get_protocol |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook ip_get_total_len |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n\
        cook tcp_get_dst_port |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}\n";

    let modules = [
        strip_tax(include_str!("../boot/src/kernel/constants.hr")),
        strip_tax(include_str!("../boot/src/net/constants.hr")),
        strip_tax(include_str!("../boot/src/kernel/mem.hr")),
        strip_tax(include_str!("../boot/src/kernel/sync.hr")),
        strip_tax(include_str!("../boot/src/kernel/interrupts.hr")),
        strip_tax(concat!(
            include_str!("../boot/src/kernel/cap_index.hr"),
            "\n",
            include_str!("../boot/src/kernel/ipc_port.hr")
        )),
        strip_tax(include_str!("../boot/src/kernel/fd_table.hr")),
        strip_tax(include_str!("../boot/src/kernel/usermode.hr")),
        strip_tax(include_str!("../boot/src/kernel/userslice.hr")),
        strip_tax(include_str!("../boot/src/kernel/exec.hr")),
        strip_tax(include_str!("../boot/src/kernel/interrupt_route.hr")),
        strip_tax(include_str!("../boot/src/kernel/process.hr")),
        strip_tax(include_str!("../boot/src/kernel/scheduler.hr")),
        strip_tax(include_str!("../boot/src/kernel/epoll.hr")),
        strip_tax(include_str!("../boot/src/kernel/ioring.hr")),
        strip_tax(concat!(
            include_str!("../boot/src/kernel/vmo.hr"),
            "\n",
            include_str!("../boot/src/kernel/vma_fork.hr")
        )),
        strip_tax(include_str!("../boot/src/kernel/pager.hr")),
        strip_tax(include_str!("../boot/src/kernel/rendezvous.hr")),
        strip_tax(include_str!("../boot/src/kernel/jobs.hr")),
        preamble.to_string(),
        strip_tax(include_str!("../boot/src/kernel/vfs.hr")),
        strip_tax(include_str!("../boot/src/kernel/syscall.hr")),
        body.to_string(),
    ];
    let full_src = modules.join("\n");
    let tokens = tokenize(&full_src).expect("kernel lexer failed");
    let program = parse(tokens).expect("kernel parser failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("kernel interpreter failed");
    let maps = RECORDED_PAGE_MAPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    (env.get_output().to_vec(), maps)
}

fn run_kernel_hr_with_maps(body: &str) -> KernelRunResult {
    run_kernel_hr_from_pa(body, 1_900_019_712)
}

fn run_kernel_hr(body: &str) -> Vec<String> {
    run_kernel_hr_with_maps(body).0
}

#[test]
fn test_h3_unprivileged_sys_port_grant_badged_denied() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        port_init // >_<\n\
        proc_init // >_<\n\
        fr d-_-b srv_pid ~> proc_create {{fs_srv}} // >_<\n\
        fr d-_-b cli_pid ~> proc_create {{rogue_cli}} // >_<\n\
        fr d-_-b srv_port ~> port_create srv_pid // >_<\n\
        ~//~ Unprivileged cli_pid attempts SYS_PORT_GRANT (61) on srv_pid's port -> MUST FAIL (< 0)\n\
        hr_write_gs_offset_u64 16 / cli_pid // >_<\n\
        fr d-_-b forged ~> syscall_dispatch 61 / srv_port / 9999 / RIGHT_ALL / 0 / 0 // >_<\n\
        ngl (forged <3 0) >_<\n\
        ~//~ Port owner srv_pid mints attenuated badged cap (RIGHT_READ | RIGHT_WRITE) for cli_pid via 6-arg ABI\n\
        hr_write_gs_offset_u64 16 / srv_pid // >_<\n\
        fr d-_-b legit_tok ~> syscall_dispatch 61 / srv_port / 77777777777 / 3 / cli_pid / 0 // >_<\n\
        ngl (legit_tok </3 0) >_<\n\
        ngl (cap_get_badge srv_port / legit_tok //) >_<\n\
        ~//~ Send via badged cap and verify authenticated badge does not break port_recv\n\
        fr d-_-b sres ~> port_send srv_port / cli_pid / legit_tok / 42 / 11 / 22 / 0 / 0 // >_<\n\
        ngl sres >_<\n\
        fr d-_-b srv_cap ~> port_get_cap_sec srv_port / srv_pid // >_<\n\
        fr d-_-b sender ~> port_recv srv_port / srv_pid / srv_cap / 9100000 / 9100004 / 9100008 / 9100012 / 9100016 // >_<\n\
        ngl (sender =_= cli_pid) >_<\n",
    );
    assert_eq!(out, vec!["love", "love", "77777777777", "0", "love"]);
}

#[test]
fn test_h3_cap_revoke_transitive_64byte_badge_integrity_and_zeroing() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        port_init // >_<\n\
        proc_init // >_<\n\
        fr d-_-b srv_pid ~> proc_create {{srv}} // >_<\n\
        fr d-_-b cli_a ~> proc_create {{cli_a}} // >_<\n\
        fr d-_-b cli_b ~> proc_create {{cli_b}} // >_<\n\
        fr d-_-b p ~> port_create srv_pid // >_<\n\
        hr_write_gs_offset_u64 16 / srv_pid // >_<\n\
        trapframe_set_reg srv_pid / TF_OFF_R10 / cli_a // >_<\n\
        fr d-_-b tok_a ~> syscall_dispatch 61 / p / 111111111111 / 3 / 0 / 0 // >_<\n\
        trapframe_set_reg srv_pid / TF_OFF_R10 / cli_b // >_<\n\
        fr d-_-b tok_b ~> syscall_dispatch 61 / p / 2222222222222222222 / 3 / 0 / 0 // >_<\n\
        fr d-_-b cap_a_id ~> hr_memory_read_u32 (MEM_CAP_TABLE +_+ CAP_OFF_ID) // >_<\n\
        ~//~ Revoking slot 0 swaps slot 1 (tok_b) into slot 0 and zeroes slot 1 across all 64 bytes\n\
        fr d-_-b rev ~> cap_tree_revoke_transitive cap_a_id / srv_pid // >_<\n\
        ngl rev >_<\n\
        ngl (cap_get_badge p / tok_b //) >_<\n\
        fr d-_-b slot1 ~> MEM_CAP_TABLE +_+ CAP_ENTRY_SIZE >_<\n\
        ngl (hr_memory_read_u64 (slot1 +_+ CAP_OFF_BADGE) //) >_<\n\
        ngl (hr_memory_read_u32 (slot1 +_+ CAP_OFF_BADGE_FLAGS) //) >_<\n",
    );
    assert_eq!(out, vec!["1", "2222222222222222222", "0", "0"]);
}

#[test]
fn test_h3_ipc_write_client_cannot_sigkill_daemon() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        port_init // >_<\n\
        proc_init // >_<\n\
        ~//~ Align port IDs and PIDs so daemon_pid == daemon_port == 3\n\
        fr d-_-b p_dummy1 ~> port_create 1 // >_<\n\
        fr d-_-b p_dummy2 ~> port_create 1 // >_<\n\
        fr d-_-b daemon_pid ~> proc_create {{fs_daemon}} // >_<\n\
        fr d-_-b daemon_port ~> port_create daemon_pid // >_<\n\
        fr d-_-b client_pid ~> proc_create {{ipc_client}} // >_<\n\
        ngl (daemon_pid =_= daemon_port) >_<\n\
        ~//~ Grant client_pid RIGHT_READ | RIGHT_WRITE on daemon_port\n\
        fr d-_-b rw_tok ~> port_grant_rights daemon_port / daemon_pid / 0 / client_pid / 3 // >_<\n\
        ngl (port_send daemon_port / client_pid / rw_tok / 1 / 0 / 0 / 0 / 0 //) >_<\n\
        ~//~ IPC client holding RIGHT_WRITE MUST NOT pass proc_check_kill_cap or SYS_KILL (9)\n\
        ngl (proc_check_kill_cap client_pid / daemon_pid / rw_tok //) >_<\n\
        hr_write_gs_offset_u64 16 / client_pid // >_<\n\
        fr d-_-b kill_res ~> syscall_dispatch 9 / daemon_pid / 9 / rw_tok / 0 / 0 // >_<\n\
        ngl (kill_res <3 0) >_<\n\
        ngl (proc_get_state daemon_pid //) >_<\n\
        ~//~ Kernel PID 1 CAN kill\n\
        ngl (proc_check_kill_cap 1 / daemon_pid / 0 //) >_<\n",
    );
    assert_eq!(out, vec!["love", "0", "0", "love", "1", "1"]);
}

#[test]
fn test_h3_pager_supply_job_and_irq_attach_authorization_and_wx_pte() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        pager_init // >_<\n\
        ~//~ 1. Verify PTE_USER_RO and PTE_USER_RW carry PTE_NX (< 0 in i64) while PTE_USER_RX == 5\n\
        ngl (PTE_USER_RO <3 0) >_<\n\
        ngl (PTE_USER_RW <3 0) >_<\n\
        ~//~ 2. Pager server ownership & reserved kernel physical frame (< 0x0200_0000) rejection\n\
        fr d-_-b pager_pid ~> proc_create {{pager_srv}} // >_<\n\
        fr d-_-b client_pid ~> proc_create {{paged_app}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{rogue}} // >_<\n\
        fr d-_-b pager_port ~> port_create pager_pid // >_<\n\
        port_grant_rights pager_port / pager_pid / 0 / client_pid / RIGHT_WRITE // >_<\n\
        hr_write_gs_offset_u64 16 / client_pid // >_<\n\
        ~//~ Kernel .text VA (33554432) rejected; valid user VA (1073741824 = 0x4000_0000) succeeds\n\
        fr d-_-b bad_pg ~> sys_pager_register client_pid / pager_port / 33554432 / 65536 / 0 // >_<\n\
        fr d-_-b pg_id ~> sys_pager_register client_pid / pager_port / 1073741824 / 65536 / 0 // >_<\n\
        ngl ((bad_pg <3 0) &&> (pg_id </3 0)) >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl ((sys_pager_supply client_pid / 1073741824 / 1900019712 / 2 //) <3 0) >_<\n\
        hr_write_gs_offset_u64 16 / pager_pid // >_<\n\
        ngl ((sys_pager_supply client_pid / 1073741824 / 67108864 / 2 //) <3 0) >_<\n\
        fr d-_-b pg_vmo ~> vmo_create_obj pager_pid / 4096 / 3 // >_<\n\
        fr d-_-b pg_vmo_pa ~> hr_memory_read_u64 ((vmo_find_entry pg_vmo //) +_+ 16) // >_<\n\
        ngl (sys_pager_supply client_pid / 1073741824 / pg_vmo_pa / 2 //) >_<\n\
        ~//~ 3. Job container owner enforcement\n\
        fr d-_-b job_id ~> sys_job_create pager_pid / 0 / 0 // >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl ((sys_job_set_limits job_id / 1048576 / 4 / 50 //) <3 0) >_<\n\
        ngl ((sys_job_attach_pid job_id / client_pid //) <3 0) >_<\n\
        ngl ((sys_job_kill_recursive job_id //) <3 0) >_<\n\
        hr_write_gs_offset_u64 16 / pager_pid // >_<\n\
        ngl (sys_job_set_limits job_id / 1048576 / 4 / 50 //) >_<\n\
        ~//~ 4. Unprivileged PID (> 16) denied SYS_IRQ_ATTACH (75)\n\
        jk d-_-b high_pid ~> rogue_pid >_<\n\
        doomscroll high_pid <=3 16 {uwu}\n\
            high_pid ~> proc_create {{unpriv_user}} // >_<\n\
        {owo}\n\
        fr d-_-b u_port ~> port_create high_pid // >_<\n\
        hr_write_gs_offset_u64 16 / high_pid // >_<\n\
        ngl ((syscall_dispatch 75 / 11 / u_port / 0 / 0 / 0 //) <3 0) >_<\n",
    );
    assert_eq!(
        out,
        vec!["love", "love", "love", "love", "love", "0", "love", "love", "love", "0", "love"]
    );
}

#[test]
fn test_h3_authenticated_badge_propagation_userslice_vma_pfndb_and_64bit_daemon_caps() {
    let strip_drv = |src: &str| -> String {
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
    };
    let fs_srv = strip_drv(include_str!("../boot/src/userspace/fs/fs_server.hr"));
    let net_drv = strip_drv(include_str!("../boot/src/userspace/drivers/net_drv.hr"));
    let extra = format!(
        "\
        cook vfs_init || {{uwu}} {{owo}}\n\
        cook vfs_mount_exfat || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_unmount || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_open |d-_-b a| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
        cook vfs_read |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_write |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_close |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_stat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_seek |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_fstat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_sync || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_delete |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_truncate |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_mkdir |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_readdir |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_readdir_bounded |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook exfat_bcache_get_dirty_count || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        og d-_-b MEM_EXFAT_BCACHE_STATS ~> 12417536 >_<\n\
        cook e1000_read |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook e1000_write |d-_-b a, d-_-b b, d-_-b c| {{uwu}} {{owo}}\n\
        cook e1000_send |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
        {fs_srv}\n\
        {net_drv}\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        ~//~ 1. Out-of-order selective recv preserves per-slot authenticated 64-bit badge\n\
        fr d-_-b spid ~> proc_create {{{{srv}}}} // >_<\n\
        fr d-_-b c1 ~> proc_create {{{{c1}}}} // >_<\n\
        fr d-_-b c2 ~> proc_create {{{{c2}}}} // >_<\n\
        fr d-_-b prt ~> port_create spid // >_<\n\
        fr d-_-b b1_tok ~> port_grant_badged prt / spid / c1 / 3 / 1229782938247303444 // >_<\n\
        fr d-_-b b2_tok ~> port_grant_badged prt / spid / c2 / 3 / 6148914691236517208 // >_<\n\
        fr d-_-b unb_tok ~> port_grant_rights prt / spid / 0 / c1 / 3 // >_<\n\
        port_send prt / c1 / b1_tok / 10 / 1 / 0 / 0 / 0 // >_<\n\
        port_send prt / c2 / b2_tok / 20 / 2 / 0 / 0 / 0 // >_<\n\
        port_send prt / c1 / unb_tok / 30 / 3 / 0 / 0 / 0 // >_<\n\
        fr d-_-b scap ~> port_get_cap_sec prt / spid // >_<\n\
        port_recv_selective prt / spid / scap / 20 / 0 / 9200000 / 9200004 / 9200008 / 9200012 / 9200016 // >_<\n\
        ngl (port_last_recv_badge prt //) >_<\n\
        port_recv_badged prt / spid / scap / 9200000 / 9200004 / 9200008 / 9200012 / 9200016 / 9200032 // >_<\n\
        ngl (hr_memory_read_u64 9200032 //) >_<\n\
        port_recv_badged prt / spid / scap / 9200000 / 9200004 / 9200008 / 9200012 / 9200016 / 9200032 // >_<\n\
        ngl (hr_memory_read_u64 9200032 //) >_<\n\
        ~//~ 2. userslice_check VMA validation vs supervisor (< LOADER_CODE_BASE) rejection\n\
        ngl (userslice_check c1 / 4096 / 64 //) >_<\n\
        ngl (userslice_check c1 / MEM_PROC_TABLE / 64 //) >_<\n\
        fr d-_-b c1_slot ~> proc_alloc_pml4_slot c1 // >_<\n\
        fr d-_-b c1_pml4 ~> MEM_USER_PML4_POOL +_+ (c1_slot *_* 4096) >_<\n\
        hr_page_map c1_pml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RX / MEM_BUDDY_METADATA // >_<\n\
        hr_page_map c1_pml4 / 1342177280 / 1900023808 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
        vma_create c1 / USER_CODE_BASE / (USER_CODE_BASE +_+ 8192) / VMA_TYPE_CODE / (VMA_READ |> VMA_EXEC) / 0 // >_<\n\
        vma_create c1 / 1342177280 / 1342181376 / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
        ngl (userslice_check_read c1 / USER_CODE_BASE / 128 //) >_<\n\
        ngl (userslice_check_write c1 / USER_CODE_BASE / 128 //) >_<\n\
        ngl (userslice_check_write c1 / 1342177280 / 512 //) >_<\n\
        ~//~ 3. Bulk pfndb_init & O(1) RMAP bump + freelist\n\
        pfndb_init // >_<\n\
        fr d-_-b pfn0_rmap ~> hr_memory_read_u32 (MEM_PFNDB_BASE +_+ PFN_OFF_RMAP_HEAD) // >_<\n\
        fr d-_-b pfn_last_rmap ~> hr_memory_read_u32 (MEM_PFNDB_BASE +_+ (32767 *_* PFN_ENTRY_SIZE) +_+ PFN_OFF_RMAP_HEAD) // >_<\n\
        ngl ((pfn0_rmap =_= RMAP_NONE) &&> (pfn_last_rmap =_= RMAP_NONE)) >_<\n\
        ngl (pfn_attach_mapping 67108864 / c1 / 1342177280 //) >_<\n\
        ngl (pfn_detach_mapping 67108864 / c1 / 1342177280 //) >_<\n\
        ~//~ 4. 64-bit CapToken preservation in fs_server & net_drv + proc_add_port\n\
        fr d-_-b fs_pid ~> proc_create {{{{exfat_service}}}} // >_<\n\
        fs_server_init fs_pid // >_<\n\
        fr d-_-b fs_prt ~> fs_server_get_port // >_<\n\
        fr d-_-b fs_cap ~> fs_server_get_cap // >_<\n\
        ngl ((proc_get_port fs_pid //) =_= fs_prt) >_<\n\
        ngl ((fs_cap <>> 32) </3 0) >_<\n\
        net_drv_register_client fs_prt / b2_tok // >_<\n\
        ngl ((net_drv_get_client_cap //) =_= b2_tok) >_<\n"
    );
    let out = run_kernel_hr(&extra);
    assert_eq!(
        out,
        vec![
            "6148914691236517208",
            "1229782938247303444",
            "0",
            "0",
            "0",
            "1",
            "0",
            "1",
            "love",
            "1",
            "1",
            "love",
            "love",
            "love",
        ]
    );
}

#[test]
fn test_h3_blockers_2_3_4_userslice_syscall_rights_pid_jobs_pager_irq_fs_poll() {
    let main_full = include_str!("../boot/src/main_full.hr");
    for boot_call in ["pfndb_init //", "pager_init //", "job_container_init //"] {
        assert!(
            main_full.contains(boot_call),
            "main_full.hr Phase 1 startup must wire `{boot_call}`"
        );
    }
    let proc_hr = include_str!("../boot/src/kernel/process.hr");
    let ipc_hr = concat!(
        include_str!("../boot/src/kernel/cap_index.hr"),
        "\n",
        include_str!("../boot/src/kernel/ipc_port.hr")
    );
    assert!(
        !proc_hr.contains("cook cap_revoke_by_pid"),
        "Duplicate cap_revoke_by_pid must be removed from process.hr"
    );
    assert!(
        ipc_hr.contains("cook cap_revoke_by_pid"),
        "Canonical cap_revoke_by_pid must remain in ipc_port.hr"
    );

    let strip_drv = |src: &str| -> String {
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
    };
    let fs_srv = strip_drv(include_str!("../boot/src/userspace/fs/fs_server.hr"));
    let body = format!(
        "\
        cook vfs_init || {{uwu}} {{owo}}\n\
        cook vfs_mount_exfat || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_unmount || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_open |d-_-b a| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
        cook vfs_read |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_write |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_close |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_stat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_seek |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_fstat |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_sync || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_delete |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_truncate |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_mkdir |d-_-b a| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_readdir |d-_-b a, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook vfs_readdir_bounded |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        cook exfat_bcache_get_dirty_count || ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
        og d-_-b MEM_EXFAT_BCACHE_STATS ~> 12417536 >_<\n\
        {fs_srv}\n\
        jk SerialPort serial ~> SerialPort {{| data_port: 1016, lsr_port: 1021 |}} >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        pfndb_init // >_<\n\
        pager_init // >_<\n\
        job_container_init // >_<\n\
        fr d-_-b daemon_pid ~> proc_create {{{{fs_daemon}}}} // >_<\n\
        fr d-_-b user_pid ~> proc_create {{{{tenant_a}}}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{{{tenant_b}}}} // >_<\n\
        ~//~ A. Ring-3 syscall_dispatch rejects kernel tables [8MB..26MB) with -14 (ERR_EFAULT)\n\
        hr_write_gs_offset_u64 16 / user_pid // >_<\n\
        ngl (syscall_dispatch 0 / 0 / MEM_SANDBOX_TABLE / 64 / 0 / 0 //) >_<\n\
        ngl (syscall_dispatch 1 / 1 / MEM_CAP_TABLE / 64 / 0 / 0 //) >_<\n\
        ngl (syscall_dispatch 52 / 1 / MEM_PROC_TABLE / 56 / 0 / 0 //) >_<\n\
        ngl (syscall_dispatch 53 / 1 / 0 / MEM_SANDBOX_TABLE / 0 / 0 //) >_<\n\
        ngl (syscall_dispatch 158 / ARCH_GET_FS / MEM_SANDBOX_TABLE / 0 / 0 / 0 //) >_<\n\
        ~//~ Valid Ring-3 user buffer in [USER_CODE_BASE..USER_STACK_TOP) with mapped PTE_USER_RW succeeds on SYS_PIPE\n\
        fr d-_-b up_slot ~> proc_alloc_pml4_slot user_pid // >_<\n\
        fr d-_-b up_pml4 ~> MEM_USER_PML4_POOL +_+ (up_slot *_* 4096) >_<\n\
        hr_page_map up_pml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
        vma_create user_pid / USER_CODE_BASE / (USER_CODE_BASE +_+ 4096) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
        ngl (syscall_dispatch 11 / USER_CODE_BASE / 0 / 0 / 0 / 0 //) >_<\n\
        ~//~ B. port_check_cap_rights: RIGHT_WRITE-only denied port_recv, cross-PID CAP_OFF_PID denied\n\
        fr d-_-b dport ~> port_create daemon_pid // >_<\n\
        fr d-_-b wo_tok ~> port_grant_badged dport / daemon_pid / user_pid / RIGHT_WRITE / 4242 // >_<\n\
        fr d-_-b ro_tok ~> port_grant_badged dport / daemon_pid / user_pid / RIGHT_READ / 4343 // >_<\n\
        ngl (port_send dport / user_pid / wo_tok / 77 / 123 / 0 / 0 / 0 //) >_<\n\
        ngl ((port_send dport / rogue_pid / wo_tok / 77 / 999 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((port_send dport / user_pid / ro_tok / 77 / 999 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((port_recv dport / user_pid / wo_tok / 4200000 / 4200004 / 4200008 / 4200012 / 4200016 //) <3 0) >_<\n\
        ngl ((port_recv dport / rogue_pid / ro_tok / 4200000 / 4200004 / 4200008 / 4200012 / 4200016 //) <3 0) >_<\n\
        ~//~ C. fs_server_poll returns -1 on empty port (-2) without re-executing stale MEM_FS_IPC_BUF\n\
        fs_server_init daemon_pid // >_<\n\
        hr_memory_write_u32 MEM_FS_IPC_BUF / FS_MSG_SYNC // >_<\n\
        ngl (fs_server_poll //) >_<\n\
        ngl (fs_server_request_count //) >_<\n\
        ~//~ D. Cross-tenant job escalations: foreign parent_job_id & foreign target_pid rejected\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        fr d-_-b d_job ~> sys_job_create daemon_pid / 0 / 0 // >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl ((sys_job_create rogue_pid / d_job / 0 //) <3 0) >_<\n\
        fr d-_-b r_job ~> sys_job_create rogue_pid / 0 / 0 // >_<\n\
        ngl ((sys_job_attach_pid r_job / 1 //) <3 0) >_<\n\
        ngl ((sys_job_attach_pid r_job / daemon_pid //) <3 0) >_<\n\
        ngl (sys_job_attach_pid r_job / rogue_pid //) >_<\n\
        ~//~ E. Cross-tenant pager_register, unowned buddy frame rejection, & FXSAVE preservation\n\
        fr d-_-b r_port ~> port_create rogue_pid // >_<\n\
        ngl ((sys_pager_register daemon_pid / r_port / 1073741824 / 65536 / 0 //) <3 0) >_<\n\
        hr_write_gs_offset_u64 16 / user_pid // >_<\n\
        fr d-_-b pg_ok ~> sys_pager_register user_pid / dport / 1073741824 / 65536 / 0 // >_<\n\
        ngl (pg_ok </3 0) >_<\n\
        fr d-_-b u_tf ~> MEM_TRAPFRAME_TABLE +_+ (user_pid *_* TRAPFRAME_SIZE) >_<\n\
        hr_memory_write_u32 (u_tf +_+ TF_OFF_FXSAVE) / 8064 // >_<\n\
        ngl (pager_dispatch_fault user_pid / 1073741824 / 0 / USER_CODE_BASE //) >_<\n\
        ngl ((hr_memory_read_u32 (u_tf +_+ TF_OFF_FXSAVE) //) =_= 8064) >_<\n\
        ngl ((proc_get_state user_pid //) =_= THREAD_STATE_BLOCKED_PAGING) >_<\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        ~//~ Unowned buddy frame in [0x7000_0000..0x9000_0000) rejected without VMO ownership\n\
        ngl ((sys_pager_supply user_pid / 1073741824 / 1950000000 / 2 //) <3 0) >_<\n\
        fr d-_-b d_vmo ~> vmo_create_obj daemon_pid / 4096 / 3 // >_<\n\
        fr d-_-b d_vmo_pa ~> hr_memory_read_u64 ((vmo_find_entry d_vmo //) +_+ 16) // >_<\n\
        ngl (sys_pager_supply user_pid / 1073741824 / d_vmo_pa / 2 //) >_<\n\
        ngl ((proc_get_state user_pid //) =_= PROC_STATE_READY) >_<\n\
        ~//~ F. IRQ ACL: PID <= 16 rejected without proc_grant_irq_priv, & unauthorized irq_ack rejected\n\
        hr_memory_write_u32 MEM_IRQ_ACL_MODE / 0 // >_<\n\
        ngl (irq_caller_authorized rogue_pid / r_port //) >_<\n\
        proc_grant_irq_priv daemon_pid // >_<\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        ngl (syscall_dispatch 75 / 11 / dport / 0 / 0 / 0 //) >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl ((syscall_dispatch 77 / 11 / 0 / 0 / 0 / 0 //) <3 0) >_<\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        ngl (syscall_dispatch 77 / 11 / 0 / 0 / 0 / 0 //) >_<\n"
    );
    let out = run_kernel_hr(&body);
    assert_eq!(
        out,
        vec![
            "-14", "-14", "-14", "-14", "-14", "0", "0", "love", "love", "love", "love", "-1", "0",
            "love", "love", "love", "0", "love", "love", "1", "love", "love", "love", "0", "love",
            "0", "0", "love", "0",
        ]
    );
}

#[test]
fn test_h3c_vma_kernel_window_bypass_stored_cap_hijack_and_irq_pager_isolation() {
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        pager_init // >_<\n\
        epoll_init // >_<\n\
        ioring_init // >_<\n\
        fr d-_-b init_pid ~> proc_create {{init}} // >_<\n\
        fr d-_-b drv_a ~> proc_create {{net_drv}} // >_<\n\
        fr d-_-b drv_b ~> proc_create {{usb_drv}} // >_<\n\
        fr d-_-b user_pid ~> proc_create {{unpriv_app}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{rogue_app}} // >_<\n\
        ~//~ 1. BLOCKER 2: SYS_VMO_MAP at NULL page (0) or kernel window (MEM_SANDBOX_TABLE) MUST fail (< 0)\n\
        fr d-_-b u_vmo ~> vmo_create_obj user_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((vmo_map_obj u_vmo / user_pid / 0 / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ngl ((vmo_map_obj u_vmo / user_pid / MEM_SANDBOX_TABLE / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ngl ((vmo_map_obj u_vmo / user_pid / 8388608 / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ~//~ Even if a rogue VMA entry exists inside [8 MiB .. 26 MiB), userslice_check_write MUST reject!\n\
        vma_create user_pid / MEM_SANDBOX_TABLE / (MEM_SANDBOX_TABLE +_+ 4096) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
        ngl (userslice_check_write user_pid / MEM_SANDBOX_TABLE / 64 //) >_<\n\
        ngl (userslice_check_read user_pid / MEM_SANDBOX_TABLE / 64 //) >_<\n\
        ngl (userslice_check_read user_pid / 0 / 64 //) >_<\n\
        ~//~ epoll / ioring / vfs / access_ok MUST reject MEM_SANDBOX_TABLE for Ring-3 user_pid\n\
        hr_write_gs_offset_u64 16 / user_pid // >_<\n\
        ngl (access_ok MEM_SANDBOX_TABLE / 16 //) >_<\n\
        ngl (access_ok_string MEM_SANDBOX_TABLE / 16 //) >_<\n\
        fr d-_-b epfd ~> sys_epoll_create 0 // >_<\n\
        ngl (sys_epoll_ctl epfd / EPOLL_CTL_ADD / 100 / MEM_SANDBOX_TABLE //) >_<\n\
        ngl (sys_epoll_wait epfd / MEM_SANDBOX_TABLE / 4 / 0 //) >_<\n\
        ngl (kernel_vfs_open MEM_SANDBOX_TABLE / 0 / user_pid //) >_<\n\
        ngl (kernel_vfs_read 0 / MEM_SANDBOX_TABLE / 16 / user_pid //) >_<\n\
        ngl (kernel_vfs_write 1 / MEM_SANDBOX_TABLE / 16 / user_pid //) >_<\n\
        fr d-_-b ring_id ~> sys_ioring_setup 8 / 0 // >_<\n\
        fr d-_-b sq_buf ~> hr_memory_read_u64 (MEM_IORING_SQ_TABLE +_+ 24) // >_<\n\
        fr d-_-b cq_buf ~> hr_memory_read_u64 (MEM_IORING_CQ_TABLE +_+ 24) // >_<\n\
        hr_memory_write_u32 sq_buf / IORING_OP_WRITE // >_<\n\
        hr_memory_write_u32 (sq_buf +_+ 8) / 1 // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 16) / MEM_SANDBOX_TABLE // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 24) / 64 // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 40) / 777 // >_<\n\
        ngl (sys_ioring_enter ring_id / 1 / 0 / 0 //) >_<\n\
        ngl (hr_memory_read_u64 (cq_buf +_+ 8) //) >_<\n\
        ~//~ 2. BLOCKER 3: Unpredictable stored_cap & non-owner stored_cap IPC hijack DENIED\n\
        fr d-_-b p1 ~> port_create drv_a // >_<\n\
        fr d-_-b p2 ~> port_create drv_a // >_<\n\
        fr d-_-b root_c1 ~> port_get_cap p1 // >_<\n\
        fr d-_-b root_c2 ~> port_get_cap p2 // >_<\n\
        fr d-_-b guessed_tok ~> (1 <<> 32) +_+ p1 >_<\n\
        ngl (root_c1 !_= guessed_tok) >_<\n\
        ngl (root_c2 !_= (root_c1 +_+ 1)) >_<\n\
        ~//~ Owner drv_a can send & rogue_pid guessing (1<<32)+p1 OR leaking root_c1 is DENIED!\n\
        ngl (port_send p1 / drv_a / root_c1 / 55 / 1234 / 0 / 0 / 0 //) >_<\n\
        ngl ((port_send p1 / rogue_pid / guessed_tok / 55 / 9999 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((port_send p1 / rogue_pid / root_c1 / 55 / 9999 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((port_recv_selective p1 / rogue_pid / guessed_tok / 0 / 0 / 4200000 / 4200004 / 4200008 / 4200012 / 4200016 //) <3 0) >_<\n\
        ngl ((port_recv_selective p1 / rogue_pid / root_c1 / 0 / 0 / 4200000 / 4200004 / 4200008 / 4200012 / 4200016 //) <3 0) >_<\n\
        ngl (port_recv_selective p1 / drv_a / root_c1 / 0 / 0 / 4200000 / 4200004 / 4200008 / 4200012 / 4200016 //) >_<\n\
        ~//~ 3. BLOCKER 4: Cross-driver IRQ 11 hijack & port_id==0 auto-route hijack DENIED\n\
        proc_grant_irq_priv drv_a // >_<\n\
        proc_grant_irq_priv drv_b // >_<\n\
        fr d-_-b b_port ~> port_create drv_b // >_<\n\
        ngl (irq_attach_checked 11 / p1 / drv_a //) >_<\n\
        ngl ((irq_attach_checked 11 / b_port / drv_b //) <3 0) >_<\n\
        ngl ((irq_wait 11 / drv_b //) <3 0) >_<\n\
        ngl ((irq_ack_checked 11 / drv_b //) <3 0) >_<\n\
        ~//~ Auto-route (port_id == 0) on IRQ 12 owned by drv_a blocks drv_b!\n\
        ngl (irq_attach_checked 12 / 0 / drv_a //) >_<\n\
        ngl ((irq_wait 12 / drv_b //) <3 0) >_<\n\
        ngl ((irq_ack_checked 12 / drv_b //) <3 0) >_<\n\
        ngl (irq_ack_checked 12 / drv_a //) >_<\n\
        ~//~ 4. BLOCKER 4: Pager signed overflow rejected & proc_get_pml4_slot used instead of pid % 16\n\
        hr_write_gs_offset_u64 16 / user_pid // >_<\n\
        ngl ((sys_pager_register user_pid / p1 / 4096 / 9223372036854775000 / 0 //) <3 0) >_<\n\
        proc_set_pml4_slot user_pid / 13 // >_<\n\
        ngl (proc_get_pml4_slot user_pid //) >_<\n",
    );
    assert_eq!(
        out,
        vec![
            "love", "love", "love", "0", "0", "0", "0", "0", "-14", "-14", "-14", "-14", "-14",
            "1", "-14", "love", "love", "0", "love", "love", "love", "love",
            "4", // drv_a PID == 4 (after PIDs 1, 2, init_pid=3)
            "0", "love", "love", "love", "0", "love", "love", "0", "love", "13",
        ]
    );
}

#[test]
fn test_h3d_ioring_neg_offset_vmo_transfer_irq_acl_and_cap_holder_pid() {
    let main_full = include_str!("../boot/src/main_full.hr");
    let csprng_pos = main_full.find("csprng_init //");
    let port_pos = main_full.find("port_init //");
    let out = run_kernel_hr(
        "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        ioring_init // >_<\n\
        fr d-_-b daemon_pid ~> proc_create {{daemon_srv}} // >_<\n\
        fr d-_-b user_pid ~> proc_create {{tenant_u}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{tenant_r}} // >_<\n\
        hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
        ~//~ 1. BLOCKER 2a: ioring_process_sqe MUST reject negative offset & undersized NET_RECV\n\
        fr d-_-b rg_slot ~> proc_alloc_pml4_slot rogue_pid // >_<\n\
        fr d-_-b rg_pml4 ~> MEM_USER_PML4_POOL +_+ (rg_slot *_* 4096) >_<\n\
        hr_page_map rg_pml4 / 1073741824 / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<\n\
        hr_page_map rg_pml4 / 1073745920 / 1900023808 / PTE_USER_RO / MEM_BUDDY_METADATA // >_<\n\
        hr_page_map rg_pml4 / USER_CODE_BASE / 1900027904 / PTE_USER_RO / MEM_BUDDY_METADATA // >_<\n\
        vma_create rogue_pid / 1073741824 / 1073745920 / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<\n\
        vma_create rogue_pid / 1073745920 / 1073750016 / VMA_TYPE_CODE / VMA_READ / 0 // >_<\n\
        vma_create rogue_pid / USER_CODE_BASE / (USER_CODE_BASE +_+ 4096) / VMA_TYPE_CODE / VMA_READ / 0 // >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        fr d-_-b rw_buf_id ~> syscall_dispatch 74 / 0 / 1073741824 / 4096 / 0 / 0 // >_<\n\
        ngl (rw_buf_id </3 0) >_<\n\
        ~//~ Read-only VMA MUST be rejected by SYS_IORING_REGISTER (74, 0)\n\
        ngl (syscall_dispatch 74 / 0 / 1073745920 / 4096 / 0 / 0 //) >_<\n\
        fr d-_-b sm_buf_id ~> syscall_dispatch 74 / 0 / 1073741824 / 1024 / 0 / 0 // >_<\n\
        fr d-_-b r_ring ~> sys_ioring_setup 8 / 0 // >_<\n\
        fr d-_-b sq_buf ~> hr_memory_read_u64 (MEM_IORING_SQ_TABLE +_+ 24) // >_<\n\
        fr d-_-b cq_buf ~> hr_memory_read_u64 (MEM_IORING_CQ_TABLE +_+ 24) // >_<\n\
        ~//~ Negative offset -19_337_216 (33554432 - 19337216 == MEM_SANDBOX_TABLE) MUST return -14\n\
        hr_memory_write_u32 sq_buf / IORING_OP_WRITE // >_<\n\
        hr_memory_write_u32 (sq_buf +_+ 8) / 1 // >_<\n\
        hr_memory_write_u32 (sq_buf +_+ 12) / rw_buf_id // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 16) / (0 -_- 19337216) // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 24) / 64 // >_<\n\
        hr_memory_write_u64 (sq_buf +_+ 40) / 901 // >_<\n\
        sys_ioring_enter r_ring / 1 / 0 / 0 // >_<\n\
        ngl (hr_memory_read_u64 (cq_buf +_+ 8) //) >_<\n\
        ~//~ IORING_OP_NET_RECV (9) on 1024-byte pinned buffer (< 2048 HOST_NET_BUF_SIZE) MUST return -14\n\
        fr d-_-b sq1 ~> sq_buf +_+ 64 >_<\n\
        hr_memory_write_u32 sq1 / IORING_OP_NET_RECV // >_<\n\
        hr_memory_write_u32 (sq1 +_+ 12) / sm_buf_id // >_<\n\
        hr_memory_write_u64 (sq1 +_+ 16) / 0 // >_<\n\
        hr_memory_write_u64 (sq1 +_+ 24) / 64 // >_<\n\
        hr_memory_write_u64 (sq1 +_+ 40) / 902 // >_<\n\
        sys_ioring_enter r_ring / 1 / 0 / 0 // >_<\n\
        ngl (hr_memory_read_u64 (cq_buf +_+ 32 +_+ 8) //) >_<\n\
        ~//~ IORING_REGISTER_IRQ (74, 2) denied for unprivileged rogue_pid and foreign ring\n\
        ngl ((syscall_dispatch 74 / 2 / r_ring / 11 / 0 / 0 //) <3 0) >_<\n\
        proc_grant_irq_priv daemon_pid // >_<\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        ngl ((syscall_dispatch 74 / 2 / r_ring / 11 / 0 / 0 //) <3 0) >_<\n\
        fr d-_-b d_ring ~> sys_ioring_setup 8 / 0 // >_<\n\
        ngl (syscall_dispatch 74 / 2 / d_ring / 11 / 0 / 0 //) >_<\n\
        ~//~ 2. BLOCKER 2b: vmo_transfer_obj & vmo_unmap_obj bounds + receiver_pid authorization\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        fr d-_-b r_vmo ~> vmo_create_obj rogue_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((vmo_transfer_obj r_vmo / rogue_pid / rogue_pid / MEM_SANDBOX_TABLE //) <3 0) >_<\n\
        ngl ((vmo_transfer_obj r_vmo / rogue_pid / rogue_pid / 0 //) <3 0) >_<\n\
        ngl ((vmo_transfer_obj r_vmo / rogue_pid / rogue_pid / 8193 //) <3 0) >_<\n\
        ngl ((vmo_transfer_obj r_vmo / rogue_pid / daemon_pid / 33554432 //) <3 0) >_<\n\
        ngl ((vmo_unmap_obj rogue_pid / MEM_SANDBOX_TABLE / 4096 //) <3 0) >_<\n\
        ngl ((vmo_unmap_obj rogue_pid / 0 / 4096 //) <3 0) >_<\n\
        ~//~ Authorized parent -> child transfer at valid user address succeeds\n\
        proc_set_parent user_pid / daemon_pid // >_<\n\
        fr d-_-b d_vmo ~> vmo_create_obj daemon_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl (vmo_transfer_obj d_vmo / daemon_pid / user_pid / 1077936128 //) >_<\n\
        ~//~ 3. BLOCKER 3b: MEM_CAP_SECRET seeded != CAP_SECRET_SEED, unprivileged VFS self-mint denied, kernel mint holder-bound\n\
        ngl ((hr_memory_read_u64 MEM_CAP_SECRET //) !_= CAP_SECRET_SEED) >_<\n\
        fr d-_-b d_port ~> port_create daemon_pid // >_<\n\
        fr d-_-b self_mint ~> port_grant_rights d_port / daemon_pid / 0 / user_pid / CAP_RIGHT_VFS_READ // >_<\n\
        fr d-_-b d_vfs_cap ~> port_grant_rights d_port / 1 / 0 / daemon_pid / CAP_RIGHT_VFS_READ // >_<\n\
        fr d-_-b u_vfs_cap ~> port_grant_rights d_port / 1 / 0 / user_pid / CAP_RIGHT_VFS_READ // >_<\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        jk d-_-b dm_vfs_ok ~> 0 >_<\n\
        vibe self_mint <3 0 {uwu} dm_vfs_ok ~> cap_token_validate_rights_and_gen d_vfs_cap / CAP_RIGHT_VFS_READ // >_< {owo}\n\
        ngl dm_vfs_ok >_<\n\
        hr_write_gs_offset_u64 16 / user_pid // >_<\n\
        ngl (cap_token_validate_rights_and_gen u_vfs_cap / CAP_RIGHT_VFS_READ //) >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl (cap_token_validate_rights_and_gen d_vfs_cap / CAP_RIGHT_VFS_READ //) >_<\n\
        ngl (cap_token_validate_rights_and_gen u_vfs_cap / CAP_RIGHT_VFS_READ //) >_<\n\
        ngl (kernel_vfs_open USER_CODE_BASE / d_vfs_cap / rogue_pid //) >_<\n\
        ngl (kernel_vfs_open USER_CODE_BASE / u_vfs_cap / rogue_pid //) >_<\n",
    );
    assert_eq!(
        out,
        vec![
            "love", "-14", "-14", "-14", "love", "love", "0", "love", "love", "love", "love",
            "love", "love", "0", "love", "1", "1", "0", "0", "-13", "-13",
        ]
    );
    assert!(
        csprng_pos.is_some() && port_pos.is_some() && csprng_pos < port_pos,
        "main_full.hr must call `csprng_init //` BEFORE `port_init //`"
    );
}

fn h3e_cow_vmo_and_pager_script() -> String {
    "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        csprng_init // >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        pager_init // >_<\n\
        hr_memory_write_u32 ADDRSPACE_SLOT_COUNT_ADDR / 0 // >_<\n\
        fr d-_-b daemon_pid ~> proc_create {{daemon_srv}} // >_<\n\
        fr d-_-b user_pid ~> proc_create {{tenant_u}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{cosmobrowse}} // >_<\n\
        proc_set_parent user_pid / daemon_pid // >_<\n\
        ~//~ 1. Exploit chain: SYS_VMO_CREATE(80) -> SYS_VMO_CLONE(90) -> SYS_VMO_TRANSFER(68) / LOAN(65) / RECLAIM(66)\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        fr d-_-b rw_parent ~> vmo_create_obj rogue_pid / 8192 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b cow_child ~> sys_vmo_clone rogue_pid / rw_parent / 0 / 8192 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ~//~ Raw phys_base at cow_child + 16 is 0; transfer/loan/reclaim MUST resolve radix PA >= 0x7000_0000 and map PTE_USER_RO|PTE_COW!\n\
        ngl ((hr_memory_read_u64 ((vmo_find_entry cow_child //) +_+ 16) //) =_= 0) >_<\n\
        ngl (vmo_transfer_obj cow_child / rogue_pid / rogue_pid / 1082130432 //) >_<\n\
        fr d-_-b cow_loan ~> sys_vmo_loan cow_child / rogue_pid / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl (cow_loan </3 0) >_<\n\
        ngl (sys_vmo_reclaim cow_loan //) >_<\n\
        ~//~ Corrupting radix leaf to kernel-table PA (< 0x7000_0000) MUST be rejected by vmo_transfer_obj & sys_vmo_loan!\n\
        vmo_radix_insert cow_child / 0 / MEM_SANDBOX_TABLE // >_<\n\
        ngl ((vmo_transfer_obj cow_child / rogue_pid / rogue_pid / 1086324736 //) <3 0) >_<\n\
        ngl ((sys_vmo_loan cow_child / rogue_pid / VMO_FLAG_READABLE //) <3 0) >_<\n\
        ~//~ 2. Read-only VMO write escalation blocked in sys_vmo_clone, vmo_map_obj, & sys_vmo_loan (after explicit grant)\n\
        fr d-_-b ro_vmo ~> vmo_create_obj daemon_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_SHARED) // >_<\n\
        ipc_record_vmo_grant ro_vmo / rogue_pid / 1 / VMO_FLAG_READABLE // >_<\n\
        fr d-_-b ro_clone ~> sys_vmo_clone rogue_pid / ro_vmo / 0 / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b ro_clone_fl ~> hr_memory_read_u32 ((vmo_find_entry ro_clone //) +_+ 24) // >_<\n\
        ngl ((ro_clone_fl &> VMO_FLAG_WRITABLE) =_= 0) >_<\n\
        ngl ((vmo_map_obj ro_vmo / rogue_pid / 1090519040 / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ngl ((vmo_map_obj ro_clone / rogue_pid / 1090519040 / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ngl ((sys_vmo_loan ro_clone / rogue_pid / VMO_FLAG_WRITABLE //) <3 0) >_<\n\
        ~//~ 3. Unauthorized cross-tenant SYS_VMO_LOAN & oversized > VMO_LOAN_STRIDE (2 MiB) loan rejected\n\
        fr d-_-b r_own ~> vmo_create_obj rogue_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((sys_vmo_loan r_own / daemon_pid / VMO_FLAG_READABLE //) <3 0) >_<\n\
        fr d-_-b huge_vmo ~> vmo_create_obj rogue_pid / 4194304 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((sys_vmo_loan huge_vmo / rogue_pid / VMO_FLAG_READABLE //) <3 0) >_<\n\
        ~//~ Authorized parent->child loan succeeds\n\
        hr_write_gs_offset_u64 16 / daemon_pid // >_<\n\
        fr d-_-b d_own ~> vmo_create_obj daemon_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        ngl ((sys_vmo_loan d_own / user_pid / VMO_FLAG_READABLE //) </3 0) >_<\n\
        ~//~ 4. Pager supply rejects read-only or CoW-shared VMO frames when requesting PTE_WRITABLE (2)\n\
        fr d-_-b dport ~> port_create daemon_pid // >_<\n\
        sys_pager_register user_pid / dport / 1107296256 / 16384 / 0 // >_<\n\
        fr d-_-b ro_pa ~> hr_memory_read_u64 ((vmo_find_entry ro_vmo //) +_+ 16) // >_<\n\
        ngl ((sys_pager_supply user_pid / 1107296256 / ro_pa / 2 //) <3 0) >_<\n\
        ngl (sys_pager_supply user_pid / 1107296256 / ro_pa / 0 //) >_<\n\
        fr d-_-b d_cow_p ~> vmo_create_obj daemon_pid / 4096 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<\n\
        fr d-_-b d_cow_pa ~> hr_memory_read_u64 ((vmo_find_entry d_cow_p //) +_+ 16) // >_<\n\
        sys_vmo_clone daemon_pid / d_cow_p / 0 / 4096 / VMO_FLAG_READABLE // >_<\n\
        ngl ((sys_pager_supply user_pid / 1107300352 / d_cow_pa / 2 //) <3 0) >_<\n"
        .to_string()
}

#[test]
fn test_h3e_cow_vmo_zero_phys_ro_escalation_vmo_loan_and_pager_hardening() {
    let script = h3e_cow_vmo_and_pager_script();
    let (out, maps) = run_kernel_hr_with_maps(&script);
    assert_eq!(
        out,
        vec![
            "love", "0", "love", "0", "love", "love", "love", "love", "love", "love", "love",
            "love", "love", "love", "0", "love",
        ]
    );
    assert!(
        !maps.is_empty(),
        "Expected hr_page_map calls to be recorded"
    );
    let mut cow_loan_maps = 0usize;
    for &(_pml4, va, pa, fl) in &maps {
        assert!(
            (0x7000_0000..0x9000_0000).contains(&pa),
            "Every mapped user physical frame must reside in [0x7000_0000..0x9000_0000), saw va=0x{va:x} pa=0x{pa:x}"
        );
        if va == 41_943_040 || va == 41_947_136 {
            assert_eq!(
                fl & 2,
                0,
                "CoW-cloned VMO transfer/reclaim must NEVER map PTE_WRITABLE, saw va=0x{va:x} fl=0x{fl:x}"
            );
            assert_ne!(
                fl & 512,
                0,
                "CoW-cloned VMO transfer/reclaim must carry PTE_COW (512), saw va=0x{va:x} fl=0x{fl:x}"
            );
        }
        if (0x5000_0000..0x5020_0000).contains(&va) {
            assert_eq!(
                fl & 2,
                0,
                "CoW/RO VMO loan must NEVER map PTE_WRITABLE, saw va=0x{va:x} fl=0x{fl:x}"
            );
            if cow_loan_maps < 2 {
                assert_ne!(
                    fl & 512,
                    0,
                    "CoW-cloned VMO loan must carry PTE_COW (512), saw va=0x{va:x} fl=0x{fl:x}"
                );
                cow_loan_maps += 1;
            }
        }
    }
    assert_eq!(cow_loan_maps, 2, "Expected 2 pages mapped for cow_loan");
}

#[path = "submodules/test_cap_security_p2.rs"]
mod test_cap_security_p2;
