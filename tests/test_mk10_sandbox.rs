//! Capability Badging, Process Sandboxing & Syscall Filtering Tests (MK-10)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapBadgeToken {
    pub token: u64,
    pub port_id: u32,
    pub target_pid: u32,
    pub rights: u32,
    pub badge: u64,
    pub has_badge: bool,
}

pub struct CapTableMK10 {
    tokens: Vec<CapBadgeToken>,
}

impl Default for CapTableMK10 {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTableMK10 {
    pub const RIGHT_READ: u32 = 1;
    pub const RIGHT_WRITE: u32 = 2;
    pub const RIGHT_GRANT: u32 = 4;
    pub const RIGHT_ALL: u32 = 31;

    pub fn new() -> Self {
        Self { tokens: Vec::new() }
    }

    pub fn port_grant_badged(
        &mut self,
        port_id: u32,
        target_pid: u32,
        rights: u32,
        badge_val: u64,
    ) -> u64 {
        let gen = (self.tokens.len() as u64) + 100;
        let token = (gen << 32) | (port_id as u64);
        self.tokens.push(CapBadgeToken {
            token,
            port_id,
            target_pid,
            rights,
            badge: badge_val,
            has_badge: true,
        });
        token
    }

    pub fn port_grant_unbadged(&mut self, port_id: u32, target_pid: u32, rights: u32) -> u64 {
        let gen = (self.tokens.len() as u64) + 100;
        let token = (gen << 32) | (port_id as u64);
        self.tokens.push(CapBadgeToken {
            token,
            port_id,
            target_pid,
            rights,
            badge: 0,
            has_badge: false,
        });
        token
    }

    pub fn cap_get_badge(&self, port_id: u32, token: u64) -> u64 {
        for entry in &self.tokens {
            if entry.port_id == port_id && entry.token == token && entry.has_badge {
                return entry.badge;
            }
        }
        0
    }
}

pub const SANDBOX_DENY_EPERM: u32 = 0;
pub const SANDBOX_DENY_SIGSYS: u32 = 1;
pub const SANDBOX_DENY_KILL: u32 = 2;
pub const SYS_SANDBOX_ENTER: u32 = 82;
pub const SIGSYS: u32 = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSandbox {
    pub pid: u32,
    pub mask_lo: u32,
    pub mask_hi: u32,
    pub denied_action: u32,
    pub active: bool,
}

impl ProcessSandbox {
    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            mask_lo: 0xFFFF_FFFF,
            mask_hi: 0xFFFF_FFFF,
            denied_action: SANDBOX_DENY_EPERM,
            active: false,
        }
    }

    pub fn enter(&mut self, mask_lo: u32, mask_hi: u32, denied_action: u32) {
        if !self.active {
            self.mask_lo = mask_lo;
            self.mask_hi = mask_hi;
            self.denied_action = denied_action;
            self.active = true;
        } else {
            // One-way irreversible restriction: bitwise AND with existing mask
            self.mask_lo &= mask_lo;
            self.mask_hi &= mask_hi;
            self.denied_action = denied_action;
        }
    }

    pub fn check_syscall(&self, nr: u32) -> Result<(), u32> {
        if !self.active || nr == SYS_SANDBOX_ENTER {
            return Ok(());
        }
        if nr < 32 {
            let bit = 1 << nr;
            if (self.mask_lo & bit) != 0 {
                Ok(())
            } else {
                Err(self.denied_action)
            }
        } else if nr < 64 {
            let bit = 1 << (nr - 32);
            if (self.mask_hi & bit) != 0 {
                Ok(())
            } else {
                Err(self.denied_action)
            }
        } else {
            Err(self.denied_action)
        }
    }
}

#[test]
fn test_mk10_capability_badging_binding_and_lookup() {
    let mut table = CapTableMK10::new();
    let port_id = 7;
    let client_pid = 42;
    let expected_badge = 0xDEAD_BEEF_CAFE_BABE_u64;

    let token = table.port_grant_badged(
        port_id,
        client_pid,
        CapTableMK10::RIGHT_READ | CapTableMK10::RIGHT_WRITE,
        expected_badge,
    );

    assert_ne!(token, 0);
    let resolved_badge = table.cap_get_badge(port_id, token);
    assert_eq!(resolved_badge, expected_badge);

    // Unbadged capability lookup should return 0
    let unbadged_token = table.port_grant_unbadged(port_id, 99, CapTableMK10::RIGHT_READ);
    assert_eq!(table.cap_get_badge(port_id, unbadged_token), 0);

    // Forged token lookup returns 0
    let forged_token = token ^ 0x1234_5678;
    assert_eq!(table.cap_get_badge(port_id, forged_token), 0);
}

#[test]
fn test_mk10_sandbox_enter_and_syscall_filtering() {
    let mut sandbox = ProcessSandbox::new(10);
    // Allow only SYS_READ (0), SYS_WRITE (1), SYS_YIELD (51 - bit 19 in mask_hi)
    let allow_lo = (1 << 0) | (1 << 1);
    let allow_hi = 1 << (51 - 32);

    sandbox.enter(allow_lo, allow_hi, SANDBOX_DENY_SIGSYS);

    assert_eq!(sandbox.check_syscall(0), Ok(()));
    assert_eq!(sandbox.check_syscall(1), Ok(()));
    assert_eq!(sandbox.check_syscall(51), Ok(()));
    assert_eq!(sandbox.check_syscall(SYS_SANDBOX_ENTER), Ok(()));

    // Denied syscalls trigger SANDBOX_DENY_SIGSYS
    assert_eq!(sandbox.check_syscall(2), Err(SANDBOX_DENY_SIGSYS)); // SYS_OPEN
    assert_eq!(sandbox.check_syscall(60), Err(SANDBOX_DENY_SIGSYS)); // SYS_PORT_DESTROY
}

#[test]
fn test_mk10_sandbox_irreversible_restriction() {
    let mut sandbox = ProcessSandbox::new(15);
    // First restriction: allow 0, 1, 2
    sandbox.enter((1 << 0) | (1 << 1) | (1 << 2), 0, SANDBOX_DENY_EPERM);
    assert_eq!(sandbox.check_syscall(2), Ok(()));

    // Second restriction: further attenuate by only allowing 0 and 1
    sandbox.enter((1 << 0) | (1 << 1), 0, SANDBOX_DENY_KILL);
    assert_eq!(sandbox.check_syscall(0), Ok(()));
    assert_eq!(sandbox.check_syscall(1), Ok(()));
    // Syscall 2 is now permanently revoked and denied with KILL
    assert_eq!(sandbox.check_syscall(2), Err(SANDBOX_DENY_KILL));

    // Attempting to expand permissions is mathematically prevented by bitwise AND
    sandbox.enter(0xFFFF_FFFF, 0xFFFF_FFFF, SANDBOX_DENY_KILL);
    assert_eq!(sandbox.check_syscall(2), Err(SANDBOX_DENY_KILL));
}

static MK10_SIM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_mk10_kernel_128bit_sandbox_syscall_confinement() {
    let _guard = MK10_SIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use hr_lang::{
        interpreter::{env::Env, interpret_with_env, value::Value},
        lexer::tokenize,
        parser::parse,
        stdlib::rust_bridge,
    };

    hr_os::host_os::runner::HostOsRunner::register_default_bridge();
    for name in [
        "hr_enable_interrupts",
        "hr_disable_interrupts",
        "hr_save_cli",
        "hr_restore_flags",
        "hr_page_map",
        "hr_tlb_flush_range",
        "hr_broadcast_tlb_flush",
        "hr_pit_init",
        "hr_cpu_pause",
        "hr_thread_launch_slot",
    ] {
        rust_bridge::register(name, move |_args: Vec<Value>| Ok(Value::Int(0)));
    }
    rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| {
        Ok(Value::Int(1000))
    });
    rust_bridge::register("hr_buddy_alloc", move |_args: Vec<Value>| {
        Ok(Value::Int(67_108_864))
    });
    rust_bridge::clear_simulated_memory();
    hr_os::host_os::runner::clear_host_mem();

    let strip_tax = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("tax "))
            .collect::<Vec<_>>()
            .join("\n")
    };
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

    let body = "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        fr d-_-b dpid ~> proc_create {{confined_daemon}} // >_<\n\
        ~//~ Allow w0: SYS_WRITE(1) | SYS_GETPID(8) | SYS_BRK(10) = 1282\n\
        ~//~ Allow w1: SYS_PORT_SEND(52->20) | SYS_PORT_RECV(53->21) = 3145728\n\
        ~//~ Allow w2 (64..95): SYS_FUTEX(64->0) | SYS_VMO_CREATE(80->16) | SYS_VMO_MAP(81->17) = 196609\n\
        hr_write_gs_offset_u64 16 / dpid // >_<\n\
        trapframe_set_reg dpid / TF_OFF_R10 / 196609 // >_<\n\
        fr d-_-b sb_rc ~> syscall_dispatch 82 / 1282 / 3145728 / SANDBOX_DENY_EPERM / 65537 / SANDBOX_W3_ARCH_PRCTL // >_<\n\
        ngl sb_rc >_<\n\
        ~//~ Allowed syscalls: SYS_WRITE(1), SYS_GETPID(8), SYS_PORT_RECV(53), SYS_FUTEX(64), SYS_VMO_CREATE(80), SYS_ARCH_PRCTL(158)\n\
        ngl (sandbox_check_syscall dpid / 1 //) >_<\n\
        ngl (sandbox_check_syscall dpid / 8 //) >_<\n\
        ngl (sandbox_check_syscall dpid / 53 //) >_<\n\
        ngl (sandbox_check_syscall dpid / 64 //) >_<\n\
        ngl (sandbox_check_syscall dpid / 80 //) >_<\n\
        ngl (sandbox_check_syscall dpid / 158 //) >_<\n\
        ~//~ Denied syscalls: SYS_KILL(9), SYS_IRQ_ATTACH(75), SYS_PAGER_SUPPLY(84), SYS_JOB_KILL(89)\n\
        ngl ((sandbox_check_syscall dpid / 9 //) <3 0) >_<\n\
        ngl ((sandbox_check_syscall dpid / 75 //) <3 0) >_<\n\
        ngl ((sandbox_check_syscall dpid / 84 //) <3 0) >_<\n\
        ngl ((sandbox_check_syscall dpid / 89 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 75 / 11 / 1 / 0 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 84 / 1 / 16777216 / 67108864 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 89 / 1 / 0 / 0 / 0 / 0 //) <3 0) >_<\n";

    let full_src = [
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
        strip_tax(include_str!("../boot/src/kernel/syscall.hr")),
        body.to_string(),
    ]
    .join("\n");

    let tokens = tokenize(&full_src).expect("lexer failed");
    let program = parse(tokens).expect("parser failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpreter failed");
    assert_eq!(
        env.get_output(),
        &[
            "0", "0", "0", "0", "0", "0", "0", "love", "love", "love", "love", "love", "love",
            "love"
        ]
    );
}

#[test]
fn test_mk10_main_full_daemon_confinement_and_attenuated_badges() {
    let main_full = include_str!("../boot/src/main_full.hr");
    assert!(
        main_full.contains("supervisor_add_policy pid_browser / 0 / ({{cosmobrowse.elf}}"),
        "main_full.hr must register pid_browser with supervisor_add_policy"
    );
    for target in [
        "port_grant_badged blk_port / pid_blk / pid_exfat / ATTEN_RW_RIGHTS",
        "port_grant_badged fs_port / pid_exfat / pid_usb / ATTEN_RW_RIGHTS",
        "port_grant_badged fs_port / pid_exfat / pid_browser / ATTEN_RW_RIGHTS",
        "port_grant_badged net_port / pid_net / pid_browser / ATTEN_RW_RIGHTS",
        "port_grant_badged hid_port / pid_hid / pid_browser / ATTEN_RW_RIGHTS",
        "port_grant_badged dbg_port / pid_dbg / pid_browser / ATTEN_RW_RIGHTS",
    ] {
        assert!(
            main_full.contains(target),
            "main_full.hr missing attenuated badged grant: {target}"
        );
    }
    for magic in ["11880000", "23630000", "23631000"] {
        assert!(
            !main_full.contains(magic),
            "main_full.hr must use named MEM_* constants instead of magic literal {magic}"
        );
    }
    for daemon in [
        "sandbox_enter_ext pid_sup",
        "sandbox_enter_ext pid_exfat",
        "sandbox_enter_ext pid_usb",
        "sandbox_enter_ext pid_net",
        "sandbox_enter_ext pid_blk",
        "sandbox_enter_ext pid_hid",
        "sandbox_enter_ext pid_dbg",
        "sandbox_enter_ext pid_browser",
    ] {
        assert!(
            main_full.contains(daemon),
            "main_full.hr missing 128-bit sandbox confinement: {daemon}"
        );
    }

    let mut consts = std::collections::HashMap::<String, u64>::new();
    for line in main_full.lines() {
        if let Some(rest) = line.trim().strip_prefix("og d-_-b ") {
            if let Some((lhs, rhs)) = rest.split_once("~>") {
                if let Some(tok) = rhs.split_whitespace().next() {
                    match tok.parse::<u64>() {
                        Ok(v) => {
                            consts.insert(lhs.trim().to_string(), v);
                        }
                        Err(err) => {
                            assert!(!err.to_string().is_empty());
                        }
                    }
                }
            }
        }
    }
    let w0_base = *consts.get("SB_W0_BASE").expect("missing SB_W0_BASE") as u32;
    let w0_sup = *consts.get("SB_W0_SUP").expect("missing SB_W0_SUP") as u32;
    let w0_pipe = *consts.get("SB_W0_PIPE").expect("missing SB_W0_PIPE") as u32;
    let w0_sock = *consts.get("SB_W0_SOCK").expect("missing SB_W0_SOCK") as u32;
    let w0_fs = *consts.get("SB_W0_FS").expect("missing SB_W0_FS") as u32;
    let w1_daemon = *consts.get("SB_W1_DAEMON").expect("missing SB_W1_DAEMON") as u32;
    let w1_browser = *consts.get("SB_W1_BROWSER").expect("missing SB_W1_BROWSER") as u32;
    let w2_vmo = *consts
        .get("SB_W2_VMO_SYNC")
        .expect("missing SB_W2_VMO_SYNC");

    let mut sup_sb = ProcessSandbox::new(3);
    sup_sb.enter(w0_base | w0_sup, w1_daemon, SANDBOX_DENY_EPERM);
    assert_eq!(
        sup_sb.check_syscall(9),
        Ok(()),
        "pid_sup must permit SYS_KILL(9)"
    );
    assert_eq!(
        sup_sb.check_syscall(7),
        Ok(()),
        "pid_sup must permit SYS_WAIT(7)"
    );
    assert!(
        sup_sb.check_syscall(5).is_err(),
        "pid_sup must deny SYS_EXEC(5)"
    );
    assert_eq!(
        w2_vmo & (1 << (75 - 64)),
        0,
        "pid_sup must deny SYS_IRQ_ATTACH(75)"
    );
    assert_eq!(
        w2_vmo & (1 << (83 - 64)),
        0,
        "pid_sup must deny SYS_PAGER_REGISTER(83)"
    );
    assert_eq!(
        w2_vmo & (1 << (84 - 64)),
        0,
        "pid_sup must deny SYS_PAGER_SUPPLY(84)"
    );

    let mut daemon_sb = ProcessSandbox::new(4);
    daemon_sb.enter(w0_base | w0_fs, w1_daemon, SANDBOX_DENY_EPERM);
    assert_eq!(
        daemon_sb.check_syscall(52),
        Ok(()),
        "SB_W1_DAEMON must permit SYS_PORT_SEND (52)"
    );
    assert_eq!(
        daemon_sb.check_syscall(53),
        Ok(()),
        "SB_W1_DAEMON must permit SYS_PORT_RECV (53)"
    );

    let mut browser_sb = ProcessSandbox::new(10);
    browser_sb.enter(
        w0_base | w0_fs | w0_sock | w0_pipe,
        w1_browser,
        SANDBOX_DENY_SIGSYS,
    );
    assert_eq!(
        browser_sb.check_syscall(52),
        Ok(()),
        "SB_W1_BROWSER must permit SYS_PORT_SEND (52)"
    );
    assert_eq!(
        browser_sb.check_syscall(53),
        Ok(()),
        "SB_W1_BROWSER must permit SYS_PORT_RECV (53)"
    );

    use hr_lang::{
        interpreter::{env::Env, interpret_with_env, value::Value},
        lexer::tokenize,
        parser::parse,
        stdlib::rust_bridge,
    };
    let _guard = MK10_SIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    hr_os::host_os::runner::HostOsRunner::register_default_bridge();
    for name in ["hr_enable_interrupts", "hr_disable_interrupts"] {
        rust_bridge::register(name, move |_args: Vec<Value>| Ok(Value::Int(0)));
    }
    rust_bridge::clear_simulated_memory();
    hr_os::host_os::runner::clear_host_mem();
    let strip_tax = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("tax "))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let live_src = [
        strip_tax(include_str!("../boot/src/kernel/constants.hr")),
        strip_tax(include_str!("../boot/src/net/constants.hr")),
        "cook trapframe_init |d-_-b a, d-_-b b| {uwu} {owo}\n\
         cook fd_init |d-_-b a| {uwu} {owo}\n\
         cook sig_queue_init |d-_-b a| {uwu} {owo}\n\
         cook sched_default_quantum |d-_-b a| ~> d-_-b {uwu} cooked 10 >_< {owo}\n\
         cook reclaim_process_resources |d-_-b a| {uwu} {owo}\n\
         cook ioring_reclaim_process_resources |d-_-b a| {uwu} {owo}\n\
         cook pml4_free_slot |d-_-b a| {uwu} {owo}\n\
         cook hr_pml4_destroy |d-_-b a, d-_-b b| {uwu} {owo}\n"
            .to_string(),
        strip_tax(include_str!("../boot/src/kernel/sync.hr")),
        strip_tax(concat!(
            include_str!("../boot/src/kernel/cap_index.hr"),
            "\n",
            include_str!("../boot/src/kernel/ipc_port.hr")
        )),
        strip_tax(include_str!("../boot/src/kernel/process.hr")),
        format!(
            "port_init // >_<\n\
             proc_init // >_<\n\
             fr d-_-b p_dm ~> proc_create {{{{exfat_service}}}} // >_<\n\
             fr d-_-b p_br ~> proc_create {{{{cosmobrowse.elf}}}} // >_<\n\
             sandbox_enter_ext p_dm / {} / {} / {} / 0 / SANDBOX_DENY_EPERM // >_<\n\
             sandbox_enter_ext p_br / {} / {} / {} / 0 / SANDBOX_DENY_SIGSYS // >_<\n\
             ngl (sandbox_check_syscall p_dm / 52 //) >_<\n\
             ngl (sandbox_check_syscall p_dm / 53 //) >_<\n\
             ngl (sandbox_check_syscall p_br / 52 //) >_<\n\
             ngl (sandbox_check_syscall p_br / 53 //) >_<\n",
            (w0_base | w0_fs) as u64,
            w1_daemon as u64,
            w2_vmo,
            (w0_base | w0_fs | w0_sock | w0_pipe) as u64,
            w1_browser as u64,
            w2_vmo,
        ),
    ]
    .join("\n");
    let tokens = tokenize(&live_src).expect("lexer failed");
    let program = parse(tokens).expect("parser failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpreter failed");
    assert_eq!(env.get_output(), &["0", "0", "0", "0"]);
}

#[test]
fn test_h3d_port_pool_bounds_and_rendezvous_ring0_write_blocked() {
    let _guard = MK10_SIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use hr_lang::{
        interpreter::{env::Env, interpret_with_env, value::Value},
        lexer::tokenize,
        parser::parse,
        stdlib::rust_bridge,
    };

    hr_os::host_os::runner::HostOsRunner::register_default_bridge();
    for name in [
        "hr_enable_interrupts",
        "hr_disable_interrupts",
        "hr_save_cli",
        "hr_restore_flags",
        "hr_page_map",
        "hr_tlb_flush_range",
        "hr_broadcast_tlb_flush",
        "hr_pit_init",
        "hr_cpu_pause",
        "hr_thread_launch_slot",
    ] {
        rust_bridge::register(name, move |_args: Vec<Value>| Ok(Value::Int(0)));
    }
    rust_bridge::clear_simulated_memory();
    hr_os::host_os::runner::clear_host_mem();

    let strip_tax = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("tax "))
            .collect::<Vec<_>>()
            .join("\n")
    };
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

    let body = "\
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<\n\
        port_init // >_<\n\
        irq_route_init // >_<\n\
        proc_init // >_<\n\
        rendezvous_init // >_<\n\
        fr d-_-b srv_pid ~> proc_create {{rndv_srv}} // >_<\n\
        fr d-_-b auth_cli ~> proc_create {{rndv_cli}} // >_<\n\
        fr d-_-b rogue_pid ~> proc_create {{rogue_sb}} // >_<\n\
        ~//~ Confine rogue_pid in sandbox slot 0 (at MEM_SANDBOX_TABLE == 14_217_216)\n\
        sandbox_enter_ext rogue_pid / 5443 / 2184183936 / 67617023 / 0 / SANDBOX_DENY_EPERM // >_<\n\
        ngl ((sandbox_check_syscall rogue_pid / 9 //) <3 0) >_<\n\
        ~//~ 1. BLOCKER 1c: Creating > 32 ports MUST fail (< 0) so port_send NEVER overflows MEM_PORT_MSG_POOL into MEM_IRQ_ROUTE_TABLE\n\
        fr d-_-b srv_port ~> port_create srv_pid // >_<\n\
        fr d-_-b rogue_port ~> port_create rogue_pid // >_<\n\
        jk d-_-b pi ~> 2 >_<\n\
        doomscroll pi <3 32 {uwu}\n\
            port_create srv_pid // >_<\n\
            pi ~> pi +_+ 1 >_<\n\
        {owo}\n\
        ngl ((port_create rogue_pid //) <3 0) >_<\n\
        ~//~ 2. BLOCKER 3a: Unauthenticated sys_rendezvous_call rejected, & reply_client_pid=1975/1976 Ring-0 write blocked!\n\
        ngl ((sys_rendezvous_call rogue_pid / srv_port / 7 / 11 / 22 / 0 / 0 //) <3 0) >_<\n\
        hr_write_gs_offset_u64 16 / rogue_pid // >_<\n\
        ngl ((syscall_dispatch 79 / rogue_port / 1975 / 4294967295 / 0 / 0 //) <3 0) >_<\n\
        ngl ((syscall_dispatch 79 / rogue_port / 1976 / 4294967295 / 0 / 0 //) <3 0) >_<\n\
        ngl ((sys_rendezvous_reply_recv rogue_pid / rogue_port / auth_cli / 99 / 0 / 0 //) <3 0) >_<\n\
        trapframe_set_reg 1975 / 416 / 4294967295 // >_<\n\
        trapframe_set_reg 1976 / 0 / 4294967295 // >_<\n\
        ~//~ Verify rogue_pid's sandbox mask at MEM_SANDBOX_TABLE was NOT overwritten (SYS_KILL=9 still denied!)\n\
        ngl ((sandbox_check_syscall rogue_pid / 9 //) <3 0) >_<\n\
        ~//~ Legitimate badged RIGHT_WRITE client + server rendezvous round-trip succeeds\n\
        port_grant_badged srv_port / srv_pid / auth_cli / RIGHT_WRITE / 8080 // >_<\n\
        ngl (sys_rendezvous_reply_recv srv_pid / srv_port / 0 / 0 / 0 / 0 //) >_<\n\
        ngl (sys_rendezvous_call auth_cli / srv_port / 42 / 111 / 222 / 0 / 0 //) >_<\n\
        ngl (sys_rendezvous_reply_recv srv_pid / srv_port / auth_cli / 999 / 888 / 0 //) >_<\n\
        ngl (trapframe_get_reg auth_cli / TF_OFF_RAX //) >_<\n";

    let full_src = [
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
        strip_tax(include_str!("../boot/src/kernel/syscall.hr")),
        body.to_string(),
    ]
    .join("\n");

    let program = parse(tokenize(&full_src).expect("lexer")).expect("parser");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpreter");
    assert_eq!(
        env.get_output(),
        &["love", "love", "love", "love", "love", "love", "love", "0", "0", "0", "999"]
    );
}
